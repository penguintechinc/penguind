//! OpenShell v1 policy manifest parsing, validation, and egress evaluation.
//!
//! Deserializes `agent-policy.yaml` via the built-in YAML parser and enforces
//! host/port rules, wildcard matching, binary identity allowlists, and runtime limits.

use crate::agent::AgentKind;
use crate::yaml::{parse_yaml, to_yaml};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

/// Top-level OpenShell v1 policy manifest configuring sandbox isolation and egress.
///
/// Unknown optional fields from upstream OpenShell schemas are ignored on
/// deserialization so unmodified policies load cleanly.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyManifest {
    /// Policy schema version (must be `1`).
    #[serde(default)]
    pub version: u32,
    /// Filesystem visibility, read-only, read-write, and masked deny paths.
    #[serde(default)]
    pub filesystem_policy: FilesystemPolicy,
    /// Optional Landlock compatibility settings carried from OpenShell manifests.
    #[serde(default)]
    pub landlock: Option<LandlockConfig>,
    /// Resource limits enforced via OCI rlimits and systemd user scopes.
    #[serde(default)]
    pub resources: ResourceLimits,
    /// gVisor and macOS hypervisor runtime configuration knobs.
    #[serde(default)]
    pub gvisor: GvisorConfig,
    /// Environment variable pass-through and explicit injection policy.
    #[serde(default)]
    pub env: EnvPolicy,
    /// Named egress allowlist rules keyed by rule identifier.
    #[serde(default)]
    pub network_policies: BTreeMap<String, NetworkRule>,
    /// Named host-side credential vault routes keyed by provider identifier.
    #[serde(default)]
    pub credentials: BTreeMap<String, CredentialRule>,
    /// Declarative host-bridged MCP servers (remote HTTP, local HTTP, or local stdio).
    #[serde(default)]
    pub mcp_servers: BTreeMap<String, McpServerRule>,
    /// Host-side Kubernetes API proxy policy restricting accessible contexts.
    #[serde(default)]
    pub kubernetes: KubernetesPolicy,
    /// Host-side Orca bot RPC and MCP bridge policy (bot sessions only).
    #[serde(default)]
    pub orca_bot: OrcaBotPolicy,
    /// Host-side HTTPS git credential proxy policy.
    #[serde(default)]
    pub git_credentials: GitCredentialPolicy,
    /// Dedicated egress policy scoping Playwright/Chromium browser destinations (CIDRs, FQDNs, ports).
    #[serde(default)]
    pub playwright: PlaywrightPolicy,
}

impl Default for PolicyManifest {
    /// Constructs a default version-1 policy manifest with fail-closed egress.
    ///
    /// Populates standard filesystem, resource, gVisor, and environment defaults.
    fn default() -> Self {
        Self {
            version: 1,
            filesystem_policy: FilesystemPolicy::default(),
            landlock: None,
            resources: ResourceLimits::default(),
            gvisor: GvisorConfig::default(),
            env: EnvPolicy::default(),
            network_policies: BTreeMap::new(),
            credentials: BTreeMap::new(),
            mcp_servers: BTreeMap::new(),
            kubernetes: KubernetesPolicy::default(),
            orca_bot: OrcaBotPolicy::default(),
            git_credentials: GitCredentialPolicy::default(),
            playwright: PlaywrightPolicy::default(),
        }
    }
}

/// Access level enforced by the host-side Kubernetes API proxy for a cluster context.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KubeAccessMode {
    /// Full HTTP API access including writes and `101 Switching Protocols` upgrades.
    ReadWrite,
    /// Safe read methods only (`GET`, `HEAD`, `OPTIONS`); blocks upgrades and mutating subresources.
    ReadOnly,
    /// Context is blocked completely and omitted from sandbox kubeconfig seeds.
    #[default]
    Deny,
}

impl KubeAccessMode {
    /// Returns the canonical lowercase string (`"read_write"`, `"read_only"`, or `"deny"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadWrite => "read_write",
            Self::ReadOnly => "read_only",
            Self::Deny => "deny",
        }
    }

    /// Parses a Kubernetes context access level string.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read_write" | "read-write" | "rw" => Ok(Self::ReadWrite),
            "read_only" | "read-only" | "ro" => Ok(Self::ReadOnly),
            "deny" | "none" => Ok(Self::Deny),
            other => Err(format!(
                "invalid kubernetes access mode '{other}' (expected read_write, read_only, or deny)"
            )),
        }
    }

    /// Returns restriction rank where higher values are more restrictive (`Deny > ReadOnly > ReadWrite`).
    fn severity(self) -> u8 {
        match self {
            Self::ReadWrite => 1,
            Self::ReadOnly => 2,
            Self::Deny => 3,
        }
    }
}

/// Policy configuration for the host-side Kubernetes API proxy (`gshelld` + `gshell-kube-proxy`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct KubernetesPolicy {
    /// Enables the host-side Kubernetes proxy when `true` (default `false`).
    #[serde(default)]
    pub enabled: bool,
    /// Fallback access mode when no exact or glob pattern in `contexts` matches.
    #[serde(default)]
    pub default_access: KubeAccessMode,
    /// When `true`, `read_only` contexts also reject requests targeting `secrets` path segments.
    #[serde(default)]
    pub deny_secrets_on_readonly: bool,
    /// Exact context names or ASCII case-insensitive `*`/`?` glob rules.
    #[serde(default)]
    pub contexts: BTreeMap<String, KubeAccessMode>,
}

/// Iterative ASCII case-insensitive `*`/`?` glob matcher (`O(N*M)` without backtracking blowup).
pub fn kube_glob_match_ci(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Validates a context name or glob pattern key under `kubernetes.contexts`.
pub fn is_valid_kube_context_pattern(pattern: &str) -> bool {
    !pattern.is_empty()
        && pattern.len() <= 256
        && !pattern
            .bytes()
            .any(|b| b == 0 || b == b'\r' || b == b'\n' || b.is_ascii_whitespace())
}

impl KubernetesPolicy {
    /// Evaluates access mode for `context_name`:
    /// `!enabled` -> `Deny`; exact match -> mode; globs -> most restrictive (`Deny > ReadOnly > ReadWrite`); else `default_access`.
    pub fn evaluate_context(&self, context_name: &str) -> KubeAccessMode {
        if !self.enabled || context_name.is_empty() {
            return KubeAccessMode::Deny;
        }
        if !context_name.contains('*')
            && !context_name.contains('?')
            && let Some(&mode) = self.contexts.get(context_name)
        {
            return mode;
        }
        let mut best: Option<KubeAccessMode> = None;
        for (pat, &mode) in &self.contexts {
            if !pat.contains('*') && !pat.contains('?') {
                continue;
            }
            if kube_glob_match_ci(pat, context_name) {
                best = Some(match best {
                    None => mode,
                    Some(prev) if mode.severity() > prev.severity() => mode,
                    Some(prev) => prev,
                });
            }
        }
        best.unwrap_or(self.default_access)
    }
}

/// Policy configuration for the host-side Orca bot RPC and MCP bridge.
///
/// Applies strictly to Orca bot sessions; standard sessions never activate this bridge.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrcaBotPolicy {
    /// Enables the host-side Orca bot RPC proxy when `true`.
    #[serde(default)]
    pub enabled: bool,
    /// Enables host-executed `orca mcp connect` / `exec` bridging for bot sessions.
    #[serde(default)]
    pub allow_bot_mcps: bool,
    /// Case-sensitive `*`/`?` glob allowlist of Orca runtime RPC methods.
    #[serde(default)]
    pub allow_methods: Vec<String>,
    /// Case-sensitive `*`/`?` glob denylist overriding `allow_methods`.
    #[serde(default)]
    pub deny_methods: Vec<String>,
    /// Optional case-sensitive `*`/`?` glob allowlist of bot MCP server IDs (empty = all allowed).
    #[serde(default)]
    pub allow_mcp_ids: Vec<String>,
    /// Case-sensitive `*`/`?` glob denylist of bot MCP server IDs overriding `allow_mcp_ids`.
    #[serde(default)]
    pub deny_mcp_ids: Vec<String>,
}

/// Iterative case-sensitive `*`/`?` glob matcher (`O(N*M)` without backtracking blowup).
pub fn orca_glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Validates an Orca bot RPC method or MCP ID glob pattern.
pub fn is_valid_orca_pattern(pattern: &str) -> bool {
    !pattern.is_empty()
        && pattern.len() <= 128
        && pattern
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
}

impl OrcaBotPolicy {
    /// Returns `true` when `method` is allowed by policy (deny rules always win).
    pub fn is_method_allowed(&self, method: &str) -> bool {
        if !self.enabled || method.is_empty() {
            return false;
        }
        if self
            .deny_methods
            .iter()
            .any(|pat| orca_glob_match(pat, method))
        {
            return false;
        }
        self.allow_methods
            .iter()
            .any(|pat| orca_glob_match(pat, method))
    }

    /// Returns `true` when bot MCP server `id` is allowed by policy (deny rules always win).
    pub fn is_mcp_id_allowed(&self, id: &str) -> bool {
        if !self.enabled || !self.allow_bot_mcps || id.is_empty() {
            return false;
        }
        if self.deny_mcp_ids.iter().any(|pat| orca_glob_match(pat, id)) {
            return false;
        }
        if self.allow_mcp_ids.is_empty() {
            true
        } else {
            self.allow_mcp_ids
                .iter()
                .any(|pat| orca_glob_match(pat, id))
        }
    }
}

/// Policy configuration for the host-side HTTPS git credential proxy (`gshelld`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitCredentialPolicy {
    /// Enables the host-side git credential proxy when `true`.
    #[serde(default)]
    pub enabled: bool,
    /// Allowlisted exact hostnames or `*.suffix` patterns (never bare `"*"`).
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    /// Denylisted exact hostnames or `*.suffix` patterns overriding `allow_hosts`.
    #[serde(default)]
    pub deny_hosts: Vec<String>,
    /// When `true`, allows host `git credential fill` for non-GitHub allowlisted HTTPS hosts.
    #[serde(default)]
    pub allow_host_git_credential_fill: bool,
}

/// Dedicated egress policy scoping Playwright/Chromium browser destinations.
///
/// When `enabled` is `true`, browser binaries (Chromium, headless shell, Firefox,
/// WebKit, `/ms-playwright/` executables, and any explicit `binaries` entries) are
/// evaluated exclusively against this section — `deny_cidrs` always wins, `allow_ports`
/// gates destination ports (defaulting to `80`/`443` when empty), and destinations
/// must match `allow_cidrs` or `allow_fqdns` without falling through to general
/// `network_policies`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlaywrightPolicy {
    /// Enables dedicated Playwright/Chromium egress confinement when `true`.
    #[serde(default)]
    pub enabled: bool,
    /// Permitted destination IP CIDRs or IP literals (e.g. `"127.0.0.0/8"`, `"::1/128"`).
    #[serde(default)]
    pub allow_cidrs: Vec<String>,
    /// Permitted destination FQDNs or `*.domain.tld` wildcards (e.g. `"localhost"`).
    #[serde(default)]
    pub allow_fqdns: Vec<String>,
    /// Permitted destination TCP ports (defaults to `[80, 443]` when empty).
    #[serde(default)]
    pub allow_ports: Vec<u16>,
    /// Denied destination IP CIDRs, IP literals, or FQDNs (checked before allowlists).
    #[serde(default)]
    pub deny_cidrs: Vec<String>,
    /// Optional explicit browser executable paths (in addition to standard browser basenames).
    #[serde(default)]
    pub binaries: Vec<BinaryRule>,
}

/// Validates a host pattern under `git_credentials.allow_hosts` / `deny_hosts`.
pub fn is_valid_git_cred_host_pattern(pattern: &str) -> bool {
    if pattern.is_empty() || pattern.len() > 253 || pattern == "*" || pattern.contains("..") {
        return false;
    }
    if pattern.bytes().any(|b| {
        !b.is_ascii_graphic()
            || b.is_ascii_whitespace()
            || matches!(b, b'/' | b'\\' | b':' | b'@' | b'?' | b'#')
    }) {
        return false;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        !suffix.is_empty()
            && suffix.contains('.')
            && !suffix.starts_with('.')
            && !suffix.ends_with('.')
            && !suffix.starts_with('-')
            && !suffix.ends_with('-')
            && suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    } else {
        !pattern.starts_with('.')
            && !pattern.ends_with('.')
            && !pattern.starts_with('-')
            && !pattern.ends_with('-')
            && pattern
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    }
}

/// Matches a hostname against an exact host or `*.suffix` pattern (ASCII case-insensitive).
pub fn git_cred_host_matches(pattern: &str, host: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        let dot_suffix = format!(".{}", suffix.to_ascii_lowercase());
        let h = host.to_ascii_lowercase();
        h.len() > dot_suffix.len() && h.ends_with(&dot_suffix)
    } else {
        pattern.eq_ignore_ascii_case(host)
    }
}

impl GitCredentialPolicy {
    /// Returns `true` when `host` is valid and allowed by policy (deny always wins).
    pub fn is_host_allowed(&self, host: &str) -> bool {
        if !self.enabled || host.is_empty() || host.contains("..") {
            return false;
        }
        if host.bytes().any(|b| {
            !b.is_ascii_graphic()
                || b.is_ascii_whitespace()
                || matches!(b, b'@' | b'/' | b'\\' | b':' | b'?' | b'#')
        }) {
            return false;
        }
        if self
            .deny_hosts
            .iter()
            .any(|pat| git_cred_host_matches(pat, host))
        {
            return false;
        }
        self.allow_hosts
            .iter()
            .any(|pat| git_cred_host_matches(pat, host))
    }
}

/// Landlock compatibility configuration block in OpenShell policy files.
///
/// Retained for schema compatibility with `openshell` agent policy manifests.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LandlockConfig {
    /// Landlock compatibility mode (for example `"best_effort"`).
    #[serde(default)]
    pub compatibility: String,
}

/// Compute and file-descriptor resource caps for a sandbox instance.
///
/// Applied to Linux `systemd-run --user --scope` properties, OCI `rlimits`,
/// and macOS `sentrydarwin` CPU flags.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Maximum virtual CPUs allocated to the sandbox (default `4`).
    #[serde(default = "default_cpus")]
    pub cpus: u32,
    /// Maximum memory in MiB allocated to the sandbox (default `4096`).
    #[serde(default = "default_mem_mib")]
    pub mem_mib: u64,
    /// Maximum concurrent tasks/PIDs inside the sandbox (default `1024`).
    #[serde(default = "default_pids_max")]
    pub pids_max: u32,
    /// Soft and hard `RLIMIT_NOFILE` descriptor limit (default `65536`).
    #[serde(default = "default_nofile")]
    pub nofile: u64,
}

impl Default for ResourceLimits {
    /// Constructs default resource caps (`4` CPUs, `4096` MiB, `1024` PIDs, `65536` FDs).
    ///
    /// Matches the baseline sandbox profile expected by coding agents.
    fn default() -> Self {
        Self {
            cpus: default_cpus(),
            mem_mib: default_mem_mib(),
            pids_max: default_pids_max(),
            nofile: default_nofile(),
        }
    }
}

/// Hypervisor and security enforcement configuration for gVisor and `sentrydarwin`.
///
/// Controls platform backend, overlay mode, directfs, and proxy SNI/binary checks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GvisorConfig {
    /// Linux `runsc --platform` backend (`"systrap"`, `"kvm"`, or `"ptrace"`).
    #[serde(default = "default_linux_platform")]
    pub linux_platform: String,
    /// macOS `sentrydarwin` backend (`"hvf"`).
    #[serde(default = "default_macos_platform")]
    pub macos_platform: String,
    /// Root overlay backing mode (`"memory"`, `"self"`, or `"none"`).
    #[serde(default = "default_overlay")]
    pub overlay: String,
    /// Root filesystem mode (`"auto"`, `"host"`, or `"image"`).
    ///
    /// `"auto"` uses host-proxied zero-overlay mode on Linux (unless `--rootfs`
    /// is explicitly provided) and unpacked Linux ELF image mode on macOS.
    #[serde(default = "default_rootfs_mode")]
    pub rootfs_mode: String,
    /// Enables `runsc --directfs` / `sentrydarwin --directfs` fast I/O path.
    ///
    /// Defaults to `false` for security-first Gofer isolation; opt in explicitly
    /// when maximum filesystem throughput is needed.
    #[serde(default)]
    pub directfs: bool,
    /// Permits unprivileged user-namespace mapping inside rootless sandboxes.
    #[serde(default = "default_true")]
    pub allow_userns: bool,
    /// Enables guest Landlock ABI v1-v3 syscalls inside Linux gVisor Sentry (`--landlock=enabled`).
    #[serde(default = "default_true")]
    pub guest_landlock: bool,
    /// Enforces TLS ClientHello SNI matching on port 443 domain tunnels.
    #[serde(default = "default_true")]
    pub enforce_tls_sni: bool,
    /// Enforces per-binary allowlists declared in `network_policies`.
    #[serde(default = "default_true")]
    pub enforce_binary_identity: bool,
}

impl Default for GvisorConfig {
    /// Constructs default gVisor configuration with all security checks enabled.
    ///
    /// Defaults to `"systrap"` on Linux, `"hvf"` on macOS, `"memory"` overlay,
    /// and `directfs: false` (Gofer-mediated host filesystem I/O).
    fn default() -> Self {
        Self {
            linux_platform: default_linux_platform(),
            macos_platform: default_macos_platform(),
            overlay: default_overlay(),
            rootfs_mode: default_rootfs_mode(),
            directfs: false,
            allow_userns: true,
            guest_landlock: true,
            enforce_tls_sni: true,
            enforce_binary_identity: true,
        }
    }
}

/// Sandbox environment variable sanitization policy.
///
/// Only variables listed in `pass_through` or `set` (plus proxy/gshell runtime
/// variables) are injected into the sandboxed process.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvPolicy {
    /// Host environment variable names permitted to pass through into the guest.
    #[serde(default)]
    pub pass_through: Vec<String>,
    /// Explicit static `KEY -> VALUE` environment pairs set inside the guest.
    #[serde(default)]
    pub set: BTreeMap<String, String>,
}

/// Declarative host-to-guest bind mount declared under `filesystem_policy.mounts`.
///
/// Allows policies to expose multiple host paths in either read-only or read-write
/// mode alongside the active workspace and agent dot-directory.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyMount {
    /// Host path (absolute or `~/...` relative to caller `$HOME`).
    pub host: String,
    /// Normalized absolute destination path inside the guest sandbox.
    pub guest: String,
    /// Whether the mount is exposed read-only (`true`) or read-write (`false`, default).
    #[serde(default)]
    pub read_only: bool,
    /// When `true`, skip with a warning if `host` does not exist; default `false` fails loud.
    #[serde(default)]
    pub optional: bool,
}

/// How the parent repository root is mounted when launching inside a git worktree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GitParentRepoMount {
    /// Mount the parent repository root read-write (default; `.git/hooks` stays read-only and secret files are masked).
    #[default]
    ReadWrite,
    /// Mount the parent repository root read-only (active worktree remains read-write).
    ReadOnly,
    /// Do not mount the parent repository root (only `/workspace/.git-common` and the active worktree are mounted).
    None,
}

impl GitParentRepoMount {
    /// Returns the canonical lowercase string (`"rw"`, `"ro"`, or `"none"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadWrite => "rw",
            Self::ReadOnly => "ro",
            Self::None => "none",
        }
    }

    /// Parses a parent-repo mount mode (`rw`, `ro`, `none`, and common aliases).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "rw" | "read_write" | "read-write" => Ok(Self::ReadWrite),
            "ro" | "read_only" | "read-only" => Ok(Self::ReadOnly),
            "none" | "not-mounted" | "not_mounted" | "off" | "disabled" => Ok(Self::None),
            other => Err(format!(
                "invalid git_parent_repo_mount '{other}' (expected rw, ro, or none)"
            )),
        }
    }
}

impl Serialize for GitParentRepoMount {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for GitParentRepoMount {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Guest filesystem mount and masking rules.
///
/// Controls workdir mounting, declarative multi-host-path binds, read-only root
/// enforcement, git-hook masking, parent repo mounting for worktrees, and denied paths.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FilesystemPolicy {
    /// Whether the caller's working directory is bind-mounted into the sandbox.
    #[serde(default = "default_true")]
    pub include_workdir: bool,
    /// Absolute paths exposed read-only inside the guest.
    #[serde(default)]
    pub read_only: Vec<String>,
    /// Absolute paths exposed read-write inside the guest.
    #[serde(default)]
    pub read_write: Vec<String>,
    /// Absolute paths masked with an empty read-only `0000` tmpfs or `noexec` file bind.
    #[serde(default)]
    pub deny: Vec<String>,
    /// Declarative multi-host-path mounts exposed read-only or read-write.
    #[serde(default)]
    pub mounts: Vec<PolicyMount>,
    /// When `true` (or when `gvisor.overlay == "none"`), sets OCI `root.readonly: true`.
    #[serde(default)]
    pub read_only_root: bool,
    /// When `true` (default), masks `.git/hooks` and `.git-common/hooks` inside `/workspace`.
    #[serde(default = "default_true")]
    pub protect_git_hooks: bool,
    /// How the parent repository root is mounted when launching inside a git worktree (`rw`, `ro`, or `none`; default `rw`).
    #[serde(default)]
    pub git_parent_repo_mount: GitParentRepoMount,
}

impl Default for FilesystemPolicy {
    /// Constructs a default filesystem policy with `include_workdir` and git-hook protection on.
    ///
    /// Leaves path and declarative mount lists empty until populated by a manifest.
    fn default() -> Self {
        Self {
            include_workdir: true,
            read_only: Vec::new(),
            read_write: Vec::new(),
            deny: Vec::new(),
            mounts: Vec::new(),
            read_only_root: false,
            protect_git_hooks: true,
            git_parent_repo_mount: GitParentRepoMount::ReadWrite,
        }
    }
}

/// Named egress rule binding a set of destination endpoints to allowed binaries.
///
/// If `binaries` is empty, any authenticated guest binary may reach the rule's
/// matching endpoints.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkRule {
    /// Optional human-readable rule name used in audit logs and diagnostics.
    #[serde(default)]
    pub name: Option<String>,
    /// Permitted `(host, port)` destination endpoints for this rule.
    #[serde(default)]
    pub endpoints: Vec<EndpointRule>,
    /// Optional allowlist of guest executable paths permitted to use this rule.
    #[serde(default)]
    pub binaries: Vec<BinaryRule>,
}

/// Destination host/port pattern within a [`NetworkRule`].
///
/// `allow_private` defaults to `false` so SSRF protection blocks private and
/// loopback addresses unless explicitly opted in.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndpointRule {
    /// Exact hostname, IP literal, host-gateway alias, or `*.domain.tld` wildcard.
    pub host: String,
    /// Destination TCP port (`1..=65535`).
    pub port: u16,
    /// Explicitly permits private/loopback target IPs when set to `true`.
    #[serde(default)]
    pub allow_private: bool,
}

/// Executable path entry permitted to initiate connections under a [`NetworkRule`].
///
/// Supports Debian/Ubuntu usr-merge equivalence between `/usr/...` and `/...`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BinaryRule {
    /// Normalized absolute executable path inside the guest rootfs.
    pub path: String,
}

/// Host-side credential vault route binding a keychain secret to an L7 proxy path.
///
/// Active providers receive an opaque placeholder (`gshell-vault:<provider>`) and
/// local proxy base URL in the guest while `gshelld` injects the real header upstream.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialRule {
    /// Account name in the host OS keychain or `keys.env` fallback file.
    pub secret_key: String,
    /// Upstream base URL (`https://...`, or `http://...` only when `allow_private` is `true`).
    pub upstream_url: String,
    /// HTTP header name injected upstream (for example `"Authorization"` or `"x-api-key"`).
    pub inject_header: String,
    /// Optional prefix prepended to the real secret value (for example `"Bearer "`).
    #[serde(default)]
    pub inject_prefix: String,
    /// Optional guest environment variable set to the opaque vault placeholder.
    #[serde(default)]
    pub env_var: Option<String>,
    /// Optional guest environment variable set to the local proxy `/vault/<provider>` base URL.
    #[serde(default)]
    pub base_url_env: Option<String>,
    /// Optional normalized path suffix appended to the injected local proxy base URL.
    #[serde(default)]
    pub base_url_suffix: String,
    /// Explicitly permits `http://` upstreams and non-global resolved IPs when `true`.
    #[serde(default)]
    pub allow_private: bool,
    /// Optional allowlist of guest executable paths permitted to invoke this vault route.
    #[serde(default)]
    pub binaries: Vec<BinaryRule>,
}

/// Host-side authentication configuration for a declarative HTTP MCP server.
///
/// Keeps OAuth2 tokens and vault secrets strictly on the host; raw credentials
/// are never serialized into policy YAML or injected into sandbox environments.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpAuthConfig {
    /// Authentication mode (`"none"`, `"github_oauth2"`, `"google_oauth2"`, `"bearer_vault"`, `"oauth2_device"`, or `"oauth2_pkce"`).
    #[serde(default = "default_mcp_auth_mode")]
    pub mode: String,
    /// Optional host keychain / `keys.env` account key overriding the mode default.
    #[serde(default)]
    pub secret_key: Option<String>,
    /// Optional HTTP header name carrying the credential (defaults to `"Authorization"`).
    #[serde(default)]
    pub header: Option<String>,
    /// Optional prefix prepended to the secret value (defaults to `"Bearer "`).
    #[serde(default)]
    pub prefix: Option<String>,
    /// OAuth2 client identifier for RFC 8628 device flow or RFC 7636 PKCE login.
    #[serde(default)]
    pub client_id: Option<String>,
    /// HTTPS authorization endpoint for `oauth2_pkce` (optional override for `google_oauth2`).
    #[serde(default)]
    pub authorization_url: Option<String>,
    /// HTTPS device authorization endpoint for `oauth2_device`.
    #[serde(default)]
    pub device_authorization_url: Option<String>,
    /// HTTPS token endpoint for `oauth2_device`, `oauth2_pkce`, and refresh grants.
    #[serde(default)]
    pub token_url: Option<String>,
    /// OAuth2 scopes requested during device flow, PKCE, or Google Workspace login.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Optional GCP quota project ID sent via `x-goog-user-project` for `google_oauth2`.
    #[serde(default)]
    pub quota_project: Option<String>,
}

impl Default for McpAuthConfig {
    /// Constructs default unauthenticated MCP auth settings (`mode: "none"`).
    fn default() -> Self {
        Self {
            mode: default_mcp_auth_mode(),
            secret_key: None,
            header: None,
            prefix: None,
            client_id: None,
            authorization_url: None,
            device_authorization_url: None,
            token_url: None,
            scopes: Vec::new(),
            quota_project: None,
        }
    }
}

/// Optional per-MCP isolation tier enforced by `gshelld` when spawning an MCP server.
///
/// Defaults to [`Self::Host`] (Option 1 — unsandboxed host capability broker).
/// Option 2 ([`Self::Os`]) applies OS-native process confinement (Linux Landlock
/// or macOS Seatbelt). `gvisor` is intentionally unsupported for MCP servers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum McpIsolationMode {
    /// Option 1: run directly on the host with scrubbed environment allowlist (default).
    #[default]
    Host,
    /// Option 2: confine the process via OS-native Landlock (Linux/WSL2) or Seatbelt (macOS).
    Os,
}

impl McpIsolationMode {
    /// Returns the canonical lowercase string (`"host"` or `"os"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Os => "os",
        }
    }

    /// Parses `"host"` or `"os"`, rejecting unsupported modes including `"gvisor"`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "host" => Ok(Self::Host),
            "os" => Ok(Self::Os),
            other => Err(format!(
                "invalid MCP isolation mode '{other}' (expected 'host' or 'os'; gVisor is not supported for MCP servers)"
            )),
        }
    }
}

impl Serialize for McpIsolationMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for McpIsolationMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Optional OS-native confinement settings for a single [`McpServerRule`].
///
/// When omitted from policy or plugin manifests, `mode` defaults to
/// [`McpIsolationMode::Host`] so MCP servers remain fully host-accessible.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpIsolationConfig {
    /// Isolation tier (`"host"` default or `"os"`).
    #[serde(default)]
    pub mode: McpIsolationMode,
    /// Enforcement posture when OS confinement is unavailable (`"best_effort"` or `"hard_requirement"`).
    #[serde(default = "default_mcp_isolation_compatibility")]
    pub compatibility: String,
    /// Additional host paths permitted read-only under `mode: os`.
    #[serde(default)]
    pub fs_ro: Vec<String>,
    /// Additional host paths permitted read-write under `mode: os`.
    #[serde(default)]
    pub fs_rw: Vec<String>,
    /// Permits loopback socket connections when `allow_network` is `false` (default `true`).
    #[serde(default = "default_true")]
    pub allow_loopback: bool,
    /// Permits non-loopback outbound network access under `mode: os` (default `false`).
    #[serde(default)]
    pub allow_network: bool,
    /// Optional TCP connect port allowlist (`1..=65535`) enforced via Landlock ABI v4+ / Seatbelt.
    #[serde(default)]
    pub allow_tcp_ports: Vec<u16>,
}

impl Default for McpIsolationConfig {
    /// Defaults to unsandboxed Option 1 (`mode: Host`, `compatibility: "best_effort"`).
    fn default() -> Self {
        Self {
            mode: McpIsolationMode::Host,
            compatibility: default_mcp_isolation_compatibility(),
            fs_ro: Vec::new(),
            fs_rw: Vec::new(),
            allow_loopback: true,
            allow_network: false,
            allow_tcp_ports: Vec::new(),
        }
    }
}

/// Declarative host-bridged MCP server entry exposed over `ChannelPurpose::McpGateway`.
///
/// Supports remote hosted HTTP MCPs (`https://...`), local host HTTP MCPs
/// (`allow_private: true`), and local host `stdio` MCP executables.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpServerRule {
    /// Transport protocol (`"http"` or `"stdio"`).
    pub transport: String,
    /// Whether this server is enabled for sandbox registration (default `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Upstream MCP Streamable HTTP URL (required when `transport == "http"`).
    #[serde(default)]
    pub url: Option<String>,
    /// Absolute host executable path (required when `transport == "stdio"`).
    #[serde(default)]
    pub command: Option<String>,
    /// Positional arguments passed to the host `stdio` executable.
    #[serde(default)]
    pub args: Vec<String>,
    /// Non-secret static HTTP headers forwarded upstream (never `Authorization`).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Host-side authentication settings for HTTP MCP servers.
    #[serde(default)]
    pub auth: McpAuthConfig,
    /// Permits `http://` and loopback/RFC1918 private IPs (still blocks link-local/metadata).
    #[serde(default)]
    pub allow_private: bool,
    /// Sets `X-MCP-Readonly: true` on upstream HTTP MCP requests when supported.
    #[serde(default)]
    pub readonly: bool,
    /// Optional agent allowlist restricting which `--agent` sessions expose this server.
    #[serde(default)]
    pub agents: Vec<String>,
    /// Host environment variables forwarded into a host `stdio` MCP child process.
    #[serde(default)]
    pub env_pass_through: Vec<String>,
    /// Optional per-MCP isolation configuration (defaults to unsandboxed `host`).
    #[serde(default)]
    pub isolation: McpIsolationConfig,
    /// Optional inline JSON-RPC allowlist globs restricting exposed/callable MCP tools.
    #[serde(default)]
    pub allow_tools: Vec<String>,
    /// Optional inline JSON-RPC denylist globs taking precedence over `allow_tools`.
    #[serde(default)]
    pub deny_tools: Vec<String>,
}

/// Outcome of evaluating a proxy `CONNECT` target against a [`PolicyManifest`].
///
/// Carries the allow/deny decision, matched rule label, private-IP opt-in,
/// and a stable machine-readable reason string.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EgressCheckResult {
    /// Whether the connection is permitted by policy.
    pub allowed: bool,
    /// Name or key of the matching [`NetworkRule`], if allowed.
    pub matched_rule: Option<String>,
    /// Whether the matching endpoint explicitly permits private/non-global IPs.
    pub allow_private: bool,
    /// Diagnostic reason describing the policy decision.
    pub reason: String,
}

/// Returns `true` for serde defaults.
fn default_true() -> bool {
    true
}

/// Returns default CPU count (`4`).
fn default_cpus() -> u32 {
    4
}

/// Returns default memory limit in MiB (`4096`).
fn default_mem_mib() -> u64 {
    4096
}

/// Returns default maximum PIDs (`1024`).
fn default_pids_max() -> u32 {
    1024
}

/// Returns default `RLIMIT_NOFILE` (`65536`).
fn default_nofile() -> u64 {
    65536
}

/// Returns default Linux gVisor platform (`"systrap"`).
fn default_linux_platform() -> String {
    "systrap".to_string()
}

/// Returns default macOS hypervisor platform (`"hvf"`).
fn default_macos_platform() -> String {
    "hvf".to_string()
}

/// Returns default gVisor overlay mode (`"memory"`).
fn default_overlay() -> String {
    "memory".to_string()
}

/// Returns default rootfs mode (`"auto"`).
fn default_rootfs_mode() -> String {
    "auto".to_string()
}

/// Returns default MCP auth mode (`"none"`).
fn default_mcp_auth_mode() -> String {
    "none".to_string()
}

/// Returns default MCP OS isolation compatibility mode (`"best_effort"`).
fn default_mcp_isolation_compatibility() -> String {
    "best_effort".to_string()
}

/// Forbidden home-relative directory/file chains rejected in `isolation.fs_ro`/`fs_rw`.
pub const FORBIDDEN_MCP_HOME_PREFIXES: &[&[&str]] = &[
    &[".ssh"],
    &[".gnupg"],
    &[".aws"],
    &[".kube"],
    &[".config", "gshell"],
    &[".local", "share", "keyrings"],
    &[".netrc"],
    &[".git-credentials"],
    &[".docker", "config.json"],
];

/// Validates a host path declared under `mcp_servers.<name>.isolation.fs_ro`/`fs_rw`.
///
/// Rejects broad root/home paths, credential/key stores and any ancestor covering
/// them, and Windows DrvFS DPAPI/Credential Manager directories and their ancestors.
pub fn validate_mcp_isolation_path(raw: &str, ctx: &str) -> Result<(), String> {
    if !is_normalized_mcp_command_path(raw) {
        return Err(format!(
            "{ctx} '{raw}' must be a normalized absolute or ~/ path without '..'"
        ));
    }
    if matches!(raw, "/" | "~" | "~/" | "/home" | "/Users" | "/root")
        || raw == "/etc/shadow"
        || raw.starts_with("/etc/shadow/")
        || raw == "/etc/gshadow"
        || raw.starts_with("/etc/gshadow/")
    {
        return Err(format!(
            "{ctx} '{raw}' is too broad or sensitive for MCP OS isolation"
        ));
    }

    let home_rel_segs: Option<Vec<&str>> = if let Some(rest) = raw.strip_prefix("~/") {
        Some(rest.split('/').filter(|s| !s.is_empty()).collect())
    } else if let Some(home) = resolve_host_home_dir() {
        let home_s = home.to_string_lossy();
        let home_trimmed = home_s.trim_end_matches('/');
        if !home_trimmed.is_empty() {
            if raw == home_trimmed {
                return Err(format!(
                    "{ctx} '{raw}' must not expose the entire home directory"
                ));
            }
            raw.strip_prefix(home_trimmed)
                .and_then(|tail| tail.strip_prefix('/'))
                .map(|rel| rel.split('/').filter(|s| !s.is_empty()).collect())
        } else {
            None
        }
    } else {
        None
    };

    if let Some(segs) = home_rel_segs {
        if segs.is_empty() {
            return Err(format!(
                "{ctx} '{raw}' must not expose the entire home directory"
            ));
        }
        for forbidden in FORBIDDEN_MCP_HOME_PREFIXES {
            if segs.starts_with(forbidden) || forbidden.starts_with(segs.as_slice()) {
                return Err(format!(
                    "{ctx} '{raw}' covers sensitive path '~/{}'",
                    forbidden.join("/")
                ));
            }
        }
    }

    let lower_segs: Vec<String> = raw
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if lower_segs.len() >= 2
        && lower_segs[0] == "mnt"
        && lower_segs[1].len() == 1
        && lower_segs[1].as_bytes()[0].is_ascii_alphabetic()
    {
        let is_drvfs_blocked = match lower_segs.len() {
            2 => true,
            3 => lower_segs[2] == "users",
            4 => lower_segs[2] == "users",
            5 => lower_segs[2] == "users" && lower_segs[4] == "appdata",
            6 => {
                lower_segs[2] == "users"
                    && lower_segs[4] == "appdata"
                    && matches!(lower_segs[5].as_str(), "roaming" | "local")
            }
            7 => {
                lower_segs[2] == "users"
                    && lower_segs[4] == "appdata"
                    && matches!(lower_segs[5].as_str(), "roaming" | "local")
                    && lower_segs[6] == "microsoft"
            }
            _ => {
                lower_segs[2] == "users"
                    && lower_segs[4] == "appdata"
                    && matches!(lower_segs[5].as_str(), "roaming" | "local")
                    && lower_segs[6] == "microsoft"
                    && matches!(lower_segs[7].as_str(), "protect" | "credentials" | "crypto")
            }
        };
        if is_drvfs_blocked {
            return Err(format!(
                "{ctx} '{raw}' covers a protected Windows DrvFS credential path"
            ));
        }
    }

    Ok(())
}

/// Validates an MCP inline tool filter glob pattern (`1..=128` chars of `[A-Za-z0-9._:*?-]`).
pub fn validate_mcp_tool_glob(pattern: &str, ctx: &str) -> Result<(), String> {
    if pattern.is_empty() || pattern.len() > 128 {
        return Err(format!(
            "{ctx} '{pattern}' must be between 1 and 128 characters"
        ));
    }
    if !pattern
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'*' | b'?' | b'-'))
    {
        return Err(format!(
            "{ctx} '{pattern}' contains invalid characters (expected [A-Za-z0-9._:*?-])"
        ));
    }
    Ok(())
}

/// Validates a declarative MCP server identifier (`[A-Za-z0-9._-]{1,64}`, not `.`/`..`).
pub fn is_valid_mcp_server_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// Validates that a path is absolute, normalized, and free of `..` traversal.
///
/// Shared across policy validation, CLI mount parsing, and runtime compilation.
pub fn is_normalized_absolute_path(path: &str) -> bool {
    if path.is_empty() || !path.starts_with('/') || path.contains("//") {
        return false;
    }
    if path != "/" && path.ends_with('/') {
        return false;
    }
    path.split('/').all(|seg| seg != ".." && seg != ".")
}

/// Validates a `stdio` MCP command path (normalized absolute path or normalized `~/...` path).
pub fn is_normalized_mcp_command_path(path: &str) -> bool {
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    if is_normalized_absolute_path(path) {
        return true;
    }
    if let Some(rest) = path.strip_prefix("~/") {
        if rest.is_empty() {
            return false;
        }
        return is_normalized_absolute_path(&format!("/{rest}"));
    }
    false
}

/// Resolves the host user's home directory from `$HOME`, falling back to `getpwuid` on Unix.
#[allow(unsafe_code)] // Required for libc::geteuid/getpwuid fallback when $HOME is unset on Unix.
pub fn resolve_host_home_dir() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(home));
    }
    #[cfg(unix)]
    {
        use std::ffi::CStr;
        let euid = unsafe { libc::geteuid() };
        let pw = unsafe { libc::getpwuid(euid) };
        if !pw.is_null() {
            let dir_ptr = unsafe { (*pw).pw_dir };
            if !dir_ptr.is_null() {
                let cstr = unsafe { CStr::from_ptr(dir_ptr) };
                if let Ok(s) = cstr.to_str()
                    && !s.is_empty()
                {
                    return Some(PathBuf::from(s));
                }
            }
        }
    }
    None
}

/// Expands a leading `~/` prefix in an MCP `command` or `arg` using `home` (or host home).
pub fn expand_mcp_tilde_path(raw: &str, home: Option<&Path>) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(h) = home.map(Path::to_path_buf).or_else(resolve_host_home_dir)
    {
        return h.join(rest);
    }
    PathBuf::from(raw)
}

/// Validates a credential vault provider identifier (`[A-Za-z0-9_-]+`).
pub(crate) fn is_valid_provider_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Validates a host keychain / `keys.env` secret key identifier (`[A-Za-z0-9_.-]+`).
pub(crate) fn is_valid_secret_key_name(key: &str) -> bool {
    !key.is_empty()
        && key != "."
        && key != ".."
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

/// Validates a GCP quota project ID sent via `x-goog-user-project`.
fn is_valid_gcp_project_id(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    (1..=128).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// Validates an HTTP header field name against RFC 9110 token characters.
fn is_http_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Validates a POSIX environment variable identifier (`[A-Za-z_][A-Za-z0-9_]*`).
fn is_valid_env_var_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Parses an upstream base URL into `(scheme, host, port, base_path)`.
///
/// Rejects embedded credentials, queries, fragments, whitespace, and invalid ports.
pub(crate) fn parse_upstream_url(raw: &str) -> Result<(String, String, u16, String), String> {
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("upstream_url must be non-empty without control/whitespace chars".to_string());
    }
    if raw.contains('?') || raw.contains('#') {
        return Err("upstream_url must not contain query or fragment components".to_string());
    }
    let (scheme, rest) = if let Some(r) = raw.strip_prefix("https://") {
        ("https".to_string(), r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        ("http".to_string(), r)
    } else {
        return Err("upstream_url must start with https:// or http://".to_string());
    };
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err("upstream_url must include a non-empty host".to_string());
    }
    if authority.contains('@') {
        return Err("upstream_url must not embed userinfo credentials".to_string());
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = if let Some(ipv6_rest) = authority.strip_prefix('[') {
        let (addr, after) = ipv6_rest
            .split_once(']')
            .ok_or_else(|| "invalid IPv6 literal in upstream_url".to_string())?;
        if addr.is_empty() {
            return Err("upstream_url IPv6 host must be non-empty".to_string());
        }
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| "invalid port in upstream_url".to_string())?
        } else {
            return Err("invalid authority suffix in upstream_url".to_string());
        };
        (addr.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err("invalid host/port in upstream_url".to_string());
        }
        let port = p
            .parse::<u16>()
            .ok()
            .filter(|&v| v > 0)
            .ok_or_else(|| "invalid port in upstream_url".to_string())?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), default_port)
    };
    let base_path = if path_part == "/" {
        String::new()
    } else {
        path_part.trim_end_matches('/').to_string()
    };
    if !base_path.is_empty() && !is_normalized_absolute_path(&base_path) {
        return Err("upstream_url base path must be normalized without '..'".to_string());
    }
    Ok((scheme, host, port, base_path))
}

/// Validates an IP literal or IPv4/IPv6 CIDR notation (`ip/prefix`).
fn validate_cidr_or_ip(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw {
        return Err("CIDR/IP must be non-empty without surrounding whitespace".to_string());
    }
    if let Some((ip_s, pfx_s)) = raw.split_once('/') {
        let ip: IpAddr = ip_s
            .parse()
            .map_err(|_| format!("invalid IP address '{ip_s}' in CIDR '{raw}'"))?;
        let pfx: u8 = pfx_s
            .parse()
            .map_err(|_| format!("invalid prefix length '{pfx_s}' in CIDR '{raw}'"))?;
        let max_pfx = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if pfx > max_pfx {
            return Err(format!("CIDR '{raw}' prefix /{pfx} exceeds max /{max_pfx}"));
        }
        return Ok(());
    }
    raw.parse::<IpAddr>()
        .map(|_| ())
        .map_err(|_| format!("invalid IP literal '{raw}' (expected IP or IP/prefix CIDR)"))
}

/// Checks whether `target` IP string falls inside `pattern` (CIDR `ip/prefix` or IP literal).
fn cidr_matches(pattern: &str, norm_target: &str) -> bool {
    let Ok(target_ip) = norm_target.parse::<IpAddr>() else {
        return false;
    };
    if let Some((ip_s, pfx_s)) = pattern.trim().split_once('/') {
        let (Ok(net_ip), Ok(pfx)) = (ip_s.parse::<IpAddr>(), pfx_s.parse::<u8>()) else {
            return false;
        };
        return match (net_ip, target_ip) {
            (IpAddr::V4(net), IpAddr::V4(tgt)) if pfx <= 32 => {
                let mask = if pfx == 0 { 0u32 } else { !0u32 << (32 - pfx) };
                (u32::from(net) & mask) == (u32::from(tgt) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(tgt)) if pfx <= 128 => {
                let mask = if pfx == 0 {
                    0u128
                } else {
                    !0u128 << (128 - pfx)
                };
                (u128::from(net) & mask) == (u128::from(tgt) & mask)
            }
            _ => false,
        };
    }
    pattern
        .trim()
        .parse::<IpAddr>()
        .map(|ip| ip == target_ip)
        .unwrap_or(false)
}

/// Returns `true` when `norm_host` is a loopback, private, link-local, or host-gateway address.
fn is_private_or_loopback_target(norm_host: &str) -> bool {
    if is_host_gateway_alias(norm_host)
        || norm_host == "localhost"
        || norm_host.ends_with(".localhost")
    {
        return true;
    }
    match norm_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || ((v6.segments()[0] & 0xfe00) == 0xfc00)
                || ((v6.segments()[0] & 0xffc0) == 0xfe80)
        }
        Err(_) => false,
    }
}

/// Returns `true` when `binary_path` identifies a Playwright-driven browser binary.
fn is_playwright_binary(binary_path: Option<&str>, extra: &[BinaryRule]) -> bool {
    let Some(raw) = binary_path.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    if raw == "UNATTRIBUTED" {
        return false;
    }
    if !extra.is_empty() && binary_matches(extra, Some(raw), true) {
        return true;
    }
    let norm = canonicalize_usr_merge(raw);
    if norm.contains("/ms-playwright/") {
        return true;
    }
    let base = Path::new(&norm)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "chrome"
            | "chrome-headless-shell"
            | "chromium"
            | "chromium-browser"
            | "msedge"
            | "firefox"
            | "webkitwebprocess"
            | "webkitnetworkprocess"
    )
}

/// Validates an endpoint host pattern including `*.domain.tld` wildcard and CIDR rules.
fn validate_host_pattern(host: &str) -> Result<(), String> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed != host {
        return Err("host must be non-empty without surrounding whitespace".to_string());
    }
    if host.chars().any(char::is_whitespace) {
        return Err(format!("host '{host}' must not contain whitespace"));
    }
    if host.contains('/') {
        return validate_cidr_or_ip(host);
    }
    if host.contains('*') {
        let Some(rest) = host.strip_prefix("*.") else {
            return Err(format!(
                "invalid wildcard host '{host}': only leading '*.domain.tld' is permitted"
            ));
        };
        if rest.is_empty()
            || rest.contains('*')
            || !rest.contains('.')
            || rest.starts_with('.')
            || rest.ends_with('.')
            || rest.split('.').any(str::is_empty)
        {
            return Err(format!(
                "invalid wildcard host '{host}': must match '*.domain.tld'"
            ));
        }
    }
    Ok(())
}

/// Normalizes a hostname to lowercase ASCII without a single trailing dot.
fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let stripped = trimmed.strip_suffix('.').unwrap_or(trimmed);
    stripped.to_ascii_lowercase()
}

/// Returns `true` when `norm_host` names either OpenShell or gshell host gateway.
fn is_host_gateway_alias(norm_host: &str) -> bool {
    norm_host == "host.openshell.internal" || norm_host == "host.gshell.internal"
}

/// Normalizes a hostname for case-insensitive matching.
pub(crate) fn normalize_host_str(host: &str) -> String {
    normalize_host(host)
}

/// Checks whether a normalized target hostname matches a policy endpoint host pattern.
pub(crate) fn host_matches(pattern: &str, norm_target: &str) -> bool {
    let norm_pattern = normalize_host(pattern);
    if norm_pattern.contains('/') {
        return cidr_matches(&norm_pattern, norm_target);
    }
    if is_host_gateway_alias(&norm_pattern) && is_host_gateway_alias(norm_target) {
        return true;
    }
    if let Some(suffix) = norm_pattern.strip_prefix("*.") {
        if norm_target.len() <= suffix.len() + 1 {
            return false;
        }
        let prefix_len = norm_target.len() - suffix.len();
        return norm_target.ends_with(suffix) && norm_target.as_bytes()[prefix_len - 1] == b'.';
    }
    norm_pattern == norm_target
}

/// Canonicalizes usr-merge prefixes so `/usr/bin/X` and `/bin/X` compare equal.
fn canonicalize_usr_merge(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("/usr/bin/") {
        format!("/bin/{rest}")
    } else if let Some(rest) = path.strip_prefix("/usr/sbin/") {
        format!("/sbin/{rest}")
    } else if let Some(rest) = path.strip_prefix("/usr/lib/") {
        format!("/lib/{rest}")
    } else {
        path.to_string()
    }
}

/// Filters binary allowlist entries to exclude other agents and add staged paths.
fn filter_binaries_for_agent(bins: &[BinaryRule], agent: &AgentKind) -> Vec<BinaryRule> {
    if bins.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut saw_agent = false;
    for b in bins {
        match AgentKind::owner_of_binary_path(&b.path) {
            None => {
                if seen.insert(b.path.clone()) {
                    out.push(b.clone());
                }
            }
            Some(owner) if owner == *agent => {
                saw_agent = true;
                if seen.insert(b.path.clone()) {
                    out.push(b.clone());
                }
            }
            Some(_) => {}
        }
    }
    if saw_agent {
        for staged in agent.staged_binary_paths() {
            if seen.insert(staged.clone()) {
                out.push(BinaryRule { path: staged });
            }
        }
    }
    out
}

/// Checks whether the caller binary satisfies the rule's binary allowlist.
fn binary_matches(
    rule_binaries: &[BinaryRule],
    binary_path: Option<&str>,
    enforce_binary: bool,
) -> bool {
    if rule_binaries.is_empty() || !enforce_binary {
        return true;
    }
    let Some(raw) = binary_path else {
        return false;
    };
    if raw.is_empty() || raw == "UNATTRIBUTED" {
        return false;
    }
    let norm_caller = canonicalize_usr_merge(raw);
    rule_binaries.iter().any(|rule_bin| {
        rule_bin.path == raw || canonicalize_usr_merge(&rule_bin.path) == norm_caller
    })
}

impl PolicyManifest {
    /// Parses a [`PolicyManifest`] from a YAML string.
    ///
    /// Uses the built-in YAML parser and deserializes into strongly typed structs.
    pub fn from_yaml_str(raw: &str) -> Result<Self, String> {
        let value = parse_yaml(raw).map_err(|e| format!("failed to parse policy YAML: {e}"))?;
        serde_json::from_value(value).map_err(|e| format!("invalid policy schema: {e}"))
    }

    /// Reads and parses a [`PolicyManifest`] from a YAML file without extra overlays.
    ///
    /// Resolves any `extends:` chains declared inside `path` and fails loudly if
    /// the file cannot be read or contains invalid YAML/schema.
    pub fn from_yaml_file(path: &Path) -> Result<Self, String> {
        Self::load_with_overlays(path, &[])
    }

    /// Reads `path` and merges `overlays` in order using [`crate::layering::merge_policy_values`].
    ///
    /// Each file may declare `extends:` parent chains.
    pub fn load_with_overlays(path: &Path, overlays: &[PathBuf]) -> Result<Self, String> {
        let value = crate::layering::load_layered_yaml(
            path,
            overlays,
            crate::layering::merge_policy_values,
        )?;
        serde_json::from_value(value).map_err(|e| format!("invalid policy schema: {e}"))
    }

    /// Serializes this [`PolicyManifest`] into a canonical YAML string.
    ///
    /// Round-trips cleanly back through [`Self::from_yaml_str`].
    pub fn to_yaml_string(&self) -> Result<String, String> {
        let value = serde_json::to_value(self)
            .map_err(|e| format!("failed to serialize policy to JSON value: {e}"))?;
        Ok(to_yaml(&value))
    }

    /// Validates schema invariants, path normalization, wildcards, and limits.
    ///
    /// Returns `Ok(warnings)` when valid or `Err(errors)` listing all violations.
    pub fn validate(&self) -> Result<Vec<String>, Vec<String>> {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();

        if self.version != 1 {
            errors.push(format!(
                "unsupported policy version {} (expected 1)",
                self.version
            ));
        }

        for (label, paths) in [
            (
                "filesystem_policy.read_only",
                &self.filesystem_policy.read_only,
            ),
            (
                "filesystem_policy.read_write",
                &self.filesystem_policy.read_write,
            ),
            ("filesystem_policy.deny", &self.filesystem_policy.deny),
        ] {
            for p in paths {
                if !is_normalized_absolute_path(p) {
                    errors.push(format!(
                        "{label} path '{p}' must be a normalized absolute path without '..'"
                    ));
                }
            }
        }

        let mut seen_mount_guests: BTreeSet<String> = BTreeSet::new();
        for (idx, m) in self.filesystem_policy.mounts.iter().enumerate() {
            let host_has_ctrl = m.host.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n');
            let host_has_prefix =
                m.host.starts_with('/') || m.host == "~" || m.host.starts_with("~/");
            let host_has_parent = Path::new(&m.host)
                .components()
                .any(|c| matches!(c, Component::ParentDir));
            if m.host.is_empty() || host_has_ctrl || !host_has_prefix || host_has_parent {
                errors.push(format!(
                    "filesystem_policy.mounts[{idx}].host '{}' must be an absolute or '~/...' path without '..' or control characters",
                    m.host
                ));
            }
            if !is_normalized_absolute_path(&m.guest) || m.guest == "/" {
                errors.push(format!(
                    "filesystem_policy.mounts[{idx}].guest '{}' must be a normalized absolute path other than '/'",
                    m.guest
                ));
            } else if !seen_mount_guests.insert(m.guest.clone()) {
                errors.push(format!(
                    "filesystem_policy.mounts[{idx}].guest '{}' duplicates an earlier mount destination",
                    m.guest
                ));
            }
        }

        if let Some(ref ll) = self.landlock
            && !matches!(
                ll.compatibility.as_str(),
                "" | "best_effort"
                    | "hard_requirement"
                    | "enforced"
                    | "strict"
                    | "disabled"
                    | "off"
            )
        {
            errors.push(format!(
                    "invalid landlock.compatibility '{}' (expected best_effort, hard_requirement, enforced, strict, disabled, or off)",
                    ll.compatibility
                ));
        }

        if !matches!(
            self.gvisor.linux_platform.as_str(),
            "systrap" | "kvm" | "ptrace"
        ) {
            errors.push(format!(
                "invalid gvisor.linux_platform '{}' (expected systrap, kvm, or ptrace)",
                self.gvisor.linux_platform
            ));
        }
        if self.gvisor.macos_platform != "hvf" {
            errors.push(format!(
                "invalid gvisor.macos_platform '{}' (expected hvf)",
                self.gvisor.macos_platform
            ));
        }
        if !matches!(self.gvisor.overlay.as_str(), "memory" | "self" | "none") {
            errors.push(format!(
                "invalid gvisor.overlay '{}' (expected memory, self, or none)",
                self.gvisor.overlay
            ));
        }
        if !matches!(self.gvisor.rootfs_mode.as_str(), "auto" | "host" | "image") {
            errors.push(format!(
                "invalid gvisor.rootfs_mode '{}' (expected auto, host, or image)",
                self.gvisor.rootfs_mode
            ));
        }

        if self.resources.cpus < 1 {
            errors.push("resources.cpus must be >= 1".to_string());
        }
        if self.resources.mem_mib < 64 {
            errors.push("resources.mem_mib must be >= 64".to_string());
        }
        if self.resources.pids_max < 16 {
            errors.push("resources.pids_max must be >= 16".to_string());
        }
        if self.resources.nofile < 64 {
            errors.push("resources.nofile must be >= 64".to_string());
        }

        if self.network_policies.is_empty() {
            warnings.push("network_policies is empty; all egress will be denied".to_string());
        }

        for (rule_key, rule) in &self.network_policies {
            if rule.endpoints.is_empty() {
                warnings.push(format!("network_policies.{rule_key} has no endpoints"));
            }
            for (idx, ep) in rule.endpoints.iter().enumerate() {
                if let Err(msg) = validate_host_pattern(&ep.host) {
                    errors.push(format!(
                        "network_policies.{rule_key}.endpoints[{idx}]: {msg}"
                    ));
                }
                if ep.port < 1 {
                    errors.push(format!(
                        "network_policies.{rule_key}.endpoints[{idx}]: port must be >= 1"
                    ));
                }
            }
            for (idx, bin) in rule.binaries.iter().enumerate() {
                if !is_normalized_absolute_path(&bin.path) {
                    errors.push(format!(
                        "network_policies.{rule_key}.binaries[{idx}] path '{}' must be a normalized absolute path without '..'",
                        bin.path
                    ));
                }
            }
        }

        for (provider, rule) in &self.credentials {
            if !is_valid_provider_name(provider) {
                errors.push(format!(
                    "credentials.{provider}: provider name must match [A-Za-z0-9_-]+"
                ));
            }
            if !is_valid_secret_key_name(&rule.secret_key) {
                errors.push(format!(
                    "credentials.{provider}.secret_key '{}' must match [A-Za-z0-9_.-]+",
                    rule.secret_key
                ));
            }
            match parse_upstream_url(&rule.upstream_url) {
                Ok((scheme, _, _, _)) => {
                    if scheme == "http" && !rule.allow_private {
                        errors.push(format!(
                            "credentials.{provider}.upstream_url must use https:// unless allow_private is true"
                        ));
                    }
                }
                Err(msg) => {
                    errors.push(format!("credentials.{provider}.upstream_url: {msg}"));
                }
            }
            if !is_http_token(&rule.inject_header) {
                errors.push(format!(
                    "credentials.{provider}.inject_header '{}' must be a valid HTTP header token",
                    rule.inject_header
                ));
            }
            if rule
                .inject_prefix
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b == 0)
            {
                errors.push(format!(
                    "credentials.{provider}.inject_prefix must not contain CR, LF, or NUL bytes"
                ));
            }
            if let Some(ref ev) = rule.env_var
                && !is_valid_env_var_name(ev)
            {
                errors.push(format!(
                    "credentials.{provider}.env_var '{ev}' must be a valid env var name"
                ));
            }
            if let Some(ref bev) = rule.base_url_env
                && !is_valid_env_var_name(bev)
            {
                errors.push(format!(
                    "credentials.{provider}.base_url_env '{bev}' must be a valid env var name"
                ));
            }
            if !rule.base_url_suffix.is_empty()
                && (!is_normalized_absolute_path(&rule.base_url_suffix)
                    || rule.base_url_suffix.bytes().any(|b| b <= 0x20 || b == 0x7f))
            {
                errors.push(format!(
                    "credentials.{provider}.base_url_suffix '{}' must be a normalized absolute path",
                    rule.base_url_suffix
                ));
            }
            for (idx, bin) in rule.binaries.iter().enumerate() {
                if !is_normalized_absolute_path(&bin.path) {
                    errors.push(format!(
                        "credentials.{provider}.binaries[{idx}] path '{}' must be a normalized absolute path without '..'",
                        bin.path
                    ));
                }
            }
        }

        for (name, rule) in &self.mcp_servers {
            if !is_valid_mcp_server_name(name) {
                errors.push(format!(
                    "mcp_servers.{name}: invalid server name (expected 1..=64 of [A-Za-z0-9._-], not '.' or '..')"
                ));
            }
            match rule.transport.as_str() {
                "http" => {
                    if rule.command.is_some() {
                        errors.push(format!(
                            "mcp_servers.{name}.command must not be set when transport is 'http'"
                        ));
                    }
                    match rule.url {
                        Some(ref raw_url) => match parse_upstream_url(raw_url) {
                            Ok((scheme, _, _, _)) => {
                                if scheme == "http" && !rule.allow_private {
                                    errors.push(format!(
                                        "mcp_servers.{name}.url must use https:// unless allow_private is true"
                                    ));
                                }
                            }
                            Err(err) => errors.push(format!("mcp_servers.{name}.url: {err}")),
                        },
                        None => errors.push(format!(
                            "mcp_servers.{name}.url is required when transport is 'http'"
                        )),
                    }
                    for (hdr_name, hdr_val) in &rule.headers {
                        if !is_http_token(hdr_name) {
                            errors.push(format!(
                                "mcp_servers.{name}.headers.'{hdr_name}' must be a valid HTTP header token"
                            ));
                        }
                        if hdr_name.eq_ignore_ascii_case("authorization") {
                            errors.push(format!(
                                "mcp_servers.{name}.headers.'{hdr_name}' is forbidden; configure credentials via auth: instead"
                            ));
                        }
                        if hdr_val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                            errors.push(format!(
                                "mcp_servers.{name}.headers.'{hdr_name}' value must not contain CR, LF, or NUL bytes"
                            ));
                        }
                    }
                }
                "stdio" => {
                    if rule.url.is_some() {
                        errors.push(format!(
                            "mcp_servers.{name}.url must not be set when transport is 'stdio'"
                        ));
                    }
                    match rule.command {
                        Some(ref cmd) => {
                            if !is_normalized_mcp_command_path(cmd) {
                                errors.push(format!(
                                    "mcp_servers.{name}.command '{cmd}' must be a normalized absolute or ~/ path without '..'"
                                ));
                            }
                        }
                        None => errors.push(format!(
                            "mcp_servers.{name}.command is required when transport is 'stdio'"
                        )),
                    }
                    for (idx, var_name) in rule.env_pass_through.iter().enumerate() {
                        if !is_valid_env_var_name(var_name) {
                            errors.push(format!(
                                "mcp_servers.{name}.env_pass_through[{idx}] '{var_name}' must be a valid env var name"
                            ));
                        }
                    }
                }
                other => {
                    errors.push(format!(
                        "mcp_servers.{name}.transport '{other}' is invalid (expected 'http' or 'stdio')"
                    ));
                }
            }

            if let Some(ref sk) = rule.auth.secret_key
                && !is_valid_secret_key_name(sk)
            {
                errors.push(format!(
                    "mcp_servers.{name}.auth.secret_key '{sk}' must match [A-Za-z0-9_.-]+"
                ));
            }
            if let Some(ref hdr) = rule.auth.header
                && !is_http_token(hdr)
            {
                errors.push(format!(
                    "mcp_servers.{name}.auth.header '{hdr}' must be a valid HTTP header token"
                ));
            }
            if let Some(ref pfx) = rule.auth.prefix
                && pfx.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
            {
                errors.push(format!(
                    "mcp_servers.{name}.auth.prefix must not contain CR, LF, or NUL bytes"
                ));
            }
            if let Some(ref proj) = rule.auth.quota_project
                && !is_valid_gcp_project_id(proj)
            {
                errors.push(format!(
                    "mcp_servers.{name}.auth.quota_project '{proj}' must be a valid GCP project ID"
                ));
            }
            if let Some(ref u) = rule.auth.authorization_url {
                match parse_upstream_url(u) {
                    Ok((scheme, _, _, _)) if scheme == "https" => {}
                    Ok(_) => errors.push(format!(
                        "mcp_servers.{name}.auth.authorization_url must use https://"
                    )),
                    Err(err) => {
                        errors.push(format!("mcp_servers.{name}.auth.authorization_url: {err}"))
                    }
                }
            }
            match rule.auth.mode.as_str() {
                "none" | "github_oauth2" => {}
                "google_oauth2" => {
                    if let Some(ref u) = rule.auth.token_url {
                        match parse_upstream_url(u) {
                            Ok((scheme, _, _, _)) if scheme == "https" => {}
                            Ok(_) => errors.push(format!(
                                "mcp_servers.{name}.auth.token_url must use https://"
                            )),
                            Err(err) => {
                                errors.push(format!("mcp_servers.{name}.auth.token_url: {err}"))
                            }
                        }
                    }
                }
                "bearer_vault" => {
                    if rule
                        .auth
                        .secret_key
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                    {
                        errors.push(format!(
                            "mcp_servers.{name}.auth.secret_key is required when auth.mode is 'bearer_vault'"
                        ));
                    }
                }
                "oauth2_device" => {
                    if rule
                        .auth
                        .client_id
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                    {
                        errors.push(format!(
                            "mcp_servers.{name}.auth.client_id is required when auth.mode is 'oauth2_device'"
                        ));
                    }
                    for (field, val_opt) in [
                        (
                            "device_authorization_url",
                            &rule.auth.device_authorization_url,
                        ),
                        ("token_url", &rule.auth.token_url),
                    ] {
                        match val_opt {
                            Some(u) => match parse_upstream_url(u) {
                                Ok((scheme, _, _, _)) if scheme == "https" => {}
                                Ok(_) => errors.push(format!(
                                    "mcp_servers.{name}.auth.{field} must use https://"
                                )),
                                Err(err) => errors.push(format!(
                                    "mcp_servers.{name}.auth.{field}: {err}"
                                )),
                            },
                            None => errors.push(format!(
                                "mcp_servers.{name}.auth.{field} is required when auth.mode is 'oauth2_device'"
                            )),
                        }
                    }
                }
                "oauth2_pkce" => {
                    if rule
                        .auth
                        .client_id
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                    {
                        errors.push(format!(
                            "mcp_servers.{name}.auth.client_id is required when auth.mode is 'oauth2_pkce'"
                        ));
                    }
                    if rule.auth.authorization_url.is_none() {
                        errors.push(format!(
                            "mcp_servers.{name}.auth.authorization_url is required when auth.mode is 'oauth2_pkce'"
                        ));
                    }
                    match rule.auth.token_url {
                        Some(ref u) => match parse_upstream_url(u) {
                            Ok((scheme, _, _, _)) if scheme == "https" => {}
                            Ok(_) => errors.push(format!(
                                "mcp_servers.{name}.auth.token_url must use https://"
                            )),
                            Err(err) => {
                                errors.push(format!("mcp_servers.{name}.auth.token_url: {err}"))
                            }
                        },
                        None => errors.push(format!(
                            "mcp_servers.{name}.auth.token_url is required when auth.mode is 'oauth2_pkce'"
                        )),
                    }
                }
                other => {
                    errors.push(format!(
                        "mcp_servers.{name}.auth.mode '{other}' is invalid (expected none, github_oauth2, google_oauth2, bearer_vault, oauth2_device, or oauth2_pkce)"
                    ));
                }
            }

            for (idx, ag) in rule.agents.iter().enumerate() {
                if let Err(err) = AgentKind::parse(ag) {
                    errors.push(format!("mcp_servers.{name}.agents[{idx}]: {err}"));
                }
            }

            if !matches!(
                rule.isolation.compatibility.as_str(),
                "best_effort" | "hard_requirement"
            ) {
                errors.push(format!(
                    "mcp_servers.{name}.isolation.compatibility '{}' is invalid (expected 'best_effort' or 'hard_requirement')",
                    rule.isolation.compatibility
                ));
            }
            for (idx, p) in rule.isolation.fs_ro.iter().enumerate() {
                if let Err(err) = validate_mcp_isolation_path(
                    p,
                    &format!("mcp_servers.{name}.isolation.fs_ro[{idx}]"),
                ) {
                    errors.push(err);
                }
            }
            for (idx, p) in rule.isolation.fs_rw.iter().enumerate() {
                if let Err(err) = validate_mcp_isolation_path(
                    p,
                    &format!("mcp_servers.{name}.isolation.fs_rw[{idx}]"),
                ) {
                    errors.push(err);
                }
            }
            for (idx, &port) in rule.isolation.allow_tcp_ports.iter().enumerate() {
                if port == 0 {
                    errors.push(format!(
                        "mcp_servers.{name}.isolation.allow_tcp_ports[{idx}] must be 1..=65535"
                    ));
                }
            }
            for (idx, pat) in rule.allow_tools.iter().enumerate() {
                if let Err(err) =
                    validate_mcp_tool_glob(pat, &format!("mcp_servers.{name}.allow_tools[{idx}]"))
                {
                    errors.push(err);
                }
            }
            for (idx, pat) in rule.deny_tools.iter().enumerate() {
                if let Err(err) =
                    validate_mcp_tool_glob(pat, &format!("mcp_servers.{name}.deny_tools[{idx}]"))
                {
                    errors.push(err);
                }
            }
        }

        for pat in self.kubernetes.contexts.keys() {
            if !is_valid_kube_context_pattern(pat) {
                errors.push(format!(
                    "kubernetes.contexts.'{pat}' must be 1..=256 chars without whitespace, CR, LF, or NUL"
                ));
            }
        }

        for (idx, pat) in self.playwright.allow_cidrs.iter().enumerate() {
            if let Err(msg) = validate_cidr_or_ip(pat) {
                errors.push(format!("playwright.allow_cidrs[{idx}]: {msg}"));
            }
        }
        for (idx, pat) in self.playwright.deny_cidrs.iter().enumerate() {
            if let Err(msg) = validate_host_pattern(pat) {
                errors.push(format!("playwright.deny_cidrs[{idx}]: {msg}"));
            }
        }
        for (idx, pat) in self.playwright.allow_fqdns.iter().enumerate() {
            if pat.contains('/') {
                errors.push(format!(
                    "playwright.allow_fqdns[{idx}] '{pat}' must be an FQDN or '*.domain.tld', not a CIDR (use playwright.allow_cidrs)"
                ));
            } else if let Err(msg) = validate_host_pattern(pat) {
                errors.push(format!("playwright.allow_fqdns[{idx}]: {msg}"));
            }
        }
        for (idx, &port) in self.playwright.allow_ports.iter().enumerate() {
            if port == 0 {
                errors.push(format!("playwright.allow_ports[{idx}] must be 1..=65535"));
            }
        }
        for (idx, bin) in self.playwright.binaries.iter().enumerate() {
            if !is_normalized_absolute_path(&bin.path) {
                errors.push(format!(
                    "playwright.binaries[{idx}] path '{}' must be a normalized absolute path without '..'",
                    bin.path
                ));
            }
        }

        for (field, list) in [
            ("orca_bot.allow_methods", &self.orca_bot.allow_methods),
            ("orca_bot.deny_methods", &self.orca_bot.deny_methods),
            ("orca_bot.allow_mcp_ids", &self.orca_bot.allow_mcp_ids),
            ("orca_bot.deny_mcp_ids", &self.orca_bot.deny_mcp_ids),
        ] {
            for (idx, pat) in list.iter().enumerate() {
                if !is_valid_orca_pattern(pat) {
                    errors.push(format!(
                        "{field}[{idx}] '{pat}' must be 1..=128 printable ASCII chars without whitespace"
                    ));
                }
            }
        }

        for (field, list) in [
            (
                "git_credentials.allow_hosts",
                &self.git_credentials.allow_hosts,
            ),
            (
                "git_credentials.deny_hosts",
                &self.git_credentials.deny_hosts,
            ),
        ] {
            for (idx, pat) in list.iter().enumerate() {
                if !is_valid_git_cred_host_pattern(pat) {
                    errors.push(format!(
                        "{field}[{idx}] '{pat}' must be a valid hostname or '*.suffix' pattern"
                    ));
                }
            }
        }

        if errors.is_empty() {
            Ok(warnings)
        } else {
            Err(errors)
        }
    }

    /// Returns a copy of this policy narrowed to a single active coding agent.
    ///
    /// Keeps only rule keys, `model_providers` hosts, and credential providers
    /// permitted for `agent`, removes other agents' binary paths, and appends
    /// `agent.staged_binary_paths()` when an allowlist already references `agent`.
    pub fn scoped_for_agent(&self, agent: AgentKind) -> Self {
        let mut scoped = self.clone();

        let mut net_rules = BTreeMap::new();
        for (key, rule) in &self.network_policies {
            if !agent.allows_network_rule_key(key) {
                continue;
            }
            let mut filtered = rule.clone();
            if key == "model_providers" {
                filtered
                    .endpoints
                    .retain(|ep| agent.allows_model_provider_host(&ep.host));
            }
            filtered.binaries = filter_binaries_for_agent(&rule.binaries, &agent);
            net_rules.insert(key.clone(), filtered);
        }
        scoped.network_policies = net_rules;

        let mut cred_rules = BTreeMap::new();
        for (provider, rule) in &self.credentials {
            if !agent.allows_credential_provider(provider) {
                continue;
            }
            let mut filtered = rule.clone();
            filtered.binaries = filter_binaries_for_agent(&rule.binaries, &agent);
            cred_rules.insert(provider.clone(), filtered);
        }
        scoped.credentials = cred_rules;

        let mut mcp_rules = BTreeMap::new();
        for (name, rule) in &self.mcp_servers {
            let allowed = rule.agents.is_empty()
                || rule
                    .agents
                    .iter()
                    .any(|a| AgentKind::parse(a).ok().as_ref() == Some(&agent));
            if allowed {
                mcp_rules.insert(name.clone(), rule.clone());
            }
        }
        scoped.mcp_servers = mcp_rules;

        scoped
    }

    /// Returns all enabled declarative MCP servers configured in this policy.
    pub fn enabled_mcp_servers(&self) -> BTreeMap<String, McpServerRule> {
        self.mcp_servers
            .iter()
            .filter(|(_, rule)| rule.enabled)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// Appends validated host binary path aliases to rules that already allow the basename.
    ///
    /// Rejects non-normalized paths, paths under writable/pseudo guest prefixes, and
    /// unselected agent basenames when `active_agent` is set. Never widens empty
    /// `binaries:` lists or rules that do not already permit that basename.
    /// Returns the number of newly inserted alias entries across all rules.
    pub fn apply_binary_aliases(
        &mut self,
        aliases: &BTreeMap<String, Vec<String>>,
        active_agent: Option<AgentKind>,
    ) -> usize {
        if aliases.is_empty() {
            return 0;
        }
        const BLOCKED_PREFIXES: &[&str] = &[
            "/workspace",
            "/tmp",
            "/var/tmp",
            "/sandbox",
            "/root",
            "/dev",
            "/run",
            "/proc",
            "/sys",
        ];
        let mut filtered: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for (basename, paths) in aliases {
            if let Some(ref active) = active_agent
                && let Ok(other) = AgentKind::parse(basename)
                && &other != active
            {
                continue;
            }
            let valid_paths: Vec<String> = paths
                .iter()
                .filter(|p| {
                    if !is_normalized_absolute_path(p) {
                        return false;
                    }
                    !BLOCKED_PREFIXES.iter().any(|pref| {
                        p.as_str() == *pref
                            || p.strip_prefix(pref)
                                .map(|rest| rest.starts_with('/'))
                                .unwrap_or(false)
                    })
                })
                .cloned()
                .collect();
            if !valid_paths.is_empty() {
                filtered.insert(basename.as_str(), valid_paths);
            }
        }
        if filtered.is_empty() {
            return 0;
        }

        let mut applied = 0usize;
        let mut apply_list = |binaries: &mut Vec<BinaryRule>| {
            if binaries.is_empty() {
                return;
            }
            let existing_basenames: BTreeSet<String> = binaries
                .iter()
                .filter_map(|b| Path::new(&b.path).file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .collect();
            let mut seen_paths: BTreeSet<String> =
                binaries.iter().map(|b| b.path.clone()).collect();
            for base in &existing_basenames {
                if let Some(extra_paths) = filtered.get(base.as_str()) {
                    for ep in extra_paths {
                        if seen_paths.insert(ep.clone()) {
                            binaries.push(BinaryRule { path: ep.clone() });
                            applied += 1;
                        }
                    }
                }
            }
        };

        for rule in self.network_policies.values_mut() {
            apply_list(&mut rule.binaries);
        }
        for rule in self.credentials.values_mut() {
            apply_list(&mut rule.binaries);
        }
        applied
    }

    /// Evaluates whether a guest binary may use the named credential vault provider.
    ///
    /// Returns the matching [`CredentialRule`] or a machine-readable denial reason
    /// (`"vault_unknown_provider"` or `"vault_binary_denied"`).
    pub fn check_credential_access(
        &self,
        provider: &str,
        binary_path: Option<&str>,
        enforce_binary: bool,
    ) -> Result<&CredentialRule, String> {
        let rule = self
            .credentials
            .get(provider)
            .ok_or_else(|| "vault_unknown_provider".to_string())?;
        if !binary_matches(&rule.binaries, binary_path, enforce_binary) {
            return Err("vault_binary_denied".to_string());
        }
        Ok(rule)
    }

    /// Evaluates whether an outbound TCP `CONNECT` request is allowed by policy.
    ///
    /// Checks host/port rules (including `*.domain.tld` wildcards and host-gateway
    /// aliases) and optionally enforces binary path allowlists with usr-merge parity.
    pub fn check_egress(
        &self,
        host: &str,
        port: u16,
        binary_path: Option<&str>,
        enforce_binary: bool,
    ) -> EgressCheckResult {
        let norm_host = normalize_host(host);
        if norm_host.is_empty() || port == 0 {
            return EgressCheckResult {
                allowed: false,
                matched_rule: None,
                allow_private: false,
                reason: "invalid_target".to_string(),
            };
        }

        if self.playwright.enabled && is_playwright_binary(binary_path, &self.playwright.binaries) {
            if self
                .playwright
                .deny_cidrs
                .iter()
                .any(|pat| host_matches(pat, &norm_host))
            {
                return EgressCheckResult {
                    allowed: false,
                    matched_rule: Some("playwright".to_string()),
                    allow_private: false,
                    reason: "playwright_denied".to_string(),
                };
            }
            let port_allowed = if self.playwright.allow_ports.is_empty() {
                port == 80 || port == 443
            } else {
                self.playwright.allow_ports.contains(&port)
            };
            if !port_allowed {
                return EgressCheckResult {
                    allowed: false,
                    matched_rule: None,
                    allow_private: false,
                    reason: "playwright_port_not_allowed".to_string(),
                };
            }
            let cidr_ok = self
                .playwright
                .allow_cidrs
                .iter()
                .any(|pat| cidr_matches(pat, &norm_host));
            let fqdn_ok = self
                .playwright
                .allow_fqdns
                .iter()
                .any(|pat| host_matches(pat, &norm_host));
            if cidr_ok || fqdn_ok {
                return EgressCheckResult {
                    allowed: true,
                    matched_rule: Some("playwright".to_string()),
                    allow_private: is_private_or_loopback_target(&norm_host),
                    reason: "allowed".to_string(),
                };
            }
            return EgressCheckResult {
                allowed: false,
                matched_rule: None,
                allow_private: false,
                reason: "playwright_no_matching_rule".to_string(),
            };
        }

        let mut endpoint_matched_but_binary_denied = false;

        for (rule_key, rule) in &self.network_policies {
            let rule_label = rule
                .name
                .as_ref()
                .filter(|n| !n.is_empty())
                .cloned()
                .unwrap_or_else(|| rule_key.clone());

            for ep in &rule.endpoints {
                if ep.port == port && host_matches(&ep.host, &norm_host) {
                    if binary_matches(&rule.binaries, binary_path, enforce_binary) {
                        return EgressCheckResult {
                            allowed: true,
                            matched_rule: Some(rule_label),
                            allow_private: ep.allow_private,
                            reason: "allowed".to_string(),
                        };
                    }
                    endpoint_matched_but_binary_denied = true;
                }
            }
        }

        let reason = if endpoint_matched_but_binary_denied {
            "binary_not_allowed".to_string()
        } else {
            "no_matching_rule".to_string()
        };

        EgressCheckResult {
            allowed: false,
            matched_rule: None,
            allow_private: false,
            reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_parse_and_validate_unmodified_openshell_policy() {
        let sample = "\
version: 1
filesystem_policy:
  include_workdir: true
  read_only_root: false
  protect_git_hooks: true
network_policies:
  model_providers:
    name: model-providers
    endpoints:
      - host: api.anthropic.com
        port: 443
    binaries:
      - path: /usr/bin/curl
  github:
    name: github
    endpoints:
      - host: api.github.com
        port: 443
    binaries:
      - path: /usr/bin/curl
";
        let manifest = PolicyManifest::from_yaml_str(sample).expect("parse openshell policy");
        let warnings = manifest.validate().expect("validate openshell policy");
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert_eq!(manifest.version, 1);
        assert!(manifest.filesystem_policy.include_workdir);
        assert!(manifest.filesystem_policy.mounts.is_empty());
        assert!(manifest.filesystem_policy.protect_git_hooks);
        assert!(!manifest.filesystem_policy.read_only_root);
        assert!(!manifest.gvisor.directfs);
        assert!(manifest.network_policies.contains_key("model_providers"));
        assert!(manifest.network_policies.contains_key("github"));

        let res = manifest.check_egress("api.anthropic.com", 443, Some("/usr/bin/curl"), true);
        assert!(res.allowed);
        assert_eq!(res.matched_rule.as_deref(), Some("model-providers"));

        // Verify usr-merge equivalence on /bin/curl -> /usr/bin/curl.
        let res_usr = manifest.check_egress("api.github.com", 443, Some("/bin/curl"), true);
        assert!(res_usr.allowed);

        // Unlisted binary denied when enforce_binary = true.
        let denied_bin = manifest.check_egress("api.github.com", 443, Some("/usr/bin/nc"), true);
        assert!(!denied_bin.allowed);
        assert_eq!(denied_bin.reason, "binary_not_allowed");
    }

    #[test]
    fn test_extra_openshell_fields_ignored_and_yaml_round_trip() {
        let raw = r#"
version: 1
network_policies:
  custom:
    name: custom-rule
    enforcement: enforce
    endpoints:
      - host: api.example.com
        port: 443
        protocol: rest
        access: read-only
        rules:
          - allow: GET /v1/*
    binaries:
      - path: /usr/bin/curl
"#;
        let parsed = PolicyManifest::from_yaml_str(raw).expect("parse with extra fields");
        parsed.validate().expect("validate");
        let serialized = parsed.to_yaml_string().expect("serialize");
        let reparsed = PolicyManifest::from_yaml_str(&serialized).expect("reparse");
        assert_eq!(parsed, reparsed);
    }

    #[test]
    fn test_wildcard_host_gateway_and_binary_rules() {
        let raw = r#"
version: 1
network_policies:
  wild:
    endpoints:
      - host: "*.example.com"
        port: 443
      - host: host.openshell.internal
        port: 8080
        allow_private: true
    binaries:
      - path: /usr/bin/python3
"#;
        let p = PolicyManifest::from_yaml_str(raw).expect("parse");
        p.validate().expect("valid");

        // Wildcard matches subdomains (case-insensitive, optional trailing dot), not apex.
        assert!(
            p.check_egress("API.Example.COM.", 443, Some("/usr/bin/python3"), true)
                .allowed
        );
        assert!(
            p.check_egress("a.b.example.com", 443, Some("/bin/python3"), true)
                .allowed
        );
        assert!(
            !p.check_egress("example.com", 443, Some("/usr/bin/python3"), true)
                .allowed
        );
        assert!(
            !p.check_egress("badexample.com", 443, Some("/usr/bin/python3"), true)
                .allowed
        );

        // Host gateway alias equivalence.
        let gw = p.check_egress("host.gshell.internal", 8080, Some("/usr/bin/python3"), true);
        assert!(gw.allowed);
        assert!(gw.allow_private);

        // Unattributed or missing binary rejected when enforce_binary = true.
        assert!(!p.check_egress("api.example.com", 443, None, true).allowed);
        assert!(
            !p.check_egress("api.example.com", 443, Some("UNATTRIBUTED"), true)
                .allowed
        );
        assert!(
            !p.check_egress("api.example.com", 443, Some(""), true)
                .allowed
        );
        // Allowed when enforce_binary = false.
        assert!(p.check_egress("api.example.com", 443, None, false).allowed);
    }

    #[test]
    fn test_validation_rejects_bad_paths_wildcards_ports_and_limits() {
        let raw = r#"
version: 2
filesystem_policy:
  read_only:
    - relative/path
    - /etc/../shadow
resources:
  cpus: 0
  mem_mib: 32
  pids_max: 4
  nofile: 16
gvisor:
  linux_platform: qemu
  macos_platform: vz
  overlay: overlayfs
network_policies:
  bad:
    endpoints:
      - host: "*"
        port: 0
      - host: "foo*.example.com"
        port: 443
    binaries:
      - path: /usr/bin/../bin/curl
"#;
        let p = PolicyManifest::from_yaml_str(raw).expect("parse");
        let errs = p.validate().expect_err("should fail validation");
        assert!(errs.iter().any(|e| e.contains("version 2")));
        assert!(errs.iter().any(|e| e.contains("relative/path")));
        assert!(errs.iter().any(|e| e.contains("/etc/../shadow")));
        assert!(errs.iter().any(|e| e.contains("cpus")));
        assert!(errs.iter().any(|e| e.contains("mem_mib")));
        assert!(errs.iter().any(|e| e.contains("pids_max")));
        assert!(errs.iter().any(|e| e.contains("nofile")));
        assert!(errs.iter().any(|e| e.contains("linux_platform")));
        assert!(errs.iter().any(|e| e.contains("macos_platform")));
        assert!(errs.iter().any(|e| e.contains("overlay")));
        assert!(errs.iter().any(|e| e.contains("wildcard host '*'")));
        assert!(errs.iter().any(|e| e.contains("port must be >= 1")));
        assert!(errs.iter().any(|e| e.contains("foo*.example.com")));
        assert!(errs.iter().any(|e| e.contains("/usr/bin/../bin/curl")));
    }

    #[test]
    fn test_parse_and_validate_repo_gshell_agent_policy() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/config/gshell/agent-policy.yaml");
        let manifest = PolicyManifest::from_yaml_file(&path).expect("parse minimal gshell policy");
        let warnings = manifest.validate().expect("validate minimal gshell policy");
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert!(!manifest.network_policies.contains_key("penguintech_cloud"));
        assert!(!manifest.network_policies.contains_key("aa_edge"));
        assert!(manifest.filesystem_policy.mounts.is_empty());
        for var in ["TERM_PROGRAM", "LC_CTYPE", "CLAUDE_CODE_NO_FLICKER"] {
            assert!(
                manifest.env.pass_through.iter().any(|v| v == var),
                "missing expected env.pass_through entry: {var}"
            );
        }

        let searx = manifest.check_egress(
            "host.openshell.internal",
            18888,
            Some("/usr/bin/curl"),
            true,
        );
        assert!(searx.allowed);
        assert!(searx.allow_private);

        assert!(manifest.credentials.contains_key("anthropic"));
        assert!(manifest.credentials.contains_key("openai"));
        assert!(manifest.credentials.contains_key("gemini"));
        assert!(manifest.credentials.contains_key("github"));
        assert!(manifest.credentials["github"].env_var.is_none());
        assert!(manifest.mcp_servers.contains_key("github"));
        let gh_mcp = &manifest.mcp_servers["github"];
        assert_eq!(gh_mcp.transport, "http");
        assert_eq!(
            gh_mcp.url.as_deref(),
            Some("https://api.githubcopilot.com/mcp/")
        );
        assert_eq!(gh_mcp.auth.mode, "github_oauth2");
        assert!(
            manifest
                .check_egress(
                    "github.com",
                    443,
                    Some("/usr/lib/git-core/git-remote-https"),
                    true
                )
                .allowed
        );
        assert!(
            manifest
                .check_egress(
                    "github.com",
                    443,
                    Some("/lib/git-core/git-remote-http"),
                    true
                )
                .allowed
        );
        assert!(
            manifest
                .check_credential_access("anthropic", Some("/usr/bin/curl"), true)
                .is_ok()
        );
        assert_eq!(
            manifest
                .check_credential_access("anthropic", Some("/usr/bin/nc"), true)
                .expect_err("nc must be denied"),
            "vault_binary_denied"
        );
        assert_eq!(
            manifest
                .check_credential_access("missing", Some("/usr/bin/curl"), true)
                .expect_err("unknown must be denied"),
            "vault_unknown_provider"
        );

        let profile_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/config/gshell/profiles/penguintech/agent-policy.yaml");
        let layered =
            PolicyManifest::load_with_overlays(&path, &[profile_path]).expect("parse layered");
        let layered_warnings = layered.validate().expect("validate layered policy");
        assert!(
            layered_warnings.is_empty(),
            "unexpected layered warnings: {layered_warnings:?}"
        );
        assert!(layered.network_policies.contains_key("penguintech_cloud"));
        assert!(layered.network_policies.contains_key("aa_edge"));
        assert!(
            layered
                .filesystem_policy
                .mounts
                .iter()
                .any(|m| m.host == "~/.agents"
                    && m.guest == "/root/.agents"
                    && m.read_only
                    && m.optional)
        );
        assert!(
            layered
                .filesystem_policy
                .mounts
                .iter()
                .any(|m| m.host == "~/.agents"
                    && m.guest == "/sandbox/.agents"
                    && m.read_only
                    && m.optional)
        );
    }

    #[test]
    fn test_credential_rule_validation_errors() {
        let raw = r#"
version: 1
network_policies:
  ok:
    endpoints:
      - host: api.example.com
        port: 443
credentials:
  "bad/name":
    secret_key: "../bad"
    upstream_url: http://api.example.com
    inject_header: "Bad Header"
    inject_prefix: "Bearer\r\nEvil: 1"
    env_var: "1INVALID"
    base_url_env: "bad-env"
    base_url_suffix: "../v1"
    binaries:
      - path: relative/bin
"#;
        let p = PolicyManifest::from_yaml_str(raw).expect("parse");
        let errs = p.validate().expect_err("should fail validation");
        assert!(errs.iter().any(|e| e.contains("provider name")));
        assert!(errs.iter().any(|e| e.contains("secret_key")));
        assert!(errs.iter().any(|e| e.contains("https://")));
        assert!(errs.iter().any(|e| e.contains("inject_header")));
        assert!(errs.iter().any(|e| e.contains("inject_prefix")));
        assert!(errs.iter().any(|e| e.contains("env_var")));
        assert!(errs.iter().any(|e| e.contains("base_url_env")));
        assert!(errs.iter().any(|e| e.contains("base_url_suffix")));
        assert!(errs.iter().any(|e| e.contains("relative/bin")));
    }

    #[test]
    fn test_policy_mounts_roundtrip_and_validation() {
        let raw = r#"
version: 1
filesystem_policy:
  include_workdir: true
  read_only_root: true
  protect_git_hooks: true
  mounts:
    - host: ~/.agents
      guest: /sandbox/.agents
      read_only: true
      optional: true
    - host: /srv/shared data
      guest: /mnt/shared
      read_only: false
landlock:
  compatibility: hard_requirement
network_policies:
  ok:
    endpoints:
      - host: api.example.com
        port: 443
"#;
        let parsed = PolicyManifest::from_yaml_str(raw).expect("parse mounts policy");
        let warnings = parsed.validate().expect("validate mounts policy");
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert!(parsed.filesystem_policy.read_only_root);
        assert!(parsed.filesystem_policy.protect_git_hooks);
        assert!(!parsed.gvisor.directfs);
        assert_eq!(parsed.filesystem_policy.mounts.len(), 2);
        assert!(parsed.filesystem_policy.mounts[0].read_only);
        assert!(parsed.filesystem_policy.mounts[0].optional);
        assert!(!parsed.filesystem_policy.mounts[1].read_only);
        assert!(!parsed.filesystem_policy.mounts[1].optional);

        let yaml = parsed.to_yaml_string().expect("serialize");
        let reparsed = PolicyManifest::from_yaml_str(&yaml).expect("reparse");
        assert_eq!(parsed, reparsed);

        let bad_raw = r#"
version: 1
filesystem_policy:
  mounts:
    - host: relative/dir
      guest: /mnt/ok
    - host: ~/../escape
      guest: /
    - host: /tmp/a
      guest: /mnt/dup
    - host: /tmp/b
      guest: /mnt/dup
landlock:
  compatibility: unknown_mode
"#;
        let bad = PolicyManifest::from_yaml_str(bad_raw).expect("parse bad mounts");
        let errs = bad.validate().expect_err("must fail validation");
        assert!(errs.iter().any(|e| e.contains("relative/dir")));
        assert!(errs.iter().any(|e| e.contains("~/../escape")));
        assert!(errs.iter().any(|e| e.contains("other than '/'")));
        assert!(errs.iter().any(|e| e.contains("duplicates")));
        assert!(errs.iter().any(|e| e.contains("unknown_mode")));
    }

    #[test]
    fn test_scoped_for_agent_repo_policy() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/config/gshell/agent-policy.yaml");
        let profile_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/config/gshell/profiles/penguintech/agent-policy.yaml");
        let manifest = PolicyManifest::load_with_overlays(&path, &[profile_path])
            .expect("parse layered gshell policy");

        let claude = manifest.scoped_for_agent(AgentKind::Claude);
        assert!(claude.network_policies.contains_key("claude_auth"));
        assert!(!claude.network_policies.contains_key("codex_openai"));
        assert!(!claude.network_policies.contains_key("gemini_google"));
        assert!(!claude.network_policies.contains_key("opencode_upstream"));
        assert!(claude.credentials.contains_key("anthropic"));
        assert!(claude.credentials.contains_key("github"));
        assert!(!claude.credentials.contains_key("openai"));
        assert!(!claude.credentials.contains_key("gemini"));
        for host in [
            "api.anthropic.com",
            "claude.ai",
            "auth.claude.ai",
            "claude.com",
            "platform.claude.com",
        ] {
            assert!(
                claude
                    .check_egress(host, 443, Some("/opt/gshell-agent/bin/claude"), true)
                    .allowed,
                "claude should allow {host}"
            );
        }
        for host in [
            "api.openai.com",
            "chatgpt.com",
            "generativelanguage.googleapis.com",
            "www.gstatic.com",
            "lh3.googleusercontent.com",
            "opencode.ai",
        ] {
            assert!(
                !claude
                    .check_egress(host, 443, Some("/opt/gshell-agent/bin/claude"), true)
                    .allowed,
                "claude should deny {host}"
            );
        }
        assert!(
            !claude
                .check_egress("api.github.com", 443, Some("/usr/local/bin/codex"), true)
                .allowed
        );
        assert!(
            !claude
                .check_egress(
                    "api.github.com",
                    443,
                    Some("/opt/gshell-agent/bin/codex"),
                    true
                )
                .allowed
        );
        let codex_vendor_x64 = "/usr/local/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex";
        assert!(
            !claude
                .check_egress("api.github.com", 443, Some(codex_vendor_x64), true)
                .allowed,
            "claude should deny codex vendor binary"
        );

        let codex = manifest.scoped_for_agent(AgentKind::Codex);
        assert!(codex.network_policies.contains_key("codex_openai"));
        assert!(!codex.network_policies.contains_key("claude_auth"));
        assert!(!codex.network_policies.contains_key("gemini_google"));
        assert!(!codex.network_policies.contains_key("opencode_upstream"));
        assert!(codex.credentials.contains_key("openai"));
        assert!(!codex.credentials.contains_key("anthropic"));
        assert!(!codex.credentials.contains_key("gemini"));
        for host in [
            "api.openai.com",
            "auth.openai.com",
            "chatgpt.com",
            "chat.chatgpt.com",
        ] {
            assert!(
                codex
                    .check_egress(host, 443, Some("/opt/gshell-agent/bin/codex"), true)
                    .allowed,
                "codex should allow {host}"
            );
            assert!(
                codex
                    .check_egress(host, 443, Some(codex_vendor_x64), true)
                    .allowed,
                "codex vendor binary should allow {host}"
            );
        }
        for host in [
            "claude.ai",
            "claude.com",
            "ai.google.dev",
            "www.gstatic.com",
            "lh3.googleusercontent.com",
            "opencode.ai",
        ] {
            assert!(
                !codex
                    .check_egress(host, 443, Some("/opt/gshell-agent/bin/codex"), true)
                    .allowed,
                "codex should deny {host}"
            );
        }

        let agy = manifest.scoped_for_agent(AgentKind::Agy);
        assert!(agy.network_policies.contains_key("gemini_google"));
        assert!(!agy.network_policies.contains_key("claude_auth"));
        assert!(!agy.network_policies.contains_key("codex_openai"));
        assert!(!agy.network_policies.contains_key("opencode_upstream"));
        assert!(agy.credentials.contains_key("gemini"));
        assert!(!agy.credentials.contains_key("anthropic"));
        assert!(!agy.credentials.contains_key("openai"));
        for host in [
            "generativelanguage.googleapis.com",
            "oauth2.googleapis.com",
            "accounts.google.com",
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "ai.google.dev",
            "antigravity.google",
            "codeassist.google.com",
            "www.gstatic.com",
            "lh3.googleusercontent.com",
        ] {
            assert!(
                agy.check_egress(host, 443, Some("/opt/gshell-agent/bin/agy"), true)
                    .allowed,
                "agy should allow {host}"
            );
            assert!(
                agy.check_egress(host, 443, Some("/usr/local/bin/agy"), true)
                    .allowed,
                "agy (/usr/local/bin/agy) should allow {host}"
            );
        }
        for host in ["claude.ai", "api.openai.com", "opencode.ai"] {
            assert!(
                !agy.check_egress(host, 443, Some("/opt/gshell-agent/bin/agy"), true)
                    .allowed,
                "agy should deny {host}"
            );
        }

        let opencode = manifest.scoped_for_agent(AgentKind::Opencode);
        assert!(!opencode.network_policies.contains_key("claude_auth"));
        assert!(!opencode.network_policies.contains_key("codex_openai"));
        assert!(!opencode.network_policies.contains_key("gemini_google"));
        assert!(opencode.network_policies.contains_key("opencode_upstream"));
        assert!(opencode.network_policies.contains_key("opencode_local_llm"));
        assert!(opencode.network_policies.contains_key("model_providers"));
        assert!(!claude.network_policies.contains_key("opencode_local_llm"));
        assert!(!codex.network_policies.contains_key("opencode_local_llm"));
        assert!(!agy.network_policies.contains_key("opencode_local_llm"));
        for port in [52625, 62625, 8000, 13305, 8888, 11434] {
            for host in ["127.0.0.1", "host.gshell.internal"] {
                let res =
                    opencode.check_egress(host, port, Some("/opt/gshell-agent/bin/opencode"), true);
                assert!(
                    res.allowed && res.allow_private,
                    "opencode should allow {host}:{port}"
                );
                assert!(
                    !claude
                        .check_egress(host, port, Some("/opt/gshell-agent/bin/claude"), true)
                        .allowed,
                    "claude must deny {host}:{port}"
                );
                assert!(
                    !codex
                        .check_egress(host, port, Some("/opt/gshell-agent/bin/codex"), true)
                        .allowed,
                    "codex must deny {host}:{port}"
                );
                assert!(
                    !agy.check_egress(host, port, Some("/opt/gshell-agent/bin/agy"), true)
                        .allowed,
                    "agy must deny {host}:{port}"
                );
            }
        }
        assert!(opencode.credentials.contains_key("anthropic"));
        assert!(opencode.credentials.contains_key("openai"));
        assert!(opencode.credentials.contains_key("gemini"));
        for host in [
            "opencode.ai",
            "models.dev",
            "api.anthropic.com",
            "claude.ai",
            "claude.com",
            "api.openai.com",
            "chatgpt.com",
            "generativelanguage.googleapis.com",
        ] {
            assert!(
                opencode
                    .check_egress(host, 443, Some("/opt/gshell-agent/bin/opencode"), true)
                    .allowed,
                "opencode should allow {host}"
            );
        }
        assert!(
            !opencode
                .check_egress("api.github.com", 443, Some("/usr/local/bin/claude"), true)
                .allowed
        );
        assert!(
            !opencode
                .check_egress("api.github.com", 443, Some("/usr/local/bin/codex"), true)
                .allowed
        );
        assert!(
            !opencode
                .check_egress("api.github.com", 443, Some("/usr/local/bin/agy"), true)
                .allowed
        );
    }

    #[test]
    fn test_rootfs_mode_validation_and_apply_binary_aliases() {
        let mut policy = PolicyManifest::default();
        assert_eq!(policy.gvisor.rootfs_mode, "auto");
        for valid in ["auto", "host", "image"] {
            policy.gvisor.rootfs_mode = valid.to_string();
            policy.validate().expect("valid rootfs_mode");
        }
        policy.gvisor.rootfs_mode = "bogus".to_string();
        assert!(
            policy
                .validate()
                .expect_err("invalid rootfs_mode must fail")
                .iter()
                .any(|e| e.contains("rootfs_mode"))
        );

        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/config/gshell/agent-policy.yaml");
        let mut repo_policy = PolicyManifest::from_yaml_file(&path)
            .expect("parse repo policy")
            .scoped_for_agent(AgentKind::Claude);

        let mut aliases = BTreeMap::new();
        aliases.insert(
            "claude".to_string(),
            vec![
                "/home/alice/.local/share/claude/versions/2.1.0".to_string(),
                "/workspace/fake-claude".to_string(),
                "/tmp/evil-claude".to_string(),
            ],
        );
        aliases.insert(
            "node".to_string(),
            vec![
                "/home/linuxbrew/.linuxbrew/Cellar/node/22/bin/node".to_string(),
                "/tmp/node".to_string(),
            ],
        );
        aliases.insert(
            "codex".to_string(),
            vec!["/usr/local/bin/codex".to_string()],
        );
        repo_policy.apply_binary_aliases(&aliases, Some(AgentKind::Claude));

        // Aliases for claude & node are appended to rules that allow them.
        assert!(
            repo_policy
                .check_egress(
                    "api.anthropic.com",
                    443,
                    Some("/home/alice/.local/share/claude/versions/2.1.0"),
                    true
                )
                .allowed
        );
        assert!(
            repo_policy
                .check_egress(
                    "api.anthropic.com",
                    443,
                    Some("/home/linuxbrew/.linuxbrew/Cellar/node/22/bin/node"),
                    true
                )
                .allowed
        );
        // Writable paths and unselected agents are rejected.
        assert!(
            !repo_policy
                .check_egress(
                    "api.anthropic.com",
                    443,
                    Some("/workspace/fake-claude"),
                    true
                )
                .allowed
        );
        assert!(
            !repo_policy
                .check_egress("api.anthropic.com", 443, Some("/tmp/evil-claude"), true)
                .allowed
        );
        assert!(
            !repo_policy
                .check_egress("api.anthropic.com", 443, Some("/tmp/node"), true)
                .allowed
        );
        assert!(
            !repo_policy
                .check_egress("api.github.com", 443, Some("/usr/local/bin/codex"), true)
                .allowed
        );
        // Public docs rule does NOT list claude; alias must not widen it.
        assert!(
            !repo_policy
                .check_egress(
                    "docs.rs",
                    443,
                    Some("/home/alice/.local/share/claude/versions/2.1.0"),
                    true
                )
                .allowed
        );
        // Credential vault rule listing claude accepts its alias too.
        assert!(
            repo_policy
                .check_credential_access(
                    "anthropic",
                    Some("/home/alice/.local/share/claude/versions/2.1.0"),
                    true
                )
                .is_ok()
        );
    }

    #[test]
    fn test_rustup_cargo_alias_reaches_crates_io_and_root_stays_denied() {
        let repo_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/config/gshell/agent-policy.yaml");
        let mut policy = PolicyManifest::from_yaml_file(&repo_path).expect("parse repo policy");
        let toolchain =
            "/home/penguin/.rustup/toolchains/1.98.0-x86_64-unknown-linux-gnu/bin/cargo";
        let mut aliases = BTreeMap::new();
        aliases.insert(
            "cargo".to_string(),
            vec![
                toolchain.to_string(),
                // /root is a blocked alias prefix and must never be attributed.
                "/root/.rustup/toolchains/1.98.0-x86_64-unknown-linux-gnu/bin/cargo".to_string(),
            ],
        );
        let applied = policy.apply_binary_aliases(&aliases, None);
        assert!(applied > 0, "expected cargo alias to be applied");
        assert!(
            policy
                .check_egress("index.crates.io", 443, Some(toolchain), true)
                .allowed,
            "aliased rustup toolchain cargo must reach index.crates.io"
        );
        assert!(
            policy
                .check_egress("crates.io", 443, Some(toolchain), true)
                .allowed,
            "aliased rustup toolchain cargo must reach crates.io"
        );
        assert!(
            !policy
                .check_egress(
                    "index.crates.io",
                    443,
                    Some("/root/.rustup/toolchains/1.98.0-x86_64-unknown-linux-gnu/bin/cargo"),
                    true
                )
                .allowed,
            "/root/.rustup must stay denied"
        );
        assert!(
            !policy
                .check_egress(
                    "index.crates.io",
                    443,
                    Some(
                        "/home/penguin/.rustup/toolchains/1.98.0-x86_64-unknown-linux-gnu/bin/rustc"
                    ),
                    true
                )
                .allowed,
            "non-cargo toolchain binaries must not gain registry egress"
        );
    }

    #[test]
    fn test_scoped_claude_allows_host_local_share_version_alias() {
        let repo_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/config/gshell/agent-policy.yaml");
        let mut policy = PolicyManifest::from_yaml_file(&repo_path)
            .expect("parse repo policy")
            .scoped_for_agent(AgentKind::Claude);
        let mut aliases = BTreeMap::new();
        aliases.insert(
            "claude".to_string(),
            vec![
                "/home/penguin/.local/bin/claude".to_string(),
                "/home/penguin/.local/share/claude/versions/2.1.357".to_string(),
            ],
        );
        let applied = policy.apply_binary_aliases(&aliases, Some(AgentKind::Claude));
        assert!(applied > 0, "expected aliases to be applied, got {applied}");
        assert!(
            policy
                .check_egress(
                    "api.anthropic.com",
                    443,
                    Some("/home/penguin/.local/share/claude/versions/2.1.357"),
                    true
                )
                .allowed,
            "scoped claude must allow canonical ~/.local/share/claude/versions/<ver>"
        );
        assert!(
            !policy
                .check_egress(
                    "api.anthropic.com",
                    443,
                    Some("/home/penguin/.local/share/codex/versions/1.0.0"),
                    true
                )
                .allowed,
            "unselected binary must remain denied"
        );
    }

    #[test]
    fn test_mcp_servers_validation_scoping_and_git_remote_https() {
        let valid_yaml = r#"
version: 1
mcp_servers:
  github:
    transport: http
    url: https://api.githubcopilot.com/mcp/
    auth:
      mode: github_oauth2
  local_docs:
    transport: http
    url: http://127.0.0.1:9100/mcp
    allow_private: true
    readonly: true
    headers:
      X-Team: core
    agents:
      - claude
  linear:
    transport: http
    url: https://mcp.linear.app/mcp
    auth:
      mode: bearer_vault
      secret_key: LINEAR_API_KEY
      header: Authorization
      prefix: "Bearer "
  corp_oauth:
    transport: http
    url: https://mcp.corp.example/mcp
    auth:
      mode: oauth2_device
      client_id: corp-cli
      device_authorization_url: https://auth.corp.example/device
      token_url: https://auth.corp.example/token
      scopes:
        - read
  fs_helper:
    transport: stdio
    command: /usr/local/bin/fs-mcp
    args:
      - --readonly
    env_pass_through:
      - CORP_REGION
"#;
        let parsed = PolicyManifest::from_yaml_str(valid_yaml).expect("parse valid mcp_servers");
        parsed.validate().expect("validate valid mcp_servers");
        assert_eq!(parsed.enabled_mcp_servers().len(), 5);

        let claude_scoped = parsed.scoped_for_agent(AgentKind::Claude);
        assert!(claude_scoped.mcp_servers.contains_key("local_docs"));
        let codex_scoped = parsed.scoped_for_agent(AgentKind::Codex);
        assert!(!codex_scoped.mcp_servers.contains_key("local_docs"));
        assert!(codex_scoped.mcp_servers.contains_key("github"));

        let round = PolicyManifest::from_yaml_str(&parsed.to_yaml_string().expect("to yaml"))
            .expect("reparse");
        assert_eq!(round.mcp_servers, parsed.mcp_servers);

        let bad_yaml = r#"
version: 1
mcp_servers:
  "bad/name":
    transport: http
    url: http://api.example.com/mcp
    headers:
      Authorization: "Bearer nope"
  missing_vault_key:
    transport: http
    url: https://api.example.com/mcp
    auth:
      mode: bearer_vault
  rel_stdio:
    transport: stdio
    command: bin/relative
"#;
        let bad = PolicyManifest::from_yaml_str(bad_yaml).expect("parse bad mcp_servers");
        let errs = bad.validate().expect_err("must reject invalid mcp_servers");
        assert!(errs.iter().any(|e| e.contains("invalid server name")));
        assert!(errs.iter().any(|e| e.contains("https://")));
        assert!(errs.iter().any(|e| e.contains("Authorization")));
        assert!(errs.iter().any(|e| e.contains("secret_key is required")));
        assert!(
            errs.iter()
                .any(|e| e.contains("normalized absolute or ~/ path"))
        );

        // Verify normalized ~/... command paths are accepted and traversal/bare ~ rejected.
        assert!(is_normalized_mcp_command_path(
            "~/.claude/mcp/phone-a-friend/.venv/bin/python3"
        ));
        assert!(is_normalized_mcp_command_path("/usr/local/bin/mcp"));
        for bad_cmd in [
            "~",
            "~/",
            "~/../escape",
            "~/a/../b",
            "~/a/",
            "~/a//b",
            "bin/relative",
        ] {
            assert!(
                !is_normalized_mcp_command_path(bad_cmd),
                "expected rejection for {bad_cmd}"
            );
        }
        assert_eq!(
            expand_mcp_tilde_path(
                "~/.claude/mcp/paf/mcp-server.py",
                Some(Path::new("/home/alice"))
            ),
            PathBuf::from("/home/alice/.claude/mcp/paf/mcp-server.py")
        );
        assert_eq!(
            expand_mcp_tilde_path("/usr/bin/python3", Some(Path::new("/home/alice"))),
            PathBuf::from("/usr/bin/python3")
        );

        let repo_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/config/gshell/agent-policy.yaml");
        let scoped = PolicyManifest::from_yaml_file(&repo_path)
            .expect("parse repo policy")
            .scoped_for_agent(AgentKind::Claude);
        assert!(
            scoped
                .check_egress(
                    "github.com",
                    443,
                    Some("/usr/lib/git-core/git-remote-https"),
                    true
                )
                .allowed
        );
        assert!(
            scoped
                .check_egress(
                    "github.com",
                    443,
                    Some("/lib/git-core/git-remote-http"),
                    true
                )
                .allowed
        );
    }

    #[test]
    fn test_mcp_isolation_mode_paths_and_tool_globs() {
        assert_eq!(McpIsolationMode::parse("host"), Ok(McpIsolationMode::Host));
        assert_eq!(McpIsolationMode::parse("os"), Ok(McpIsolationMode::Os));
        assert!(
            McpIsolationMode::parse("gvisor")
                .expect_err("must reject gvisor")
                .contains("gVisor is not supported")
        );

        for good in [
            "~/.claude/mcp/ollama",
            "~/.config/my-mcp",
            "~/.local/share/coderag",
            "~/code",
            "~/Downloads/gemini-output",
            "/opt/mcp/data",
            "/mnt/c/Users/Alice/code",
            "/mnt/c/Users/Alice/AppData/Local/MyMcp",
        ] {
            assert!(
                validate_mcp_isolation_path(good, "test").is_ok(),
                "expected allowed path: {good}"
            );
        }
        for bad in [
            "/",
            "~",
            "~/",
            "/home",
            "/Users",
            "/root",
            "/etc/shadow",
            "~/.ssh",
            "~/.ssh/id_ed25519",
            "~/.config",
            "~/.config/gshell",
            "~/.local",
            "~/.local/share",
            "~/.local/share/keyrings",
            "~/.docker",
            "~/.docker/config.json",
            "~/../escape",
            "/mnt/c",
            "/mnt/c/Users",
            "/mnt/c/Users/Alice",
            "/mnt/c/Users/Alice/AppData",
            "/mnt/c/Users/Alice/AppData/Roaming",
            "/mnt/c/Users/Alice/AppData/Local/Microsoft",
            "/mnt/c/Users/Alice/AppData/Roaming/Microsoft/Protect",
            "/mnt/c/Users/Alice/AppData/Local/Microsoft/Credentials",
            "/mnt/c/Users/Alice/AppData/Roaming/Microsoft/Crypto",
        ] {
            assert!(
                validate_mcp_isolation_path(bad, "test").is_err(),
                "expected rejected path: {bad}"
            );
        }

        assert!(validate_mcp_tool_glob("ollama_*", "test").is_ok());
        assert!(validate_mcp_tool_glob("ns:read_item-1?", "test").is_ok());
        assert!(validate_mcp_tool_glob("", "test").is_err());
        assert!(validate_mcp_tool_glob("bad tool", "test").is_err());
        assert!(validate_mcp_tool_glob(&"a".repeat(129), "test").is_err());

        let yaml = r#"
version: 1
mcp_servers:
  bad_iso:
    transport: stdio
    command: /usr/bin/python3
    isolation:
      mode: gvisor
"#;
        assert!(
            PolicyManifest::from_yaml_str(yaml)
                .expect_err("must reject gvisor mode")
                .contains("gVisor is not supported")
        );

        let yaml_bad_compat = r#"
version: 1
mcp_servers:
  srv:
    transport: stdio
    command: /usr/bin/python3
    isolation:
      mode: os
      compatibility: disabled
      fs_ro:
        - ~/.config
      allow_tcp_ports: [0]
    allow_tools: ["bad space"]
"#;
        let errs = PolicyManifest::from_yaml_str(yaml_bad_compat)
            .expect("parses before validate")
            .validate()
            .expect_err("must fail validate");
        assert!(errs.iter().any(|e| e.contains("compatibility")));
        assert!(errs.iter().any(|e| e.contains("fs_ro[0]")));
        assert!(errs.iter().any(|e| e.contains("allow_tcp_ports[0]")));
        assert!(errs.iter().any(|e| e.contains("allow_tools[0]")));

        let yaml_omitted = r#"
version: 1
mcp_servers:
  plain:
    transport: stdio
    command: /usr/bin/python3
"#;
        let parsed = PolicyManifest::from_yaml_str(yaml_omitted).expect("parse omitted");
        assert_eq!(
            parsed.mcp_servers["plain"].isolation.mode,
            McpIsolationMode::Host
        );
        assert_eq!(
            parsed.mcp_servers["plain"].isolation.compatibility,
            "best_effort"
        );
        assert!(parsed.mcp_servers["plain"].isolation.allow_loopback);
        assert!(!parsed.mcp_servers["plain"].isolation.allow_network);
        assert!(parsed.validate().is_ok());
    }

    #[test]
    fn test_mcp_servers_google_oauth2_and_pkce_validation() {
        let valid_yaml = r#"
version: 1
mcp_servers:
  google-gmail:
    transport: http
    url: https://gmailmcp.googleapis.com/mcp/v1
    auth:
      mode: google_oauth2
      secret_key: GOOGLE_WORKSPACE_OAUTH_TOKEN
      quota_project: my-gcp-project-123
      scopes:
        - https://www.googleapis.com/auth/gmail.modify
  google-minimal:
    transport: http
    url: https://chatmcp.googleapis.com/mcp/v1
    auth:
      mode: google_oauth2
  corp-pkce:
    transport: http
    url: https://mcp.corp.example/mcp
    auth:
      mode: oauth2_pkce
      client_id: corp-desktop-app
      authorization_url: https://auth.corp.example/oauth/authorize
      token_url: https://auth.corp.example/oauth/token
      scopes:
        - mcp:read
"#;
        let parsed = PolicyManifest::from_yaml_str(valid_yaml).expect("parse google/pkce yaml");
        parsed.validate().expect("validate google/pkce yaml");
        let round =
            PolicyManifest::from_yaml_str(&parsed.to_yaml_string().expect("serialize yaml"))
                .expect("reparse roundtrip");
        assert_eq!(round.mcp_servers, parsed.mcp_servers);

        let bad_yaml = r#"
version: 1
mcp_servers:
  bad-google:
    transport: http
    url: https://gmailmcp.googleapis.com/mcp/v1
    auth:
      mode: google_oauth2
      quota_project: "bad project\nid"
      authorization_url: http://accounts.google.com/o/oauth2/v2/auth
  bad-pkce:
    transport: http
    url: https://mcp.corp.example/mcp
    auth:
      mode: oauth2_pkce
"#;
        let bad = PolicyManifest::from_yaml_str(bad_yaml).expect("parse bad google/pkce yaml");
        let errs = bad.validate().expect_err("must reject bad google/pkce");
        assert!(errs.iter().any(|e| e.contains("quota_project")), "{errs:?}");
        assert!(
            errs.iter()
                .any(|e| e.contains("authorization_url must use https://")),
            "{errs:?}"
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("client_id is required when auth.mode is 'oauth2_pkce'")),
            "{errs:?}"
        );
        assert!(
            errs.iter().any(|e| {
                e.contains("authorization_url is required when auth.mode is 'oauth2_pkce'")
            }),
            "{errs:?}"
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("token_url is required when auth.mode is 'oauth2_pkce'")),
            "{errs:?}"
        );
    }

    #[test]
    fn test_kubernetes_policy_precedence_and_validation() {
        let yaml = r#"
version: 1
kubernetes:
  enabled: true
  default_access: deny
  deny_secrets_on_readonly: true
  contexts:
    "dal2alpha": read_write
    "*alpha*": read_write
    "*beta*": read_write
    "*gamma*": read_only
    "*prod*": deny
    "exact-prod-override": read_only
"#;
        let parsed = PolicyManifest::from_yaml_str(yaml).expect("parse kube yaml");
        parsed.validate().expect("validate kube yaml");
        assert_eq!(
            parsed.kubernetes.evaluate_context("dal2alpha"),
            KubeAccessMode::ReadWrite
        );
        assert_eq!(
            parsed.kubernetes.evaluate_context("EU-BETA-1"),
            KubeAccessMode::ReadWrite
        );
        assert_eq!(
            parsed.kubernetes.evaluate_context("ric1gamma"),
            KubeAccessMode::ReadOnly
        );
        // Most-restrictive glob wins: *prod* (deny) beats *alpha* (read_write).
        assert_eq!(
            parsed.kubernetes.evaluate_context("my-prod-alpha"),
            KubeAccessMode::Deny
        );
        // Exact match overrides glob rules.
        assert_eq!(
            parsed.kubernetes.evaluate_context("exact-prod-override"),
            KubeAccessMode::ReadOnly
        );
        // Unknown context falls back to default_access.
        assert_eq!(
            parsed.kubernetes.evaluate_context("unlisted-cluster"),
            KubeAccessMode::Deny
        );
        assert!(kube_glob_match_ci("local*", "LOCAL-DEV"));
        assert!(kube_glob_match_ci("kind-?", "kind-1"));
        assert!(!kube_glob_match_ci("kind-?", "kind-12"));

        let mut disabled = parsed.clone();
        disabled.kubernetes.enabled = false;
        assert_eq!(
            disabled.kubernetes.evaluate_context("dal2alpha"),
            KubeAccessMode::Deny
        );

        let mut invalid = parsed;
        invalid
            .kubernetes
            .contexts
            .insert("bad pattern".to_string(), KubeAccessMode::ReadOnly);
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn test_git_parent_repo_mount_parse_and_yaml_roundtrip() {
        let def = PolicyManifest::default();
        assert_eq!(
            def.filesystem_policy.git_parent_repo_mount,
            GitParentRepoMount::ReadWrite
        );
        assert_eq!(
            GitParentRepoMount::parse("rw").expect("rw"),
            GitParentRepoMount::ReadWrite
        );
        assert_eq!(
            GitParentRepoMount::parse("READ-WRITE").expect("read-write"),
            GitParentRepoMount::ReadWrite
        );
        assert_eq!(
            GitParentRepoMount::parse("read_only").expect("read_only"),
            GitParentRepoMount::ReadOnly
        );
        assert_eq!(
            GitParentRepoMount::parse("read-only").expect("read-only"),
            GitParentRepoMount::ReadOnly
        );
        assert_eq!(
            GitParentRepoMount::parse("ro").expect("ro"),
            GitParentRepoMount::ReadOnly
        );
        assert_eq!(
            GitParentRepoMount::parse("none").expect("none"),
            GitParentRepoMount::None
        );
        assert_eq!(
            GitParentRepoMount::parse("not-mounted").expect("not-mounted"),
            GitParentRepoMount::None
        );
        assert_eq!(
            GitParentRepoMount::parse("not_mounted").expect("not_mounted"),
            GitParentRepoMount::None
        );
        assert_eq!(
            GitParentRepoMount::parse("off").expect("off"),
            GitParentRepoMount::None
        );
        assert_eq!(
            GitParentRepoMount::parse("disabled").expect("disabled"),
            GitParentRepoMount::None
        );
        assert!(GitParentRepoMount::parse("invalid").is_err());

        let yaml_ro = "version: 1\nfilesystem_policy:\n  git_parent_repo_mount: read-only\n";
        let parsed_ro = PolicyManifest::from_yaml_str(yaml_ro).expect("parse ro");
        assert_eq!(
            parsed_ro.filesystem_policy.git_parent_repo_mount,
            GitParentRepoMount::ReadOnly
        );
        let roundtrip =
            PolicyManifest::from_yaml_str(&parsed_ro.to_yaml_string().expect("yaml")).expect("rt");
        assert_eq!(
            roundtrip.filesystem_policy.git_parent_repo_mount,
            GitParentRepoMount::ReadOnly
        );
        assert_eq!(
            roundtrip.filesystem_policy.git_parent_repo_mount.as_str(),
            "ro"
        );

        let yaml_bad = "version: 1\nfilesystem_policy:\n  git_parent_repo_mount: bogus\n";
        assert!(PolicyManifest::from_yaml_str(yaml_bad).is_err());
    }

    #[test]
    fn test_penguintech_profile_allows_ric1_beta_with_nonprod_overlay() {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/config/gshell/agent-policy.yaml");
        let prof_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/config/gshell/profiles/penguintech/agent-policy.yaml");
        let plugin_prof_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/plugins/profile-penguintech/policy.yaml");
        let nonprod_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/plugins/kubernetes-nonprod-only/policy.yaml");

        let prof_manifest =
            PolicyManifest::load_with_overlays(&base, std::slice::from_ref(&prof_path))
                .expect("load base + penguintech profile");
        prof_manifest.validate().expect("validate base + profile");

        let plugin_prof_manifest =
            PolicyManifest::load_with_overlays(&base, std::slice::from_ref(&plugin_prof_path))
                .expect("load base + profile-penguintech plugin");
        assert_eq!(
            prof_manifest.kubernetes.contexts, plugin_prof_manifest.kubernetes.contexts,
            "profile overlay and plugin policy kubernetes.contexts must stay synchronized"
        );

        for allowed in [
            "ric1-beta",
            "do-ric1-beta",
            "do-ric1-ric1-beta",
            "dal2alpha",
            "dal2beta",
        ] {
            assert_eq!(
                prof_manifest.kubernetes.evaluate_context(allowed),
                KubeAccessMode::ReadWrite,
                "expected {allowed} read_write under base+profile"
            );
        }
        for ro in [
            "do-ric1-k8s-1-36-0-do-0-ric1-1779562230888",
            "do-ric1-gamma",
            "do-ric1-prod",
            "ric1-gamma",
            "ric1-prod",
            "my-prod-beta",
        ] {
            assert_eq!(
                prof_manifest.kubernetes.evaluate_context(ro),
                KubeAccessMode::ReadOnly,
                "expected {ro} read_only under base+profile"
            );
        }

        // Order: base -> kubernetes-nonprod-only -> penguintech profile (matching org override order).
        let combined = PolicyManifest::load_with_overlays(&base, &[nonprod_path, prof_path])
            .expect("load base + nonprod + profile");
        combined.validate().expect("validate combined");
        for allowed in [
            "ric1-beta",
            "do-ric1-beta",
            "do-ric1-ric1-beta",
            "dal2alpha",
            "dal2beta",
        ] {
            assert_eq!(
                combined.kubernetes.evaluate_context(allowed),
                KubeAccessMode::ReadWrite,
                "expected {allowed} read_write with nonprod overlay"
            );
        }
        for denied in [
            "do-ric1-k8s-1-36-0-do-0-ric1-1779562230888",
            "do-ric1-gamma",
            "do-ric1-prod",
            "ric1-gamma",
            "ric1-prod",
            "my-prod-beta",
        ] {
            assert_eq!(
                combined.kubernetes.evaluate_context(denied),
                KubeAccessMode::Deny,
                "expected {denied} deny with nonprod overlay"
            );
        }
    }

    #[test]
    fn test_default_agent_policy_orca_bot_rules() {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/config/gshell/agent-policy.yaml");
        let manifest = PolicyManifest::from_yaml_file(&base).expect("load default agent-policy");
        manifest.validate().expect("validate default agent-policy");
        assert!(manifest.orca_bot.enabled);
        assert!(manifest.orca_bot.allow_bot_mcps);

        for allowed in [
            "bots.connectors",
            "connector.reply",
            "slack.post",
            "gmail.search",
            "linear.issueCreate",
            "jira.getIssue",
            "skills.discover",
            "mcpServers.list",
            "status.get",
            "agentSession.toolCaller",
        ] {
            assert!(
                manifest.orca_bot.is_method_allowed(allowed),
                "expected orca_bot method {allowed} to be allowed"
            );
        }
        for denied in [
            "terminal.create",
            "computer.click",
            "plugin.install",
            "account.add",
            "worktree.create",
            "mcpServers.connect",
        ] {
            assert!(
                !manifest.orca_bot.is_method_allowed(denied),
                "expected orca_bot method {denied} to be denied"
            );
        }
        assert!(manifest.orca_bot.is_mcp_id_allowed("slack-mcp"));
        assert!(!manifest.orca_bot.is_mcp_id_allowed(""));
        assert!(!orca_glob_match("Bots.*", "bots.connectors"));
        assert!(orca_glob_match("bots.?", "bots.a"));
        assert!(!is_valid_orca_pattern("bad method"));
        assert!(!is_valid_orca_pattern("bad\nmethod"));
    }

    #[test]
    fn test_default_agent_policy_git_credentials_rules() {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/config/gshell/agent-policy.yaml");
        let manifest = PolicyManifest::from_yaml_file(&base).expect("load default agent-policy");
        manifest.validate().expect("validate default agent-policy");
        assert!(manifest.git_credentials.enabled);
        assert!(!manifest.git_credentials.allow_host_git_credential_fill);
        assert!(manifest.git_credentials.is_host_allowed("github.com"));
        assert!(manifest.git_credentials.is_host_allowed("GITHUB.COM"));
        assert!(manifest.git_credentials.is_host_allowed("gist.github.com"));
        assert!(!manifest.git_credentials.is_host_allowed("gitlab.com"));
        assert!(!manifest.git_credentials.is_host_allowed("evil.example.com"));
        assert!(
            !manifest
                .git_credentials
                .is_host_allowed("github.com@evil.com")
        );
        assert!(!manifest.git_credentials.is_host_allowed("github.com/path"));
        assert!(!manifest.git_credentials.is_host_allowed("github.com:443"));
        assert!(!is_valid_git_cred_host_pattern("*"));
        assert!(!is_valid_git_cred_host_pattern("*.com"));
        assert!(is_valid_git_cred_host_pattern("*.corp.example"));
        assert!(git_cred_host_matches("*.corp.example", "git.corp.example"));
        assert!(!git_cred_host_matches("*.corp.example", "corp.example"));
    }

    #[test]
    fn test_playwright_policy_cidrs_fqdns_and_browser_isolation() {
        let yaml = r#"
version: 1
network_policies:
  github:
    name: github
    endpoints:
      - host: api.github.com
        port: 443
playwright:
  enabled: true
  allow_cidrs:
    - "127.0.0.0/8"
    - "::1/128"
    - "203.0.113.0/24"
  allow_fqdns:
    - "localhost"
    - "host.gshell.internal"
    - "*.app.local"
  allow_ports:
    - 80
    - 443
    - 3000
    - 5173
  deny_cidrs:
    - "169.254.0.0/16"
    - "10.0.0.0/8"
    - "192.168.0.0/16"
"#;
        let manifest = PolicyManifest::from_yaml_str(yaml).expect("parse playwright policy");
        manifest.validate().expect("validate playwright policy");

        let browser = Some(
            "/opt/ms-playwright/chromium_headless_shell-1140/chrome-headless-shell-linux64/chrome-headless-shell",
        );
        let chromium_wrapper = Some("/usr/local/bin/chromium");
        let curl = Some("/usr/bin/curl");

        // Loopback CIDR & FQDN allowed with allow_private=true.
        let lo = manifest.check_egress("127.0.0.1", 3000, browser, true);
        assert!(lo.allowed && lo.allow_private && lo.matched_rule.as_deref() == Some("playwright"));
        let lo6 = manifest.check_egress("::1", 5173, chromium_wrapper, true);
        assert!(lo6.allowed && lo6.allow_private);
        let fqdn = manifest.check_egress("web.app.local", 443, browser, true);
        assert!(fqdn.allowed && !fqdn.allow_private);
        let pub_ip = manifest.check_egress("203.0.113.42", 80, browser, true);
        assert!(pub_ip.allowed && !pub_ip.allow_private);

        // Deny CIDRs (IMDS / RFC1918) always blocked.
        let imds = manifest.check_egress("169.254.169.254", 80, browser, true);
        assert!(!imds.allowed && imds.reason == "playwright_denied");
        let lan = manifest.check_egress("10.1.2.3", 3000, browser, true);
        assert!(!lan.allowed && lan.reason == "playwright_denied");

        // Disallowed port blocked.
        let bad_port = manifest.check_egress("127.0.0.1", 22, browser, true);
        assert!(!bad_port.allowed && bad_port.reason == "playwright_port_not_allowed");

        // Browser cannot inherit general network_policies (e.g. api.github.com).
        let gh_from_browser = manifest.check_egress("api.github.com", 443, browser, true);
        assert!(
            !gh_from_browser.allowed && gh_from_browser.reason == "playwright_no_matching_rule"
        );

        // Non-browser binary still uses normal network_policies and does NOT get playwright allow_cidrs.
        let gh_from_curl = manifest.check_egress("api.github.com", 443, curl, true);
        assert!(gh_from_curl.allowed);
        let pw_from_curl = manifest.check_egress("203.0.113.42", 80, curl, true);
        assert!(!pw_from_curl.allowed);
    }
}
