//! Policy model, managed-mode merge/validation, SSRF IP guard, and endpoint/path
//! evaluation for `penguin-ai-sandbox`.
//!
//! Implements the exact contract from WaddleAI's `ai-sandbox-machine-api.md`
//! and `2026-12-24-ai-sandbox-design.md`.

use std::collections::BTreeSet;
#[cfg(unix)]
use std::collections::VecDeque;
#[cfg(unix)]
use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::AiSandboxError;

/// Maximum length of a sandbox ID (`[a-z0-9][a-z0-9._-]{0,127}`).
pub const MAX_SANDBOX_ID_LEN: usize = 128;
/// Required length of a lowercase hex SHA-256 `applied_etag`.
pub const ETAG_HEX_LEN: usize = 64;
/// Maximum byte length of any single Orca metadata label.
pub const MAX_ORCA_LABEL_BYTES: usize = 1024;
/// Standard Playwright browser download CDN endpoints (HTTPS port 443).
pub const PLAYWRIGHT_CDN_ENDPOINTS: &[(&str, u16)] = &[
    ("playwright.azureedge.net", 443),
    ("playwright-akamai.azureedge.net", 443),
    ("playwright-verizon.azureedge.net", 443),
    ("cdn.playwright.dev", 443),
    ("storage.googleapis.com", 443),
    ("playwright.download.prss.microsoft.com", 443),
];
/// Hostname for the OSV vulnerability lookup API.
pub const OSV_API_HOST: &str = "api.osv.dev";
/// Read-only Cloudflare host patterns permitted for safe-fetch / Cloudflare policies.
pub const CLOUDFLARE_READONLY_HOSTS: &[&str] = &[
    "cloudflare.com",
    "*.cloudflare.com",
    "security.cloudflare-dns.com",
];

/// Optional Orca UI association metadata attached to a sandbox record.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OrcaMetadata {
    /// Active Orca pane identifier.
    #[serde(default)]
    pub pane_key: Option<String>,
    /// Active Orca workspace identifier.
    #[serde(default)]
    pub workspace_id: Option<String>,
    /// Active Orca worktree identifier.
    #[serde(default)]
    pub worktree_id: Option<String>,
    /// Active Orca tab identifier.
    #[serde(default)]
    pub tab_id: Option<String>,
}

impl OrcaMetadata {
    /// Returns a copy with empty, overlong (> [`MAX_ORCA_LABEL_BYTES`]), or
    /// control/unsafe-character-bearing values dropped.
    pub fn sanitized(&self) -> Self {
        let clean = |v: &Option<String>| {
            v.as_deref()
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= MAX_ORCA_LABEL_BYTES
                        && !s.chars().any(is_unsafe_char)
                })
                .map(ToOwned::to_owned)
        };
        Self {
            pane_key: clean(&self.pane_key),
            workspace_id: clean(&self.workspace_id),
            worktree_id: clean(&self.worktree_id),
            tab_id: clean(&self.tab_id),
        }
    }

    /// Returns `true` when every metadata field is `None`.
    pub fn is_empty(&self) -> bool {
        self.pane_key.is_none()
            && self.workspace_id.is_none()
            && self.worktree_id.is_none()
            && self.tab_id.is_none()
    }
}

/// Effective sandbox policy, compiled from the `policy` penguind supplies
/// or from local files in unmanaged mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectivePolicy {
    /// Policy schema version (always `1`).
    pub version: u32,
    /// Outbound network allow-list.
    pub network: NetworkPolicy,
    /// Dedicated egress policy for Playwright/Chromium browser binaries.
    #[serde(default)]
    pub playwright: PlaywrightPolicy,
    /// Filesystem mount/access policy.
    pub filesystem: FilesystemPolicy,
    /// Environment variable pass-through policy.
    pub env: EnvPolicy,
    /// Allowed credential names (never secret values).
    pub credentials: Vec<String>,
    /// Allowed MCP server names.
    pub mcp_servers: Vec<String>,
    /// Allowed plugin names. Empty means no plugin is allowed under this policy.
    #[serde(default)]
    pub plugins: Vec<String>,
    /// Allowed harness names. Empty means no harness is allowed under this policy.
    #[serde(default)]
    pub harnesses: Vec<String>,
    /// Compute resource ceilings.
    pub resources: ResourceLimits,
    /// Mandatory gVisor hardening controls.
    pub gvisor: GvisorControls,
}

impl Default for EffectivePolicy {
    fn default() -> Self {
        Self {
            version: 1,
            network: NetworkPolicy::default(),
            playwright: PlaywrightPolicy::default(),
            filesystem: FilesystemPolicy::default(),
            env: EnvPolicy::default(),
            credentials: Vec::new(),
            mcp_servers: Vec::new(),
            plugins: Vec::new(),
            harnesses: Vec::new(),
            resources: ResourceLimits::default(),
            gvisor: GvisorControls::default(),
        }
    }
}

/// Dedicated egress policy scoping Playwright/Chromium browser destinations.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PlaywrightPolicy {
    /// Enables dedicated Playwright browser egress confinement when `true`.
    #[serde(default)]
    pub enabled: bool,
    /// Allowed destination IPv4/IPv6 CIDRs or IP literals (e.g. `127.0.0.0/8`, `::1/128`).
    #[serde(default)]
    pub allow_cidrs: Vec<String>,
    /// Allowed destination FQDNs or `*.domain.tld` wildcards (`*.localhost` is rejected).
    #[serde(default)]
    pub allow_fqdns: Vec<String>,
    /// Allowed destination TCP ports (`1..=65535`).
    #[serde(default)]
    pub allow_ports: Vec<u16>,
    /// Denied destination IPv4/IPv6 CIDRs or IP literals (always takes precedence).
    #[serde(default)]
    pub deny_cidrs: Vec<String>,
}

/// Network egress policy.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NetworkPolicy {
    /// Ordered list of allowed outbound endpoints (`allow_private: false`
    /// entries appear before `allow_private: true` entries).
    pub endpoints: Vec<EndpointRule>,
}

/// One outbound network endpoint rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointRule {
    /// Exact hostname or wildcard `*.domain`.
    pub host: String,
    /// Destination TCP port (`1..=65535`).
    pub port: u16,
    /// Allowed binary paths; empty means any binary.
    #[serde(default)]
    pub binaries: Vec<String>,
    /// Whether this rule may resolve to a private/non-routable IP address.
    #[serde(default)]
    pub allow_private: bool,
}

/// Filesystem access rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemPolicy {
    /// Read-only paths.
    #[serde(default)]
    pub read_only: Vec<String>,
    /// Read-write paths.
    #[serde(default)]
    pub read_write: Vec<String>,
    /// Always-denied paths (takes precedence over `read_only` and `read_write`).
    #[serde(default)]
    pub deny: Vec<String>,
    /// Always `true` in effective policy; protects `.git/hooks` read-only.
    #[serde(default = "default_true")]
    pub protect_git_hooks: bool,
    /// The rules in force before each overlay. Access is the least that these
    /// lists and every ceiling allow, so an overlay can never widen access,
    /// however removing or adding an entry changes how links are judged.
    /// Anything that mounts paths must therefore ask [`resolve_fs_access`] and
    /// not read the lists above directly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ceilings: Vec<FilesystemPolicy>,
}

impl Default for FilesystemPolicy {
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

/// Environment variable pass-through policy.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvPolicy {
    /// Variable names forwarded into the sandbox.
    #[serde(default)]
    pub pass_through: Vec<String>,
}

/// Sandbox resource ceilings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// CPU count ceiling.
    pub cpus: u32,
    /// Memory ceiling in MiB.
    pub mem_mib: u64,
    /// Maximum number of processes/PIDs.
    pub pids_max: u32,
    /// Maximum open file descriptors.
    pub nofile: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            cpus: 4,
            mem_mib: 4096,
            pids_max: 1024,
            nofile: 65536,
        }
    }
}

/// Mandatory gVisor safety switches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GvisorControls {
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

impl Default for GvisorControls {
    fn default() -> Self {
        Self {
            enforce_tls_sni: true,
            enforce_binary_identity: true,
            guest_landlock: true,
        }
    }
}

fn default_true() -> bool {
    true
}

/// Local policy or overlay document parsed from YAML/JSON.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPolicyInput {
    /// Optional schema version (must be `1` if present).
    pub version: Option<u32>,
    /// Optional network section.
    pub network: Option<LocalNetworkInput>,
    /// Optional Playwright browser egress section (managed: tighten-only).
    #[serde(default)]
    pub playwright: Option<LocalPlaywrightInput>,
    /// Optional filesystem section.
    pub filesystem: Option<LocalFilesystemInput>,
    /// Optional env section.
    pub env: Option<EnvPolicy>,
    /// Optional credential names.
    pub credentials: Option<Vec<String>>,
    /// Optional MCP server names.
    pub mcp_servers: Option<Vec<String>>,
    /// Optional plugin names (managed: intersect only).
    pub plugins: Option<Vec<String>>,
    /// Optional harness names (managed: intersect only).
    pub harnesses: Option<Vec<String>>,
    /// Optional resource limits.
    pub resources: Option<LocalResourceInput>,
}

/// Playwright section of a local policy/overlay.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPlaywrightInput {
    /// Optional enable toggle (managed overlay may only set `false`).
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Optional allowed destination CIDRs/IPs (managed overlay intersects).
    #[serde(default)]
    pub allow_cidrs: Option<Vec<String>>,
    /// Optional allowed destination FQDNs/wildcards (managed overlay intersects).
    #[serde(default)]
    pub allow_fqdns: Option<Vec<String>>,
    /// Optional allowed destination TCP ports (managed overlay intersects).
    #[serde(default)]
    pub allow_ports: Option<Vec<u16>>,
    /// Optional denied destination CIDRs/IPs (managed overlay unions).
    #[serde(default)]
    pub deny_cidrs: Option<Vec<String>>,
}

impl LocalPlaywrightInput {
    /// Validates every CIDR, FQDN (rejecting `*.localhost`), and port (rejecting `0`).
    fn validate(&self) -> Result<(), AiSandboxError> {
        if let Some(cidrs) = &self.allow_cidrs {
            for (idx, raw) in cidrs.iter().enumerate() {
                parse_cidr(raw).map_err(|msg| {
                    AiSandboxError::Policy(format!("playwright.allow_cidrs[{idx}]: {msg}"))
                })?;
            }
        }
        if let Some(cidrs) = &self.deny_cidrs {
            for (idx, raw) in cidrs.iter().enumerate() {
                parse_cidr(raw).map_err(|msg| {
                    AiSandboxError::Policy(format!("playwright.deny_cidrs[{idx}]: {msg}"))
                })?;
            }
        }
        if let Some(fqdns) = &self.allow_fqdns {
            for (idx, raw) in fqdns.iter().enumerate() {
                validate_playwright_fqdn(raw).map_err(|msg| {
                    AiSandboxError::Policy(format!("playwright.allow_fqdns[{idx}]: {msg}"))
                })?;
            }
        }
        if let Some(ports) = &self.allow_ports {
            for (idx, &port) in ports.iter().enumerate() {
                if port == 0 {
                    return Err(AiSandboxError::Policy(format!(
                        "playwright.allow_ports[{idx}] must be 1..=65535"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Parsed pure-std IPv4 or IPv6 CIDR block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedCidr {
    V4 { net: u32, prefix: u8 },
    V6 { net: u128, prefix: u8 },
}

impl ParsedCidr {
    fn contains_ip(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { net, prefix }, IpAddr::V4(v4)) => {
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                (u32::from(v4) & mask) == (net & mask)
            }
            (Self::V6 { net, prefix }, IpAddr::V6(v6)) => {
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                (u128::from(v6) & mask) == (net & mask)
            }
            _ => false,
        }
    }

    fn is_subset_of(self, outer: Self) -> bool {
        match (self, outer) {
            (
                Self::V4 {
                    net: inner_net,
                    prefix: inner_pfx,
                },
                Self::V4 {
                    net: outer_net,
                    prefix: outer_pfx,
                },
            ) => {
                if inner_pfx < outer_pfx {
                    return false;
                }
                let mask = if outer_pfx == 0 {
                    0u32
                } else {
                    !0u32 << (32 - outer_pfx)
                };
                (inner_net & mask) == (outer_net & mask)
            }
            (
                Self::V6 {
                    net: inner_net,
                    prefix: inner_pfx,
                },
                Self::V6 {
                    net: outer_net,
                    prefix: outer_pfx,
                },
            ) => {
                if inner_pfx < outer_pfx {
                    return false;
                }
                let mask = if outer_pfx == 0 {
                    0u128
                } else {
                    !0u128 << (128 - outer_pfx)
                };
                (inner_net & mask) == (outer_net & mask)
            }
            _ => false,
        }
    }
}

/// Pure-std parser for an IPv4/IPv6 CIDR (`ip/prefix`) or bare IP literal.
fn parse_cidr(raw: &str) -> Result<ParsedCidr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw {
        return Err("CIDR/IP must be non-empty without surrounding whitespace".to_string());
    }
    if let Some((ip_s, pfx_s)) = raw.split_once('/') {
        if pfx_s.is_empty() || !pfx_s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid prefix length '{pfx_s}' in CIDR '{raw}'"));
        }
        let ip: IpAddr = ip_s
            .parse()
            .map_err(|_| format!("invalid IP address '{ip_s}' in CIDR '{raw}'"))?;
        let pfx: u8 = pfx_s
            .parse()
            .map_err(|_| format!("invalid prefix length '{pfx_s}' in CIDR '{raw}'"))?;
        match ip {
            IpAddr::V4(v4) if pfx <= 32 => {
                let mask = if pfx == 0 { 0u32 } else { !0u32 << (32 - pfx) };
                Ok(ParsedCidr::V4 {
                    net: u32::from(v4) & mask,
                    prefix: pfx,
                })
            }
            IpAddr::V6(v6) if pfx <= 128 => {
                let mask = if pfx == 0 {
                    0u128
                } else {
                    !0u128 << (128 - pfx)
                };
                Ok(ParsedCidr::V6 {
                    net: u128::from(v6) & mask,
                    prefix: pfx,
                })
            }
            IpAddr::V4(_) => Err(format!("CIDR '{raw}' prefix /{pfx} exceeds max /32")),
            IpAddr::V6(_) => Err(format!("CIDR '{raw}' prefix /{pfx} exceeds max /128")),
        }
    } else {
        match raw.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => Ok(ParsedCidr::V4 {
                net: u32::from(v4),
                prefix: 32,
            }),
            Ok(IpAddr::V6(v6)) => Ok(ParsedCidr::V6 {
                net: u128::from(v6),
                prefix: 128,
            }),
            Err(_) => Err(format!(
                "invalid IP literal '{raw}' (expected IP or IP/prefix CIDR)"
            )),
        }
    }
}

/// Validates a Playwright FQDN or leading `*.domain.tld` wildcard pattern.
/// Explicitly rejects `*.localhost` and single-label wildcards.
fn validate_playwright_fqdn(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw {
        return Err("FQDN must be non-empty without surrounding whitespace".to_string());
    }
    if raw.len() > 253 || raw.chars().any(|c| c.is_whitespace() || is_unsafe_char(c)) {
        return Err(format!("invalid FQDN '{raw}'"));
    }
    if raw.contains('/') {
        return Err(format!(
            "'{raw}' must be an FQDN or '*.domain.tld', not a CIDR (use playwright.allow_cidrs)"
        ));
    }
    let norm = raw.trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        return Err(format!("invalid FQDN '{raw}'"));
    }
    if norm == "*.localhost" || norm.ends_with(".localhost") && norm.starts_with("*.") {
        return Err(format!(
            "invalid wildcard '{raw}': '*.localhost' is rejected (use 'localhost' or '127.0.0.0/8')"
        ));
    }
    if let Some(rest) = norm.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') || !rest.contains('.') {
            return Err(format!(
                "invalid wildcard '{raw}': must match '*.domain.tld'"
            ));
        }
        validate_dns_labels(rest, raw)
    } else if norm.contains('*') {
        Err(format!(
            "invalid wildcard '{raw}': only leading '*.domain.tld' is permitted"
        ))
    } else {
        validate_dns_labels(&norm, raw)
    }
}

fn validate_dns_labels(domain: &str, raw: &str) -> Result<(), String> {
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("invalid hostname label in '{raw}'"));
        }
    }
    Ok(())
}

/// Network section of a local policy/overlay.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalNetworkInput {
    /// Optional endpoint list.
    pub endpoints: Option<Vec<EndpointRule>>,
}

/// Filesystem section of a local policy/overlay.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalFilesystemInput {
    /// Optional read-only paths.
    pub read_only: Option<Vec<String>>,
    /// Optional read-write paths.
    pub read_write: Option<Vec<String>>,
    /// Additional denied paths (unioned in managed mode).
    pub deny: Option<Vec<String>>,
}

impl LocalFilesystemInput {
    /// Normalises every path, refusing relative paths and `..`.
    fn normalized(self) -> Result<Self, AiSandboxError> {
        let all = |list: Option<Vec<String>>| {
            list.map(|l| {
                l.iter()
                    .map(|p| normalize_path(p))
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()
        };
        Ok(Self {
            read_only: all(self.read_only)?,
            read_write: all(self.read_write)?,
            deny: all(self.deny)?,
        })
    }
}

/// Resource ceilings in a local policy/overlay.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalResourceInput {
    /// Optional CPU limit.
    pub cpus: Option<u32>,
    /// Optional memory limit in MiB.
    pub mem_mib: Option<u64>,
    /// Optional PIDs limit.
    pub pids_max: Option<u32>,
    /// Optional open-file limit.
    pub nofile: Option<u64>,
}

impl LocalResourceInput {
    /// Refuses a limit of zero, which many launchers read as "unlimited".
    fn validate(&self) -> Result<(), AiSandboxError> {
        let zero = [
            ("cpus", self.cpus == Some(0)),
            ("mem_mib", self.mem_mib == Some(0)),
            ("pids_max", self.pids_max == Some(0)),
            ("nofile", self.nofile == Some(0)),
        ];
        match zero.iter().find(|(_, is_zero)| *is_zero) {
            Some((name, _)) => Err(AiSandboxError::Policy(format!(
                "resources.{name} must be at least 1"
            ))),
            None => Ok(()),
        }
    }
}

/// Checks a raw YAML/JSON overlay string for constructs that managed mode
/// rejects (`replace: true`, `null` deletions, `remove_*` keys, unknown keys).
///
/// Returns a list of human-readable violation messages (empty = valid).
pub fn check_overlay_for_managed(raw: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let parsed: Value = match serde_norway::from_str(raw) {
        Ok(v) => v,
        Err(err) => {
            violations.push(format!("invalid YAML/JSON syntax: {err}"));
            return violations;
        }
    };

    collect_overlay_violations(&parsed, "", &mut violations);

    if violations.is_empty() {
        match serde_json::from_value::<LocalPolicyInput>(parsed) {
            Ok(input) => {
                if let Some(pw) = &input.playwright
                    && let Err(err) = pw.validate()
                {
                    violations.push(err.to_string());
                }
                if let Some(Err(err)) = input.filesystem.map(LocalFilesystemInput::normalized) {
                    violations.push(err.to_string());
                }
            }
            Err(err) => violations.push(format!("unsupported overlay field: {err}")),
        }
    }

    violations
}

fn collect_overlay_violations(val: &Value, path: &str, out: &mut Vec<String>) {
    if let Value::Object(map) = val {
        for (k, v) in map {
            let full = if path.is_empty() {
                k.clone()
            } else {
                format!("{path}.{k}")
            };
            if k == "replace" && v == &Value::Bool(true) {
                out.push(format!("{full}: replace=true is forbidden in managed mode"));
            } else if k.starts_with("remove_") {
                out.push(format!(
                    "{full}: remove_* keys are forbidden in managed mode"
                ));
            } else if v.is_null() {
                out.push(format!(
                    "{full}: null deletion is forbidden in managed mode"
                ));
            } else {
                collect_overlay_violations(v, &full, out);
            }
        }
    } else if let Value::Array(arr) = val {
        for (idx, item) in arr.iter().enumerate() {
            let full = format!("{path}[{idx}]");
            collect_overlay_violations(item, &full, out);
        }
    }
}

/// Parses and validates a local overlay for managed mode, then tightens
/// `managed` using only restrictions present in the overlay.
pub fn apply_managed_overlay(
    managed: &EffectivePolicy,
    raw_overlay: &str,
) -> Result<EffectivePolicy, AiSandboxError> {
    let violations = check_overlay_for_managed(raw_overlay);
    if !violations.is_empty() {
        return Err(AiSandboxError::Policy(violations.join("; ")));
    }
    let overlay: LocalPolicyInput = serde_norway::from_str(raw_overlay)?;
    if let Some(ver) = overlay.version
        && ver != 1
    {
        return Err(AiSandboxError::Policy(format!(
            "unsupported policy version {ver}, expected 1"
        )));
    }

    let mut out = managed.clone();

    if let Some(net) = &overlay.network
        && let Some(eps) = &net.endpoints
    {
        out.network.endpoints = intersect_endpoints(&out.network.endpoints, eps);
    }

    if let Some(pw) = &overlay.playwright {
        pw.validate()?;
        if let Some(enabled) = pw.enabled {
            out.playwright.enabled &= enabled;
        }
        if let Some(allow_cidrs) = &pw.allow_cidrs {
            out.playwright.allow_cidrs = intersect_cidrs(&out.playwright.allow_cidrs, allow_cidrs);
        }
        if let Some(allow_fqdns) = &pw.allow_fqdns {
            out.playwright.allow_fqdns = intersect_fqdns(&out.playwright.allow_fqdns, allow_fqdns);
        }
        if let Some(allow_ports) = &pw.allow_ports {
            let b: BTreeSet<u16> = allow_ports.iter().copied().collect();
            let inter: BTreeSet<u16> = out
                .playwright
                .allow_ports
                .iter()
                .copied()
                .filter(|p| b.contains(p))
                .collect();
            out.playwright.allow_ports = inter.into_iter().collect();
        }
        if let Some(deny_cidrs) = &pw.deny_cidrs {
            let mut set: BTreeSet<String> = out.playwright.deny_cidrs.iter().cloned().collect();
            for c in deny_cidrs {
                set.insert(c.clone());
            }
            out.playwright.deny_cidrs = set.into_iter().collect();
        }
    }

    if let Some(fs) = overlay.filesystem {
        let fs = fs.normalized()?;
        // Read-only protection is monotonic: an overlay may add read-only
        // paths (downgrading access) but can never drop a managed entry,
        // which may be the only thing protecting a read_write subtree.
        if let Some(ro) = &fs.read_only {
            let mut set: BTreeSet<String> = out.filesystem.read_only.iter().cloned().collect();
            for p in ro {
                // A read-only entry also grants read access, so it must sit
                // inside a tree the managed policy already grants.
                let granted = managed
                    .filesystem
                    .read_only
                    .iter()
                    .chain(&managed.filesystem.read_write)
                    .any(|m| path_covers(Path::new(m), Path::new(p), false));
                if !granted {
                    return Err(AiSandboxError::Policy(format!(
                        "read_only path '{p}' is outside the paths the managed policy grants"
                    )));
                }
                set.insert(p.clone());
            }
            out.filesystem.read_only = set.into_iter().collect();
        }
        if let Some(rw) = &fs.read_write {
            out.filesystem.read_write = intersect_strings(&out.filesystem.read_write, rw);
        }
        if let Some(deny) = &fs.deny {
            let mut set: BTreeSet<String> = out.filesystem.deny.iter().cloned().collect();
            for d in deny {
                set.insert(d.clone());
            }
            out.filesystem.deny = set.into_iter().collect();
        }
        if out.filesystem != managed.filesystem {
            let mut before = managed.filesystem.clone();
            let mut ceilings = std::mem::take(&mut before.ceilings);
            ceilings.push(before);
            out.filesystem.ceilings = ceilings;
        }
    }

    if let Some(env) = &overlay.env {
        out.env.pass_through = intersect_strings(&out.env.pass_through, &env.pass_through);
    }

    if let Some(creds) = &overlay.credentials {
        let allowed: BTreeSet<&str> = out.credentials.iter().map(String::as_str).collect();
        for c in creds {
            if !allowed.contains(c.as_str()) {
                return Err(AiSandboxError::Policy(format!(
                    "credential '{c}' is not permitted by managed policy"
                )));
            }
        }
        out.credentials = intersect_strings(&out.credentials, creds);
    }

    if let Some(plugins) = &overlay.plugins {
        out.plugins = intersect_strings(&out.plugins, plugins);
    }
    if let Some(harnesses) = &overlay.harnesses {
        out.harnesses = intersect_strings(&out.harnesses, harnesses);
    }
    if let Some(mcps) = &overlay.mcp_servers {
        let allowed: BTreeSet<&str> = out.mcp_servers.iter().map(String::as_str).collect();
        for m in mcps {
            if !allowed.contains(m.as_str()) {
                return Err(AiSandboxError::Policy(format!(
                    "mcp_server '{m}' is not permitted by managed policy"
                )));
            }
        }
        out.mcp_servers = intersect_strings(&out.mcp_servers, mcps);
    }

    if let Some(res) = &overlay.resources {
        res.validate()?;
        if let Some(c) = res.cpus {
            out.resources.cpus = out.resources.cpus.min(c);
        }
        if let Some(m) = res.mem_mib {
            out.resources.mem_mib = out.resources.mem_mib.min(m);
        }
        if let Some(p) = res.pids_max {
            out.resources.pids_max = out.resources.pids_max.min(p);
        }
        if let Some(n) = res.nofile {
            out.resources.nofile = out.resources.nofile.min(n);
        }
    }

    Ok(out)
}

/// Whether `raw` is a whole local policy document, whatever it says. An empty
/// file is what a writer truncating in place leaves, so it is not one.
pub(crate) fn check_local_document(raw: &str) -> Result<(), AiSandboxError> {
    if raw.trim().is_empty() {
        return Err(AiSandboxError::Policy("the file is empty".to_string()));
    }
    serde_norway::from_str::<LocalPolicyInput>(raw)?;
    Ok(())
}

/// Compiles an [`EffectivePolicy`] from a local policy file in unmanaged mode.
pub fn compile_unmanaged_policy(raw: &str) -> Result<EffectivePolicy, AiSandboxError> {
    let input: LocalPolicyInput = serde_norway::from_str(raw)?;
    compile_policy_input(input)
}

/// Compiles an [`EffectivePolicy`] from an already-parsed policy document.
///
/// Used for both the managed policy delivered in module config and local
/// policy files. Sections that are absent compile to empty lists.
pub fn compile_policy_input(input: LocalPolicyInput) -> Result<EffectivePolicy, AiSandboxError> {
    if let Some(ver) = input.version
        && ver != 1
    {
        return Err(AiSandboxError::Policy(format!(
            "unsupported policy version {ver}, expected 1"
        )));
    }
    let mut out = EffectivePolicy::default();
    if let Some(net) = input.network
        && let Some(mut eps) = net.endpoints
    {
        // Keep allow_private=false before allow_private=true per contract.
        eps.sort_by_key(|e| e.allow_private);
        out.network.endpoints = eps;
    }
    if let Some(pw) = input.playwright {
        pw.validate()?;
        out.playwright = PlaywrightPolicy {
            enabled: pw.enabled.unwrap_or(false),
            allow_cidrs: pw.allow_cidrs.unwrap_or_default(),
            allow_fqdns: pw.allow_fqdns.unwrap_or_default(),
            allow_ports: pw.allow_ports.unwrap_or_default(),
            deny_cidrs: pw.deny_cidrs.unwrap_or_default(),
        };
    }
    if let Some(fs) = input.filesystem {
        let fs = fs.normalized()?;
        if let Some(ro) = fs.read_only {
            out.filesystem.read_only = ro;
        }
        if let Some(rw) = fs.read_write {
            out.filesystem.read_write = rw;
        }
        if let Some(deny) = fs.deny {
            out.filesystem.deny = deny;
        }
    }
    if let Some(env) = input.env {
        out.env = env;
    }
    if let Some(creds) = input.credentials {
        out.credentials = creds;
    }
    if let Some(mcps) = input.mcp_servers {
        out.mcp_servers = mcps;
    }
    if let Some(plugins) = input.plugins {
        out.plugins = plugins;
    }
    if let Some(harnesses) = input.harnesses {
        out.harnesses = harnesses;
    }
    if let Some(res) = input.resources {
        res.validate()?;
        if let Some(c) = res.cpus {
            out.resources.cpus = c;
        }
        if let Some(m) = res.mem_mib {
            out.resources.mem_mib = m;
        }
        if let Some(p) = res.pids_max {
            out.resources.pids_max = p;
        }
        if let Some(n) = res.nofile {
            out.resources.nofile = n;
        }
    }
    Ok(out)
}

fn intersect_strings(a: &[String], b: &[String]) -> Vec<String> {
    let b_set: BTreeSet<&str> = b.iter().map(String::as_str).collect();
    let mut out: BTreeSet<String> = BTreeSet::new();
    for item in a {
        if b_set.contains(item.as_str()) {
            out.insert(item.clone());
        }
    }
    out.into_iter().collect()
}

fn intersect_cidrs(a: &[String], b: &[String]) -> Vec<String> {
    let parsed_a: Vec<(&str, ParsedCidr)> = a
        .iter()
        .filter_map(|s| parse_cidr(s).ok().map(|p| (s.as_str(), p)))
        .collect();
    let parsed_b: Vec<(&str, ParsedCidr)> = b
        .iter()
        .filter_map(|s| parse_cidr(s).ok().map(|p| (s.as_str(), p)))
        .collect();
    let mut out = BTreeSet::new();
    for &(sa, pa) in &parsed_a {
        if parsed_b.iter().any(|&(_, pb)| pa.is_subset_of(pb)) {
            out.insert(sa.to_string());
        }
    }
    for &(sb, pb) in &parsed_b {
        if parsed_a.iter().any(|&(_, pa)| pb.is_subset_of(pa)) {
            out.insert(sb.to_string());
        }
    }
    out.into_iter().collect()
}

fn fqdn_covers(outer: &str, inner: &str) -> bool {
    let outer = outer.trim_end_matches('.').to_ascii_lowercase();
    let inner = inner.trim_end_matches('.').to_ascii_lowercase();
    if outer == inner {
        return true;
    }
    if let Some(outer_suffix) = outer.strip_prefix("*.") {
        if let Some(inner_suffix) = inner.strip_prefix("*.") {
            return inner_suffix.ends_with(outer_suffix)
                && inner_suffix.len() > outer_suffix.len()
                && inner_suffix.as_bytes()[inner_suffix.len() - outer_suffix.len() - 1] == b'.';
        }
        return host_matches(&outer, &inner);
    }
    false
}

fn intersect_fqdns(a: &[String], b: &[String]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for sa in a {
        let norm_a = sa.trim_end_matches('.').to_ascii_lowercase();
        if b.iter().any(|sb| fqdn_covers(sb, sa)) {
            out.insert(norm_a);
        }
    }
    for sb in b {
        let norm_b = sb.trim_end_matches('.').to_ascii_lowercase();
        if a.iter().any(|sa| fqdn_covers(sa, sb)) {
            out.insert(norm_b);
        }
    }
    out.into_iter().collect()
}

/// Returns `true` when `path` identifies a Playwright/Chromium browser binary.
///
/// Matches browsers under Playwright install roots (`/opt/ms-playwright/...` or
/// `.../ms-playwright/...` with basename `chrome*`, `chromium*`, `headless_shell`,
/// `firefox`, `webkitwebprocess`, or `webkitnetworkprocess`) and exact known
/// system browser locations (`/usr/local/bin/chromium`, `/usr/bin/chromium`,
/// `/usr/bin/chromium-browser`, `/usr/bin/google-chrome*`, and usr-merge `/bin/`
/// equivalents). Fake names such as `/tmp/chrome-evil` outside those roots
/// return `false`.
pub fn is_playwright_browser_binary(path: &str) -> bool {
    let raw = path.trim();
    if raw.is_empty()
        || raw == "UNATTRIBUTED"
        || !raw.starts_with('/')
        || raw.contains('\0')
        || raw.split('/').any(|seg| seg == "..")
    {
        return false;
    }
    // Canonicalize Debian/Ubuntu usr-merge prefixes to `/usr/bin/`.
    let norm = if let Some(rest) = raw.strip_prefix("/bin/") {
        format!("/usr/bin/{rest}")
    } else {
        raw.to_string()
    };
    let Some(base) = Path::new(&norm).file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let base_lc = base.to_ascii_lowercase();
    let in_playwright_root = norm.starts_with("/opt/ms-playwright/")
        || (norm.contains("/.cache/ms-playwright/")
            && !norm.starts_with("/tmp/")
            && !norm.starts_with("/var/tmp/"));
    if in_playwright_root {
        return base_lc.starts_with("chrome")
            || base_lc.starts_with("chromium")
            || matches!(
                base_lc.as_str(),
                "headless_shell" | "firefox" | "webkitwebprocess" | "webkitnetworkprocess"
            );
    }
    let parent = Path::new(&norm)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("");
    match parent {
        "/usr/local/bin" | "/usr/bin" => {
            matches!(
                base_lc.as_str(),
                "chromium" | "chromium-browser" | "chrome-headless-shell" | "google-chrome"
            ) || base_lc.starts_with("google-chrome-")
        }
        _ => false,
    }
}

/// Returns `true` if `host` matches a valid (non-`*.localhost`) entry in `policy.allow_fqdns`.
pub(crate) fn playwright_fqdn_allowed(policy: &PlaywrightPolicy, host: &str) -> bool {
    policy
        .allow_fqdns
        .iter()
        .any(|pat| validate_playwright_fqdn(pat).is_ok() && host_matches(pat, host))
}

/// Evaluates a Playwright/Chromium browser egress request against `policy`.
///
/// Browser binaries are evaluated strictly against [`PlaywrightPolicy`] and
/// never fall back to general `network.endpoints`. Loopback addresses
/// (`127.0.0.0/8`, `::1/128`, `localhost`, `host.gshell.internal`,
/// `host.openshell.internal`) are permitted when listed in `allow_cidrs` or
/// `allow_fqdns`, unless matched by `deny_cidrs`. `deny_cidrs` always wins.
pub fn check_playwright_egress(
    policy: &PlaywrightPolicy,
    host: &str,
    port: u16,
    resolved_ip: Option<IpAddr>,
) -> EgressDecision {
    if !policy.enabled {
        return EgressDecision {
            allowed: false,
            reason: "playwright_disabled".to_string(),
            matched_rule: None,
        };
    }
    let target = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if target.is_empty() || port == 0 {
        return EgressDecision {
            allowed: false,
            reason: "invalid_target".to_string(),
            matched_rule: None,
        };
    }
    let target_ip = resolved_ip.or_else(|| target.parse::<IpAddr>().ok());
    if let Some(ip) = target_ip
        && policy
            .deny_cidrs
            .iter()
            .any(|pat| parse_cidr(pat).is_ok_and(|cidr| cidr.contains_ip(ip)))
    {
        return EgressDecision {
            allowed: false,
            reason: "playwright_denied".to_string(),
            matched_rule: Some("playwright".to_string()),
        };
    }
    if !policy.allow_ports.contains(&port) {
        return EgressDecision {
            allowed: false,
            reason: "playwright_port_not_allowed".to_string(),
            matched_rule: None,
        };
    }
    let fqdn_ok = playwright_fqdn_allowed(policy, &target);
    let cidr_ok = target_ip.is_some_and(|ip| {
        policy
            .allow_cidrs
            .iter()
            .any(|pat| parse_cidr(pat).is_ok_and(|cidr| cidr.contains_ip(ip)))
    });
    if fqdn_ok || cidr_ok {
        return EgressDecision {
            allowed: true,
            reason: "allowed".to_string(),
            matched_rule: Some("playwright".to_string()),
        };
    }
    EgressDecision {
        allowed: false,
        reason: "playwright_no_matching_rule".to_string(),
        matched_rule: None,
    }
}

fn intersect_endpoints(a: &[EndpointRule], b: &[EndpointRule]) -> Vec<EndpointRule> {
    let mut out = Vec::new();
    for ea in a {
        for eb in b {
            if ea.host.eq_ignore_ascii_case(&eb.host) && ea.port == eb.port {
                let binaries = match (ea.binaries.is_empty(), eb.binaries.is_empty()) {
                    (true, true) => Vec::new(),
                    (true, false) => eb.binaries.clone(),
                    (false, true) => ea.binaries.clone(),
                    (false, false) => {
                        let inter = intersect_strings(&ea.binaries, &eb.binaries);
                        if inter.is_empty() {
                            continue;
                        }
                        inter
                    }
                };
                // Every managed rule that overlaps this entry must agree,
                // including wildcard rules the overlay did not list: the
                // egress check can no longer see a rule that was dropped.
                let managed_private = a
                    .iter()
                    .filter(|m| {
                        m.port == ea.port
                            && (host_matches(&m.host, &ea.host) || host_matches(&ea.host, &m.host))
                    })
                    .all(|m| m.allow_private);
                out.push(EndpointRule {
                    host: ea.host.clone(),
                    port: ea.port,
                    binaries,
                    allow_private: managed_private && eb.allow_private,
                });
            }
        }
    }
    out.sort_by_key(|e| e.allow_private);
    out
}

/// Outcome of an outbound egress check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressDecision {
    /// Whether the connection is permitted.
    pub allowed: bool,
    /// Human-readable reason for audit logs.
    pub reason: String,
    /// Matched rule description (`host:port`), if any.
    pub matched_rule: Option<String>,
}

/// Evaluates whether `(host, port, resolved_ip, binary_path)` is allowed by `policy`.
///
/// Enforces the exact rules from `ai-sandbox-machine-api.md`:
/// - An entry matches when `host` matches, `port` is equal, and `binaries` is
///   empty or contains `binary_path`.
/// - A connection with no matching entry is refused.
/// - A connection to a private/non-routable IP is allowed only if **every**
///   matching entry has `allow_private: true`.
pub fn check_egress(
    policy: &EffectivePolicy,
    host: &str,
    port: u16,
    resolved_ip: IpAddr,
    binary_path: Option<&str>,
) -> EgressDecision {
    let mut matched: Vec<&EndpointRule> = Vec::new();
    for rule in &policy.network.endpoints {
        if rule.port != port {
            continue;
        }
        if !host_matches(&rule.host, host) {
            continue;
        }
        if !rule.binaries.is_empty() {
            match binary_path {
                Some(bin) if rule.binaries.iter().any(|b| b == bin) => {}
                _ => continue,
            }
        }
        matched.push(rule);
    }

    if matched.is_empty() {
        return EgressDecision {
            allowed: false,
            reason: "no_matching_endpoint_rule".to_string(),
            matched_rule: None,
        };
    }

    let rule_label = format!("{}:{}", matched[0].host, matched[0].port);

    if is_private_ip(resolved_ip) && !matched.iter().all(|r| r.allow_private) {
        return EgressDecision {
            allowed: false,
            reason: "private_ip_blocked".to_string(),
            matched_rule: Some(rule_label),
        };
    }

    EgressDecision {
        allowed: true,
        reason: "allowed".to_string(),
        matched_rule: Some(rule_label),
    }
}

/// Matches an exact hostname or `*.domain` wildcard.
///
/// `*.example.com` matches `a.example.com` and `b.c.example.com`, but NOT
/// `example.com` itself.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let pat = pattern.trim_end_matches('.').to_ascii_lowercase();
    let target = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = pat.strip_prefix("*.") {
        if target.len() <= suffix.len() + 1 {
            return false;
        }
        target.ends_with(suffix) && target.as_bytes()[target.len() - suffix.len() - 1] == b'.'
    } else {
        pat == target
    }
}

/// Returns `true` if `ip` is any private, loopback, link-local, documentation,
/// multicast, reserved, or non-globally-routable address listed in
/// `ai-sandbox-machine-api.md`.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let u = u32::from(ip);
    // 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8
    if o[0] == 0 || o[0] == 10 || o[0] == 127 {
        return true;
    }
    // 100.64.0.0/10 (CGNAT)
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return true;
    }
    // 169.254.0.0/16 (link-local / cloud metadata)
    if o[0] == 169 && o[1] == 254 {
        return true;
    }
    // 172.16.0.0/12
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return true;
    }
    // 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16
    if o[0] == 192
        && ((o[1] == 0 && (o[2] == 0 || o[2] == 2)) || (o[1] == 88 && o[2] == 99) || o[1] == 168)
    {
        return true;
    }
    // 198.18.0.0/15, 198.51.100.0/24
    if o[0] == 198 && ((18..=19).contains(&o[1]) || (o[1] == 51 && o[2] == 100)) {
        return true;
    }
    // 203.0.113.0/24
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return true;
    }
    // 224.0.0.0 and above (multicast + reserved)
    if u >= 0xE000_0000 {
        return true;
    }
    false
}

fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    let u = u128::from(ip);
    // :: (unspecified) and ::1 (loopback)
    if u <= 1 {
        return true;
    }
    // IPv4-mapped ::ffff:0:0/96
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_private_ipv4(v4);
    }
    // IPv4-compatible ::/96
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        let v4 = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            seg[6] as u8,
            (seg[7] >> 8) as u8,
            seg[7] as u8,
        );
        return is_private_ipv4(v4);
    }
    // NAT64 64:ff9b::/96 (private if embedded IPv4 is private)
    if seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0
    {
        let v4 = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            seg[6] as u8,
            (seg[7] >> 8) as u8,
            seg[7] as u8,
        );
        return is_private_ipv4(v4);
    }
    // 64:ff9b:1::/48
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001 {
        return true;
    }
    // fc00::/7 (ULA)
    if (seg[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // fe80::/10 (link-local) and fec0::/10 (site-local)
    if (seg[0] & 0xffc0) == 0xfe80 || (seg[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // ff00::/8 (multicast)
    if (seg[0] & 0xff00) == 0xff00 {
        return true;
    }
    // 100::/64 (discard)
    if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
        return true;
    }
    // 2001::/23 (IETF protocol assignments)
    if seg[0] == 0x2001 && (seg[1] & 0xfe00) == 0 {
        return true;
    }
    // 2001:db8::/32 (documentation)
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return true;
    }
    // 2002::/16 (6to4)
    if seg[0] == 0x2002 {
        return true;
    }
    // 3fff::/20 (documentation)
    if seg[0] == 0x3fff && (seg[1] & 0xf000) == 0 {
        return true;
    }
    false
}

/// Filesystem access decision for a candidate path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsAccess {
    /// Explicitly denied.
    Deny,
    /// Read-only access.
    ReadOnly,
    /// Read-write access.
    ReadWrite,
    /// Not covered by any rule (default deny).
    None,
}

/// The answer to a filesystem access check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsResolution {
    /// What the sandbox may do with the path.
    pub access: FsAccess,
    /// The path the decision was made about, with every symlink resolved, when
    /// access is granted. The launcher must open and mount exactly this path,
    /// without following links: the requested one may since point elsewhere.
    pub resolved: Option<String>,
}

/// Resolves filesystem access for `target_path`: the least that the policy and
/// each of its ceilings allow. The invariant: for every path, access after
/// [`apply_managed_overlay`] is never more than access before it. A path that
/// is longer than 4096 bytes, lies in `/proc`, `/sys` or `/dev/fd`, or does not
/// resolve to a UTF-8 name is denied.
pub fn resolve_fs_access(
    policy: &EffectivePolicy,
    target_path: &str,
    home_dir: Option<&str>,
) -> FsAccess {
    resolve_fs(policy, target_path, home_dir).access
}

/// [`resolve_fs_access`] that also reports the path the decision applies to.
pub fn resolve_fs(
    policy: &EffectivePolicy,
    target_path: &str,
    home_dir: Option<&str>,
) -> FsResolution {
    let denied = FsResolution {
        access: FsAccess::Deny,
        resolved: None,
    };
    let fold = cfg!(target_os = "macos");
    let home = match home_dir.map(normalize_path) {
        Some(Ok(h)) if h.starts_with('/') => Some(h),
        Some(_) => return denied,
        None => None,
    };
    let requested = normalize_path(target_path)
        .ok()
        .and_then(|p| expand_home(&p, home.as_deref()));
    let Some(Ok(target)) = requested.map(|p| real_path(&p)) else {
        return denied;
    };
    let Some(name) = target.to_str().map(str::to_string) else {
        return denied;
    };
    let layers = std::iter::once(&policy.filesystem).chain(&policy.filesystem.ceilings);
    let access = layers
        .map(|fs| layer_access(fs, &target, home.as_deref(), fold))
        .min_by_key(|access| match access {
            FsAccess::Deny => 0,
            FsAccess::None => 1,
            FsAccess::ReadOnly => 2,
            FsAccess::ReadWrite => 3,
        })
        .unwrap_or(FsAccess::Deny);
    let granted = matches!(access, FsAccess::ReadOnly | FsAccess::ReadWrite);
    FsResolution {
        access,
        resolved: granted.then_some(name),
    }
}

/// Whether all of the tree at `tree`, a resolved path, may be mounted: a
/// mount carries everything beneath it, so the tree must have the access
/// itself and hold nothing the policy denies or, when `writable`, keeps
/// read-only. Blocks on the filesystem.
pub(crate) fn check_tree_grant(
    policy: &EffectivePolicy,
    tree: &str,
    writable: bool,
    home_dir: Option<&str>,
) -> Result<(), AiSandboxError> {
    let refuse = |why: &str| {
        Err(AiSandboxError::Policy(format!(
            "the policy does not allow mounting '{tree}': {why}"
        )))
    };
    match resolve_fs_access(policy, tree, home_dir) {
        FsAccess::ReadWrite => {}
        FsAccess::ReadOnly if !writable => {}
        _ => return refuse("it does not have that access"),
    }
    if holds_restricted_path(policy, Path::new(tree), writable, home_dir) {
        return refuse("a path beneath it is denied or read-only");
    }
    Ok(())
}

/// Whether a `deny` entry (or, with `read_only`, a `read_only` one) of the
/// policy or a ceiling lies at or beneath `tree`, as written or as resolved.
/// An entry that cannot be placed counts.
pub(crate) fn holds_restricted_path(
    policy: &EffectivePolicy,
    tree: &Path,
    read_only: bool,
    home_dir: Option<&str>,
) -> bool {
    let fold = cfg!(target_os = "macos");
    let layers = std::iter::once(&policy.filesystem).chain(&policy.filesystem.ceilings);
    layers
        .flat_map(|fs| {
            let kept = read_only.then_some(&fs.read_only);
            fs.deny.iter().chain(kept.into_iter().flatten())
        })
        .any(|raw| {
            let Some(lexical) = normalize_path(raw)
                .ok()
                .and_then(|p| expand_home(&p, home_dir))
            else {
                return true;
            };
            let real = real_path(&lexical).unwrap_or_else(|ancestor| ancestor);
            path_covers(tree, Path::new(&lexical), fold) || path_covers(tree, &real, fold)
        })
}

/// Whether a `deny` entry (or, with `read_only`, a `read_only` one) of the
/// policy or a ceiling lies above, at or beneath `tree`, comparing both as
/// written and as resolved. An entry that cannot be placed counts.
pub(crate) fn touches_rule(
    policy: &EffectivePolicy,
    tree: &str,
    read_only: bool,
    home_dir: Option<&str>,
) -> bool {
    let fold = cfg!(target_os = "macos");
    let real = real_path(tree).ok();
    let trees: Vec<&Path> = std::iter::once(Path::new(tree))
        .chain(real.as_deref())
        .collect();
    let layers = std::iter::once(&policy.filesystem).chain(&policy.filesystem.ceilings);
    layers
        .flat_map(|fs| {
            let kept = read_only.then_some(&fs.read_only);
            fs.deny.iter().chain(kept.into_iter().flatten())
        })
        .any(|raw| {
            let Some(lexical) = normalize_path(raw)
                .ok()
                .and_then(|p| expand_home(&p, home_dir))
            else {
                return true;
            };
            let resolved = real_path(&lexical).unwrap_or_else(|ancestor| ancestor);
            trees.iter().any(|tree| {
                [Path::new(&lexical), &resolved]
                    .iter()
                    .any(|entry| path_covers(entry, tree, fold) || path_covers(tree, entry, fold))
            })
        })
}

/// Access under one set of rules:
/// - `deny` always wins.
/// - Between `read_only` and `read_write`, the deepest matching path wins.
/// - On equal depth, `read_only` wins.
/// - Symlinks are resolved in the request and in every policy entry. A request
///   that cannot be resolved (relative, `..`, `~` without a home directory,
///   dangling or looping link, unreadable parent) is denied.
/// - An entry nested inside another allow entry never grants access outside
///   that enclosing entry, however its symlinks point. A redirected
///   `read_only` entry still downgrades whatever it points at.
/// - On macOS, `deny` and `read_only` match case-insensitively; grants match
///   exactly, so a case mismatch refuses rather than allows.
fn layer_access(fs: &FilesystemPolicy, target: &Path, home: Option<&str>, fold: bool) -> FsAccess {
    let expand = |raw: &str| expand_home(&normalize_path(raw).ok()?, home);

    for raw in &fs.deny {
        // A deny entry that cannot be applied refuses the request.
        let Some(lexical) = expand(raw) else {
            return FsAccess::Deny;
        };
        // An unresolvable entry denies its deepest resolvable ancestor.
        let real = real_path(&lexical).unwrap_or_else(|ancestor| ancestor);
        if path_covers(Path::new(&lexical), target, fold) || path_covers(&real, target, fold) {
            return FsAccess::Deny;
        }
    }

    struct Entry {
        lexical: PathBuf,
        real: Option<PathBuf>,
        read_only: bool,
    }
    let mut entries = Vec::new();
    let mut force_read_only = false;
    let allow = fs.read_only.iter().map(|p| (p, true));
    for (raw, read_only) in allow.chain(fs.read_write.iter().map(|p| (p, false))) {
        match expand(raw) {
            Some(lexical) => entries.push(Entry {
                real: real_path(&lexical).ok(),
                lexical: PathBuf::from(lexical),
                read_only,
            }),
            // A protection that cannot be placed downgrades every grant.
            None => force_read_only |= read_only,
        }
    }

    let mut best_ro: Option<usize> = None;
    let mut best_rw: Option<usize> = None;
    let mut granted_ro = false;
    for entry in &entries {
        let real = entry.real.as_deref().unwrap_or(&entry.lexical);
        let enclosing = entries
            .iter()
            .filter(|a| {
                path_covers(&a.lexical, &entry.lexical, fold)
                    && path_depth(&a.lexical) < path_depth(&entry.lexical)
            })
            .min_by_key(|a| path_depth(&a.lexical));
        let may_grant = entry.real.is_some()
            && enclosing.is_none_or(|a| {
                a.real
                    .as_deref()
                    .is_some_and(|outer| path_covers(outer, real, false))
            });
        let depth = path_depth(real);
        if may_grant && path_covers(real, target, false) {
            if entry.read_only {
                granted_ro = true;
            } else {
                best_rw = best_rw.max(Some(depth));
            }
        }
        if entry.read_only && path_covers(real, target, fold) {
            if may_grant {
                best_ro = best_ro.max(Some(depth));
            } else {
                force_read_only = true;
            }
        }
    }

    match best_rw {
        Some(rw) if force_read_only || best_ro.is_some_and(|ro| ro >= rw) => FsAccess::ReadOnly,
        Some(_) => FsAccess::ReadWrite,
        None if granted_ro => FsAccess::ReadOnly,
        None => FsAccess::None,
    }
}

/// Normalises an absolute or `~`-rooted path: collapses `.` and repeated or
/// trailing `/`, and refuses `..`, NUL and every other relative form.
pub(crate) fn normalize_path(raw: &str) -> Result<String, AiSandboxError> {
    let refuse = |why: &str| AiSandboxError::Policy(format!("path '{raw}' {why}"));
    if raw.len() > MAX_PATH_BYTES {
        return Err(AiSandboxError::Policy(format!(
            "a path is longer than {MAX_PATH_BYTES} bytes"
        )));
    }
    if raw.contains('\0') {
        return Err(refuse("contains a NUL byte"));
    }
    let (root, rest) = if let Some(rest) = raw.strip_prefix('/') {
        ("/", rest)
    } else if raw == "~" {
        ("~", "")
    } else if let Some(rest) = raw.strip_prefix("~/") {
        ("~", rest)
    } else {
        return Err(refuse("must be absolute or start with '~/'"));
    };
    let parts: Vec<&str> = rest
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    if parts.contains(&"..") {
        return Err(refuse("must not contain '..'"));
    }
    let normalized = match (root, parts.is_empty()) {
        (_, true) => root.to_string(),
        ("/", false) => format!("/{}", parts.join("/")),
        (_, false) => format!("~/{}", parts.join("/")),
    };
    if in_process_view(Path::new(&normalized)) {
        return Err(refuse("is in /proc, /sys or /dev/fd"));
    }
    Ok(normalized)
}

/// Expands a normalised `~` path; `None` when no home directory is known.
fn expand_home(path: &str, home: Option<&str>) -> Option<String> {
    let Some(rest) = path.strip_prefix('~') else {
        return Some(path.to_string());
    };
    let home = home?.trim_end_matches('/');
    Some(match format!("{home}{rest}") {
        p if p.is_empty() => "/".to_string(),
        p => p,
    })
}

/// Longest path accepted from a request or a policy.
const MAX_PATH_BYTES: usize = 4096;
/// Symlinks followed while resolving one path.
#[cfg(unix)]
const MAX_SYMLINK_HOPS: usize = 40;

/// Paths that mean something different in every process: resolving one here
/// would answer for this service, not for the sandbox.
fn in_process_view(path: &Path) -> bool {
    ["/proc", "/sys", "/dev/fd"]
        .iter()
        .any(|root| path.starts_with(root))
}

/// Resolves every symlink in a normalised absolute path, one component at a
/// time so that no hop through `/proc`, `/sys` or `/dev/fd` goes unseen.
/// Components that do not exist yet are kept as written, so new files can be
/// checked. On failure (dangling or looping link, unreadable or non-directory
/// parent, refused hop) the error carries the deepest ancestor that did
/// resolve. Blocks on the filesystem: callers serving requests use `FsPool`.
#[cfg(unix)]
pub(crate) fn real_path(path: &str) -> Result<PathBuf, PathBuf> {
    let mut current = PathBuf::from("/");
    if path.len() > MAX_PATH_BYTES {
        return Err(current);
    }
    let parts = |p: &Path| -> Vec<OsString> {
        p.components()
            .filter(|c| !matches!(c, Component::RootDir))
            .map(|c| c.as_os_str().to_os_string())
            .collect()
    };
    let mut queue: VecDeque<OsString> = parts(Path::new(path)).into();
    // How many components at the front of the queue came from a link.
    let mut from_link = 0usize;
    let mut hops = 0usize;
    while let Some(part) = queue.pop_front() {
        let linked = from_link > 0;
        from_link = from_link.saturating_sub(1);
        if part == ".." {
            current.pop();
            continue;
        }
        let next = current.join(&part);
        if in_process_view(&next) {
            return Err(current);
        }
        match std::fs::symlink_metadata(&next) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                let Ok(link) = std::fs::read_link(&next) else {
                    return Err(current);
                };
                if hops > MAX_SYMLINK_HOPS {
                    return Err(current);
                }
                if link.is_absolute() {
                    current = PathBuf::from("/");
                }
                let target = parts(&link);
                from_link += target.len();
                for part in target.into_iter().rev() {
                    queue.push_front(part);
                }
            }
            Ok(meta) if meta.is_dir() || queue.is_empty() => current = next,
            // A missing name is kept as written, unless a link promised it.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !linked => {
                current = next;
                current.extend(queue.drain(..));
            }
            _ => return Err(current),
        }
    }
    Ok(current)
}

#[cfg(not(unix))]
pub(crate) fn real_path(path: &str) -> Result<PathBuf, PathBuf> {
    if path.len() > MAX_PATH_BYTES {
        return Err(PathBuf::from("/"));
    }
    let mut stack: Vec<&str> = Vec::new();
    for part in path.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            stack.pop();
            continue;
        }
        let next = if stack.is_empty() {
            format!("/{part}")
        } else {
            format!("/{}/{part}", stack.join("/"))
        };
        if in_process_view(Path::new(&next)) {
            let parent = if stack.is_empty() {
                "/".to_string()
            } else {
                format!("/{}", stack.join("/"))
            };
            return Err(PathBuf::from(parent));
        }
        stack.push(part);
    }
    if stack.is_empty() {
        Ok(PathBuf::from("/"))
    } else {
        Ok(PathBuf::from(format!("/{}", stack.join("/"))))
    }
}

/// Component-wise prefix test on normalised paths, comparing the OS bytes.
/// `fold` compares case-insensitively.
fn path_covers(prefix: &Path, target: &Path, fold: bool) -> bool {
    let bytes = |p: &Path| {
        let raw = p.as_os_str().as_encoded_bytes();
        match (fold, p.to_str()) {
            (false, _) => raw.to_vec(),
            (true, Some(text)) => text.to_lowercase().into_bytes(),
            (true, None) => raw.to_ascii_lowercase(),
        }
    };
    let (prefix, target) = (bytes(prefix), bytes(target));
    if prefix == b"/" {
        return target.starts_with(b"/");
    }
    target
        .strip_prefix(prefix.as_slice())
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
}

fn path_depth(path: &Path) -> usize {
    path.components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count()
}

/// Validates a sandbox ID against `^[a-z0-9][a-z0-9._-]{0,127}$`.
pub fn validate_sandbox_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_SANDBOX_ID_LEN {
        return false;
    }
    let bytes = id.as_bytes();
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

/// Validates a 64-character lowercase hexadecimal SHA-256 ETag.
pub fn validate_etag_hex(etag: &str) -> bool {
    etag.len() == ETAG_HEX_LEN && etag.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns `true` if `c` is an unsafe control/invisible/bidi character per
/// `ai-sandbox-machine-api.md` (ZWJ `U+200D` and ZWNJ `U+200C` are allowed).
pub fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{061C}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Replaces unsafe characters with `?` and truncates to `max_chars` (appending
/// `…` when truncated).
pub fn sanitize_unsafe_chars(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let cleaned: String = input
        .chars()
        .map(|c| if is_unsafe_char(c) { '?' } else { c })
        .collect();
    let count = cleaned.chars().count();
    if count <= max_chars {
        return cleaned;
    }
    let mut out: String = cleaned.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Validates strict text (`name`, `platform`, `module_version`, `agent`):
/// trimmed, 1..=255 chars, no unsafe chars, and not composed solely of
/// joiners/whitespace.
pub fn validate_strict_text(raw: &str) -> Result<String, AiSandboxError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 255 {
        return Err(AiSandboxError::Policy(
            "text must be between 1 and 255 characters".to_string(),
        ));
    }
    if trimmed.chars().any(is_unsafe_char) {
        return Err(AiSandboxError::Policy(
            "text contains unsafe control or formatting characters".to_string(),
        ));
    }
    if trimmed
        .chars()
        .all(|c| c.is_whitespace() || c == '\u{200C}' || c == '\u{200D}')
    {
        return Err(AiSandboxError::Policy(
            "text must not consist solely of joiners or whitespace".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Generates a random lowercase canonical UUID v4 string (`8-4-4-4-12`).
pub fn new_uuid_v4() -> String {
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// Formats a [`SystemTime`] as ISO-8601 UTC with `Z` suffix (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_z(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Returns the current UTC timestamp formatted with `Z`.
pub fn now_utc_z() -> String {
    format_utc_z(SystemTime::now())
}

/// Parses an ISO-8601 timestamp with `Z` or `±hh:mm` offset into UNIX epoch seconds.
pub fn parse_iso8601_utc_secs(s: &str) -> Option<i64> {
    // The offset is sliced by byte position below.
    if !s.is_ascii() || s.len() > 40 {
        return None;
    }
    let (dt, offset_secs) = if let Some(stripped) = s.strip_suffix('Z') {
        (stripped, 0i64)
    } else if s.len() >= 6 {
        let split = s.len() - 6;
        let sign = match s.as_bytes()[split] {
            b'+' => 1i64,
            b'-' => -1i64,
            _ => return None,
        };
        let off = &s[split + 1..];
        if off.as_bytes().get(2) != Some(&b':') {
            return None;
        }
        let oh: i64 = off[..2].parse().ok()?;
        let om: i64 = off[3..5].parse().ok()?;
        if oh > 23 || om > 59 {
            return None;
        }
        (&s[..split], sign * (oh * 3600 + om * 60))
    } else {
        return None;
    };

    let (date_part, time_part) = dt.split_once('T')?;
    let mut dp = date_part.split('-');
    let y: i64 = dp.next()?.parse().ok()?;
    let m: u32 = dp.next()?.parse().ok()?;
    let d: u32 = dp.next()?.parse().ok()?;
    if dp.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }

    let time_no_frac = time_part.split('.').next()?;
    let mut tp = time_no_frac.split(':');
    let hh: i64 = tp.next()?.parse().ok()?;
    let mm: i64 = tp.next()?.parse().ok()?;
    let ss: i64 = tp.next()?.parse().ok()?;
    if tp.next().is_some() || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }

    let days = days_from_civil(y, m, d);
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss - offset_secs)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    (y, m as u32, d as u32)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_host_matching_requires_subdomain() {
        assert!(host_matches("*.example.com", "a.example.com"));
        assert!(host_matches("*.example.com", "b.c.example.com"));
        assert!(!host_matches("*.example.com", "example.com"));
        assert!(host_matches("api.github.com", "API.GITHUB.COM"));
    }

    #[test]
    fn private_ip_covers_all_spec_ranges() {
        let privates = [
            "0.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "::",
            "::1",
            "fc00::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "100::1",
            "2001:2::1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
            "64:ff9b:1::1",
            "::ffff:127.0.0.1",
            "64:ff9b::10.0.0.1",
        ];
        for s in privates {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_private_ip(ip), "{s} must be private");
        }
        let publics = ["1.1.1.1", "8.8.8.8", "140.82.121.4", "2606:4700:4700::1111"];
        for s in publics {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_private_ip(ip), "{s} must be public");
        }
    }

    #[test]
    fn egress_blocks_private_ip_unless_all_matching_rules_allow_private() {
        let mut policy = EffectivePolicy::default();
        policy.network.endpoints = vec![
            EndpointRule {
                host: "svc.internal".to_string(),
                port: 443,
                binaries: vec![],
                allow_private: false,
            },
            EndpointRule {
                host: "svc.internal".to_string(),
                port: 443,
                binaries: vec!["/usr/bin/curl".to_string()],
                allow_private: true,
            },
        ];
        let ip: IpAddr = "10.0.0.5".parse().unwrap();
        let d = check_egress(&policy, "svc.internal", 443, ip, Some("/usr/bin/curl"));
        assert!(!d.allowed);
        assert_eq!(d.reason, "private_ip_blocked");
    }

    #[test]
    fn filesystem_resolution_respects_deny_depth_and_ro_tiebreak() {
        let mut policy = EffectivePolicy::default();
        policy.filesystem.read_only = vec!["/opt".to_string(), "/opt/shared".to_string()];
        policy.filesystem.read_write = vec!["/opt/work".to_string(), "/opt/shared".to_string()];
        policy.filesystem.deny = vec!["/opt/work/secret".to_string()];

        assert_eq!(
            resolve_fs_access(&policy, "/opt/work/secret/key", None),
            FsAccess::Deny
        );
        assert_eq!(
            resolve_fs_access(&policy, "/opt/work/file", None),
            FsAccess::ReadWrite
        );
        assert_eq!(
            resolve_fs_access(&policy, "/opt/shared/file", None),
            FsAccess::ReadOnly
        );
        assert_eq!(
            resolve_fs_access(&policy, "/etc/passwd", None),
            FsAccess::None
        );
    }

    #[test]
    fn managed_overlay_rejects_replace_remove_null_and_widening() {
        let bad_replace = "replace: true\n";
        assert!(!check_overlay_for_managed(bad_replace).is_empty());

        let bad_remove = "filesystem:\n  remove_deny: [\"/etc\"]\n";
        assert!(!check_overlay_for_managed(bad_remove).is_empty());

        let bad_null = "credentials: null\n";
        assert!(!check_overlay_for_managed(bad_null).is_empty());

        let base = EffectivePolicy {
            credentials: vec!["github-readonly".to_string()],
            ..Default::default()
        };
        let widen = "credentials: [\"github-readonly\", \"admin-key\"]\n";
        assert!(apply_managed_overlay(&base, widen).is_err());
    }

    #[test]
    fn strict_text_and_timestamp_roundtrip() {
        assert!(validate_strict_text("\u{200D}\u{200C} ").is_err());
        assert!(validate_strict_text("host-01\u{200D}a").is_ok());
        assert!(validate_sandbox_id("sbx-01.test_1"));
        assert!(!validate_sandbox_id("-bad"));
        let ts = "2026-12-25T10:00:00Z";
        let secs = parse_iso8601_utc_secs(ts).unwrap();
        assert_eq!(
            format_utc_z(UNIX_EPOCH + std::time::Duration::from_secs(secs as u64)),
            ts
        );
    }

    #[test]
    fn plugins_and_harnesses_compile_and_default_to_none() {
        let p = compile_unmanaged_policy("plugins: [github-mcp]\nharnesses: [claude]\n").unwrap();
        assert_eq!(p.plugins, vec!["github-mcp".to_string()]);
        assert_eq!(p.harnesses, vec!["claude".to_string()]);
        let empty = compile_unmanaged_policy("version: 1\n").unwrap();
        assert!(empty.plugins.is_empty());
        assert!(empty.harnesses.is_empty());
    }

    #[test]
    fn overlay_can_only_intersect_plugins_and_harnesses() {
        let base = compile_unmanaged_policy("plugins: [a, b]\nharnesses: [x]\n").unwrap();
        let narrowed = apply_managed_overlay(&base, "plugins: [b, c]\n").unwrap();
        assert_eq!(narrowed.plugins, vec!["b".to_string()]);
        assert_eq!(narrowed.harnesses, vec!["x".to_string()]);
        let cleared = apply_managed_overlay(&base, "harnesses: [y]\n").unwrap();
        assert!(cleared.harnesses.is_empty());
    }

    #[test]
    fn endpoint_and_env_entries_reject_unknown_keys() {
        assert!(
            compile_unmanaged_policy(
                "network:\n  endpoints:\n    - host: a.example\n      port: 443\n      bogus: 1\n"
            )
            .is_err()
        );
        assert!(compile_unmanaged_policy("env:\n  pass_through: [A]\n  bogus: 1\n").is_err());
    }

    #[test]
    fn overlay_cannot_remove_managed_read_only_protection() {
        let managed = compile_unmanaged_policy(
            "filesystem:\n  read_write: [/work]\n  read_only: [/work/prod-config]\n",
        )
        .unwrap();
        let out = apply_managed_overlay(&managed, "filesystem:\n  read_only: []\n").unwrap();
        assert!(
            out.filesystem
                .read_only
                .contains(&"/work/prod-config".to_string())
        );
    }

    #[test]
    fn overlay_read_only_entries_are_added_not_discarded() {
        let managed = compile_unmanaged_policy("filesystem:\n  read_write: [/work]\n").unwrap();
        let out =
            apply_managed_overlay(&managed, "filesystem:\n  read_only: [/work/vendor]\n").unwrap();
        assert!(
            out.filesystem
                .read_only
                .contains(&"/work/vendor".to_string())
        );
    }

    fn managed(yaml: &str) -> EffectivePolicy {
        compile_unmanaged_policy(yaml).expect("test policy compiles")
    }

    #[test]
    fn overlay_read_only_outside_managed_trees_is_rejected() {
        let base = managed("filesystem:\n  read_write: [/work]\n  read_only: [/opt/ref]\n");
        for bad in ["/", "/etc", "/etc/shadow", "/workx"] {
            let ov = format!("filesystem:\n  read_only: [\"{bad}\"]\n");
            let res = apply_managed_overlay(&base, &ov);
            assert!(res.is_err(), "{bad} must be rejected, got {res:?}");
        }
        let out = apply_managed_overlay(
            &base,
            "filesystem:\n  read_only: [/work/vendor, /opt/ref, /opt/ref/a]\n",
        )
        .unwrap();
        assert_eq!(resolve_fs_access(&out, "/etc/shadow", None), FsAccess::None);
        assert_eq!(
            resolve_fs_access(&out, "/work/vendor/a", None),
            FsAccess::ReadOnly
        );
    }

    #[test]
    fn overlay_deny_adds_to_managed_deny() {
        let base = managed("filesystem:\n  deny: [/a]\n");
        let out = apply_managed_overlay(&base, "filesystem:\n  deny: [/b]\n").unwrap();
        assert_eq!(
            out.filesystem.deny,
            vec!["/a".to_string(), "/b".to_string()]
        );
    }

    #[test]
    fn overlay_cannot_add_an_mcp_server() {
        let base = managed("mcp_servers: [docs]\n");
        assert!(apply_managed_overlay(&base, "mcp_servers: [docs, evil]\n").is_err());
        let out = apply_managed_overlay(&base, "mcp_servers: []\n").unwrap();
        assert!(out.mcp_servers.is_empty());
    }

    #[test]
    fn overlay_resources_only_lower_ceilings() {
        let base = managed("resources:\n  cpus: 4\n  mem_mib: 4096\n");
        let higher =
            apply_managed_overlay(&base, "resources:\n  cpus: 64\n  mem_mib: 999999\n").unwrap();
        assert_eq!(higher.resources.cpus, 4);
        assert_eq!(higher.resources.mem_mib, 4096);
        let lower =
            apply_managed_overlay(&base, "resources:\n  cpus: 2\n  mem_mib: 1024\n").unwrap();
        assert_eq!(lower.resources.cpus, 2);
        assert_eq!(lower.resources.mem_mib, 1024);
    }

    fn rule(host: &str, allow_private: bool) -> String {
        format!("    - host: \"{host}\"\n      port: 443\n      allow_private: {allow_private}\n")
    }

    #[test]
    fn surviving_endpoint_allow_private_is_anded_over_every_matching_managed_rule() {
        let cases = [
            // (managed rules, overlay entry)
            (vec![("a.corp", false), ("*.corp", true)], "*.corp"),
            (vec![("a.corp", true), ("*.corp", false)], "a.corp"),
            (vec![("*.corp", true), ("*.x.corp", false)], "*.x.corp"),
            (vec![("*.x.corp", false), ("*.corp", true)], "*.corp"),
        ];
        for (rules, survivor) in cases {
            let mut yaml = "network:\n  endpoints:\n".to_string();
            for (h, ap) in &rules {
                yaml.push_str(&rule(h, *ap));
            }
            let ov = format!("network:\n  endpoints:\n{}", rule(survivor, true));
            let out = apply_managed_overlay(&managed(&yaml), &ov).unwrap();
            assert_eq!(out.network.endpoints.len(), 1, "{rules:?} {survivor}");
            assert!(
                !out.network.endpoints[0].allow_private,
                "{rules:?} {survivor} must not allow private addresses"
            );
        }
    }

    #[test]
    fn dot_dot_is_rejected_and_dot_and_double_slash_are_collapsed() {
        for bad in ["/work/../etc", "~/a/..", "relative/path", "~user/x", ""] {
            for key in ["read_only", "read_write", "deny"] {
                let y = format!("filesystem:\n  {key}: [\"{bad}\"]\n");
                assert!(
                    compile_unmanaged_policy(&y).is_err(),
                    "{key} {bad:?} must be rejected"
                );
                let base = managed("filesystem:\n  read_only: [/]\n");
                assert!(
                    apply_managed_overlay(&base, &y).is_err(),
                    "overlay {key} {bad:?} must be rejected"
                );
            }
        }
        let p = managed("filesystem:\n  read_write: [\"//work/./a//\"]\n  deny: [\"~/./s/\"]\n");
        assert_eq!(p.filesystem.read_write, vec!["/work/a".to_string()]);
        assert_eq!(p.filesystem.deny, vec!["~/s".to_string()]);
    }

    #[test]
    fn requests_are_normalised_and_unresolvable_requests_are_denied() {
        let p =
            managed("filesystem:\n  read_write: [/nonexistent-w]\n  deny: [/nonexistent-w/s]\n");
        for denied in ["/nonexistent-w/../etc/passwd", "nonexistent-w/a", "~/a", ""] {
            assert_eq!(
                resolve_fs_access(&p, denied, None),
                FsAccess::Deny,
                "{denied:?}"
            );
        }
        assert_eq!(
            resolve_fs_access(&p, "//nonexistent-w/./s//key", None),
            FsAccess::Deny
        );
        assert_eq!(
            resolve_fs_access(&p, "//nonexistent-w/./new-file", None),
            FsAccess::ReadWrite
        );
    }

    #[test]
    fn case_folding_is_applied_only_when_asked() {
        assert!(path_covers(
            Path::new("/Work/Secret"),
            Path::new("/work/secret/k"),
            true
        ));
        assert!(!path_covers(
            Path::new("/Work/Secret"),
            Path::new("/work/secret/k"),
            false
        ));
        assert!(!path_covers(Path::new("/work"), Path::new("/workx"), true));
    }

    #[cfg(unix)]
    struct Tree {
        _dir: tempfile::TempDir,
        root: String,
    }

    #[cfg(unix)]
    impl Tree {
        fn new(dirs: &[&str]) -> Self {
            let dir = tempfile::TempDir::new().unwrap();
            let root = std::fs::canonicalize(dir.path()).unwrap();
            for d in dirs {
                std::fs::create_dir_all(root.join(d)).unwrap();
            }
            Self {
                root: root.display().to_string(),
                _dir: dir,
            }
        }
        fn p(&self, rel: &str) -> String {
            format!("{}/{rel}", self.root)
        }
        fn link(&self, target: &str, rel: &str) {
            std::os::unix::fs::symlink(target, self.p(rel)).unwrap();
        }
        fn policy(&self, rw: &[&str], ro: &[&str], deny: &[&str]) -> EffectivePolicy {
            let mut p = EffectivePolicy::default();
            p.filesystem.read_write = rw.iter().map(|r| self.p(r)).collect();
            p.filesystem.read_only = ro.iter().map(|r| self.p(r)).collect();
            p.filesystem.deny = deny.iter().map(|r| self.p(r)).collect();
            p
        }
        fn access(&self, p: &EffectivePolicy, rel: &str) -> FsAccess {
            resolve_fs_access(p, &self.p(rel), None)
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_in_requests_are_resolved_before_matching() {
        let t = Tree::new(&["work/prod", "secret", "outside"]);
        t.link(&t.p("secret"), "work/to-secret");
        t.link(&t.p("outside"), "work/to-outside");
        t.link(&t.p("work/prod"), "work/alias");
        t.link(&t.p("nowhere"), "work/dangling");
        t.link(&t.p("work/loop"), "work/loop");
        let p = t.policy(&["work"], &["work/prod"], &["secret"]);
        assert_eq!(t.access(&p, "work/to-secret/key"), FsAccess::Deny);
        assert_eq!(t.access(&p, "work/to-outside/f"), FsAccess::None);
        assert_eq!(t.access(&p, "work/alias/f"), FsAccess::ReadOnly);
        assert_eq!(t.access(&p, "work/dangling"), FsAccess::Deny);
        assert_eq!(t.access(&p, "work/loop/f"), FsAccess::Deny);
        assert_eq!(t.access(&p, "work/new"), FsAccess::ReadWrite);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_policy_entries_cannot_widen_access() {
        let t = Tree::new(&["work/other", "secret", "real-deny", "outside"]);
        // A deny entry that is itself a link protects the link's destination.
        t.link(&t.p("real-deny"), "deny-link");
        // Entries nested in a writable tree and pointed elsewhere.
        t.link(&t.p("outside"), "work/prod");
        t.link(&t.p("work/other"), "work/inside");
        let p = t.policy(&["work"], &["work/prod", "work/inside"], &["deny-link"]);
        let wide = t.policy(&["work", "real-deny"], &[], &["deny-link"]);
        assert_eq!(t.access(&wide, "real-deny/k"), FsAccess::Deny);
        assert_eq!(t.access(&p, "outside/f"), FsAccess::None);
        assert_eq!(t.access(&p, "work/prod/f"), FsAccess::None);
        assert_eq!(t.access(&p, "work/other/f"), FsAccess::ReadOnly);
        // A redirected protection still downgrades a tree granted elsewhere.
        let q = t.policy(&["work", "outside"], &["work/prod"], &[]);
        assert_eq!(t.access(&q, "outside/f"), FsAccess::ReadOnly);
    }

    #[cfg(unix)]
    #[test]
    fn overlay_read_only_symlink_cannot_grant_what_managed_policy_does_not() {
        let t = Tree::new(&["work", "secret"]);
        t.link(&t.p("secret"), "work/link");
        let base = t.policy(&[], &["work"], &[]);
        let ov = format!("filesystem:\n  read_only: [\"{}\"]\n", t.p("work/link"));
        let out = apply_managed_overlay(&base, &ov).unwrap();
        assert_eq!(t.access(&out, "secret/shadow"), FsAccess::None);
        assert_eq!(t.access(&out, "work/link/shadow"), FsAccess::None);
    }

    #[cfg(unix)]
    #[test]
    fn nested_protections_and_denies_survive_removing_their_tree() {
        let t = Tree::new(&["work/sub", "secret"]);
        t.link(&t.p("secret"), "work/sub/tosecret");
        let base = t.policy(&["work"], &["work/sub"], &["secret"]);
        let out = apply_managed_overlay(&base, "filesystem:\n  read_write: []\n").unwrap();
        assert_eq!(t.access(&out, "work/f"), FsAccess::None);
        assert_eq!(t.access(&out, "work/sub/f"), FsAccess::ReadOnly);
        assert_eq!(t.access(&out, "work/sub/tosecret/f"), FsAccess::Deny);
        assert_eq!(t.access(&out, "secret/f"), FsAccess::Deny);
    }

    /// How much an access lets the sandbox do.
    #[cfg(unix)]
    fn rank(access: FsAccess) -> u8 {
        match access {
            FsAccess::Deny => 0,
            FsAccess::None => 1,
            FsAccess::ReadOnly => 2,
            FsAccess::ReadWrite => 3,
        }
    }

    #[cfg(unix)]
    #[test]
    fn overlay_cannot_redirect_access_by_removing_the_enclosing_entry() {
        let t = Tree::new(&["work", "outside"]);
        t.link(&t.p("outside"), "work/link");
        let base = t.policy(&["work"], &[], &[]);
        let ov = format!(
            "filesystem:\n  read_write: []\n  read_only: [\"{}\"]\n",
            t.p("work/link")
        );
        let out = apply_managed_overlay(&base, &ov).unwrap();
        assert_eq!(t.access(&out, "outside/secret"), FsAccess::None);
        assert_eq!(t.access(&out, "work/link/secret"), FsAccess::None);
    }

    /// For every generated managed policy and overlay, and every path of a
    /// small tree with links, the overlay never allows more than before.
    #[cfg(unix)]
    #[test]
    fn no_overlay_ever_allows_more_than_the_policy_it_tightens() {
        let t = Tree::new(&["work/sub", "outside", "secret"]);
        t.link(&t.p("outside"), "work/link");
        t.link(&t.p("work/sub"), "work/sublink");
        t.link(&t.p("secret"), "work/sub/tosecret");
        let entries = [
            "work",
            "work/sub",
            "work/link",
            "work/sublink",
            "work/sub/tosecret",
            "outside",
        ];
        let probes: Vec<String> = entries
            .iter()
            .chain(&["secret", "work/file", "work/sub/file"])
            .flat_map(|e| [(*e).to_string(), format!("{e}/f")])
            .collect();
        let managed = [
            t.policy(&["work"], &[], &[]),
            t.policy(&["work"], &["work/sub"], &["secret"]),
            t.policy(&["work", "work/link"], &["work/sublink"], &[]),
            t.policy(&["outside"], &["work"], &["work/sub"]),
        ];
        let list = |names: &[&str]| {
            let quoted: Vec<String> = names.iter().map(|n| format!("\"{}\"", t.p(n))).collect();
            format!("[{}]", quoted.join(", "))
        };
        let writable = [
            None,
            Some(vec![]),
            Some(vec!["work"]),
            Some(vec!["work/sub"]),
        ];
        let denied = [None, Some(vec!["work/link"]), Some(vec!["work/sub"])];
        let mut overlays = Vec::new();
        for mask in 0u32..1 << entries.len() {
            let read_only: Vec<&str> = (0..entries.len())
                .filter(|i| mask & (1 << i) != 0)
                .map(|i| entries[i])
                .collect();
            for rw in &writable {
                for deny in &denied {
                    let mut ov = format!("filesystem:\n  read_only: {}\n", list(&read_only));
                    if let Some(rw) = rw {
                        ov.push_str(&format!("  read_write: {}\n", list(rw)));
                    }
                    if let Some(deny) = deny {
                        ov.push_str(&format!("  deny: {}\n", list(deny)));
                    }
                    overlays.push(ov);
                }
            }
        }
        let check = |before: &EffectivePolicy, after: &EffectivePolicy, what: &str| {
            for probe in &probes {
                let (was, is) = (t.access(before, probe), t.access(after, probe));
                assert!(rank(is) <= rank(was), "{probe}: {was:?} -> {is:?}\n{what}");
            }
        };
        let mut applied = 0;
        for base in &managed {
            for (n, ov) in overlays.iter().enumerate() {
                let Ok(once) = apply_managed_overlay(base, ov) else {
                    continue;
                };
                applied += 1;
                check(base, &once, ov);
                // Overlays stack: a second one may not undo the first.
                let second = &overlays[(n * 7 + 3) % overlays.len()];
                if let Ok(twice) = apply_managed_overlay(&once, second) {
                    check(&once, &twice, &format!("{ov}---\n{second}"));
                }
            }
        }
        assert!(applied > 500, "only {applied} overlays were accepted");
    }

    #[test]
    fn overlong_paths_are_refused() {
        let mut p = EffectivePolicy::default();
        p.filesystem.read_write = vec!["/".to_string()];
        let long = format!("/{}", "a/".repeat(2100));
        assert_eq!(resolve_fs_access(&p, &long, None), FsAccess::Deny);
        assert!(normalize_path(&long).is_err());
        assert!(real_path(&long).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn paths_that_resolve_in_the_service_process_are_refused() {
        let t = Tree::new(&["work"]);
        t.link("/proc/self/root", "work/root");
        t.link("/proc/self/cwd", "work/cwd");
        t.link("/sys", "work/sys");
        let mut p = EffectivePolicy::default();
        p.filesystem.read_write = vec!["/".to_string()];
        for path in [
            "/proc",
            "/proc/self/environ",
            "/proc/self/root/etc/hostname",
            "/dev/fd/0",
            "/dev/stdin",
            "/sys/kernel",
        ] {
            assert_eq!(resolve_fs_access(&p, path, None), FsAccess::Deny, "{path}");
        }
        for rel in ["work/root/etc", "work/cwd/Cargo.toml", "work/sys/kernel"] {
            assert_eq!(t.access(&p, rel), FsAccess::Deny, "{rel}");
        }
        assert_eq!(t.access(&p, "work/f"), FsAccess::ReadWrite);
        for entry in ["/proc/self/root", "/sys", "/dev/fd"] {
            let yaml = format!("version: 1\nfilesystem:\n  read_only: [\"{entry}\"]\n");
            assert!(compile_unmanaged_policy(&yaml).is_err(), "{entry}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_deny_entry_with_a_non_utf8_target_denies_only_that_target() {
        use std::os::unix::ffi::OsStrExt;
        let t = Tree::new(&["work"]);
        let bad = std::path::Path::new(&t.p("work")).join(std::ffi::OsStr::from_bytes(b"\xff"));
        std::fs::create_dir(&bad).unwrap();
        std::os::unix::fs::symlink(&bad, t.p("deny-link")).unwrap();
        std::os::unix::fs::symlink(&bad, t.p("work/via")).unwrap();
        let p = t.policy(&["work"], &[], &["deny-link"]);
        assert_eq!(t.access(&p, "work/fine"), FsAccess::ReadWrite);
        assert_eq!(t.access(&p, "work/via/secret"), FsAccess::Deny);
    }

    #[test]
    fn a_resource_limit_of_zero_is_refused_at_every_layer() {
        for field in ["cpus", "mem_mib", "pids_max", "nofile"] {
            let zero = format!("resources:\n  {field}: 0\n");
            let error = compile_unmanaged_policy(&zero).unwrap_err().to_string();
            assert!(error.contains(field), "{error}");
            let base = EffectivePolicy::default();
            assert!(apply_managed_overlay(&base, &zero).is_err(), "{field}");
            let one = format!("resources:\n  {field}: 1\n");
            assert!(compile_unmanaged_policy(&one).is_ok(), "{field}");
            assert!(apply_managed_overlay(&base, &one).is_ok(), "{field}");
        }
    }

    #[test]
    fn playwright_validation_rejects_bad_cidrs_wildcard_localhost_and_port_zero() {
        for bad in [
            "playwright:\n  enabled: true\n  allow_fqdns: [\"*.localhost\"]\n",
            "playwright:\n  enabled: true\n  allow_fqdns: [\"*.LOCALHOST.\"]\n",
            "playwright:\n  enabled: true\n  allow_fqdns: [\"127.0.0.0/8\"]\n",
            "playwright:\n  enabled: true\n  allow_fqdns: [\"bad*host.example\"]\n",
            "playwright:\n  enabled: true\n  allow_cidrs: [\"999.0.0.1/24\"]\n",
            "playwright:\n  enabled: true\n  allow_cidrs: [\"127.0.0.0/33\"]\n",
            "playwright:\n  enabled: true\n  allow_cidrs: [\"::1/129\"]\n",
            "playwright:\n  enabled: true\n  deny_cidrs: [\"not-a-cidr\"]\n",
            "playwright:\n  enabled: true\n  allow_ports: [0, 443]\n",
        ] {
            assert!(compile_unmanaged_policy(bad).is_err(), "compile: {bad}");
            assert!(!check_overlay_for_managed(bad).is_empty(), "overlay: {bad}");
        }
        let ok = r#"
playwright:
  enabled: true
  allow_cidrs: ["127.0.0.0/8", "::1/128"]
  allow_fqdns: ["localhost", "host.gshell.internal", "*.example.com"]
  allow_ports: [80, 443, 3000]
  deny_cidrs: ["169.254.0.0/16", "10.0.0.0/8"]
"#;
        let compiled = compile_unmanaged_policy(ok).unwrap();
        assert!(compiled.playwright.enabled);
        assert_eq!(compiled.playwright.allow_ports, vec![80, 443, 3000]);
    }

    #[test]
    fn playwright_overlay_only_tightens() {
        let base = compile_unmanaged_policy(
            r#"
playwright:
  enabled: true
  allow_cidrs: ["127.0.0.0/8", "192.0.2.0/24"]
  allow_fqdns: ["localhost", "*.example.com"]
  allow_ports: [80, 443, 3000]
  deny_cidrs: ["169.254.0.0/16"]
"#,
        )
        .unwrap();
        let ov = r#"
playwright:
  allow_cidrs: ["127.0.0.1/32", "8.8.8.8/32"]
  allow_fqdns: ["app.example.com", "evil.org"]
  allow_ports: [3000, 8080]
  deny_cidrs: ["10.0.0.0/8"]
"#;
        let merged = apply_managed_overlay(&base, ov).unwrap();
        assert!(merged.playwright.enabled);
        assert_eq!(merged.playwright.allow_cidrs, vec!["127.0.0.1/32"]);
        assert_eq!(merged.playwright.allow_fqdns, vec!["app.example.com"]);
        assert_eq!(merged.playwright.allow_ports, vec![3000]);
        assert_eq!(
            merged.playwright.deny_cidrs,
            vec!["10.0.0.0/8", "169.254.0.0/16"]
        );

        let disabled = apply_managed_overlay(&merged, "playwright:\n  enabled: false\n").unwrap();
        assert!(!disabled.playwright.enabled);
        let retry_on = apply_managed_overlay(&disabled, "playwright:\n  enabled: true\n").unwrap();
        assert!(!retry_on.playwright.enabled);
    }

    #[test]
    fn playwright_browser_binary_matching_avoids_tmp_spoofs() {
        for yes in [
            "/opt/ms-playwright/chromium-1140/chrome-linux/chrome",
            "/opt/ms-playwright/chromium_headless_shell-1140/chrome-linux/headless_shell",
            "/home/alice/.cache/ms-playwright/chromium-1140/chrome-linux/chrome",
            "/usr/local/bin/chromium",
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
            "/usr/bin/chrome-headless-shell",
            "/usr/bin/google-chrome",
            "/usr/bin/google-chrome-stable",
            "/bin/chromium",
        ] {
            assert!(is_playwright_browser_binary(yes), "{yes}");
        }
        for no in [
            "",
            "UNATTRIBUTED",
            "/tmp/chrome-evil",
            "/tmp/ms-playwright/chrome",
            "/opt/ms-playwright/../tmp/chrome",
            "/usr/bin/curl",
            "/usr/local/bin/node",
            "/opt/custom/chrome",
        ] {
            assert!(!is_playwright_browser_binary(no), "{no}");
        }
    }

    #[test]
    fn playwright_egress_enforces_deny_ports_loopback_and_rejects_wildcard_localhost() {
        let pol = PlaywrightPolicy {
            enabled: true,
            allow_cidrs: vec!["127.0.0.0/8".into(), "::1/128".into()],
            allow_fqdns: vec![
                "localhost".into(),
                "host.gshell.internal".into(),
                "*.localhost".into(),
            ],
            allow_ports: vec![3000, 443],
            deny_cidrs: vec!["169.254.0.0/16".into(), "127.0.0.2/32".into()],
        };
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let lo2: IpAddr = "127.0.0.2".parse().unwrap();
        let lo6: IpAddr = "::1".parse().unwrap();
        let meta: IpAddr = "169.254.169.254".parse().unwrap();
        let pub_ip: IpAddr = "93.184.216.34".parse().unwrap();

        assert!(check_playwright_egress(&pol, "127.0.0.1", 3000, Some(lo)).allowed);
        assert!(check_playwright_egress(&pol, "::1", 3000, Some(lo6)).allowed);
        assert!(check_playwright_egress(&pol, "localhost", 3000, Some(lo)).allowed);
        assert!(check_playwright_egress(&pol, "host.gshell.internal", 3000, Some(lo)).allowed);
        // deny_cidrs beats allow_cidrs and allow_fqdns.
        assert!(!check_playwright_egress(&pol, "localhost", 3000, Some(meta)).allowed);
        assert!(!check_playwright_egress(&pol, "127.0.0.2", 3000, Some(lo2)).allowed);
        // Unlisted port denied.
        assert!(!check_playwright_egress(&pol, "127.0.0.1", 8080, Some(lo)).allowed);
        // *.localhost never matches even if present directly in struct.
        assert!(!check_playwright_egress(&pol, "sub.localhost", 3000, Some(pub_ip)).allowed);
        // Disabled policy denies everything.
        let mut off = pol;
        off.enabled = false;
        assert!(!check_playwright_egress(&off, "127.0.0.1", 3000, Some(lo)).allowed);

        // Constants and OrcaMetadata sanitization.
        assert_eq!(PLAYWRIGHT_CDN_ENDPOINTS.len(), 6);
        assert_eq!(OSV_API_HOST, "api.osv.dev");
        assert!(CLOUDFLARE_READONLY_HOSTS.contains(&"cloudflare.com"));
        let meta_labels = OrcaMetadata {
            pane_key: Some("pane-1".into()),
            workspace_id: Some("".into()),
            worktree_id: Some("bad\nval".into()),
            tab_id: Some("a".repeat(MAX_ORCA_LABEL_BYTES + 1)),
        };
        let cleaned = meta_labels.sanitized();
        assert_eq!(cleaned.pane_key.as_deref(), Some("pane-1"));
        assert!(cleaned.workspace_id.is_none());
        assert!(cleaned.worktree_id.is_none());
        assert!(cleaned.tab_id.is_none());
    }
}
