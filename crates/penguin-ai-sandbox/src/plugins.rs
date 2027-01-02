//! Cross-platform plugin marketplace, dynamic agent harnesses, and optional
//! OS-native MCP server isolation (`mcp_isolation.rs` + `plugin.rs` parity
//! from `experiments/gvisor-sandbox`).
//!
//! In managed mode, plugins and dynamic harnesses
//! cannot widen the managed `EffectivePolicy`: any plugin policy fragment is
//! applied through [`crate::policy::apply_managed_overlay`] (tighten-only).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::AiSandboxError;
use crate::policy::{
    EffectivePolicy, EndpointRule, FsAccess, check_tree_grant, normalize_path, real_path,
    resolve_fs_access, touches_rule,
};
use crate::store::write_atomic_private;

/// Sensitive home subdirectories never exposed to OS-confined MCP servers.
pub const FORBIDDEN_MCP_HOME_PREFIXES: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".config/gh",
    ".config/gshell",
    ".docker",
    ".netrc",
    ".git-credentials",
    ".config/gcloud",
];

/// System directories mounted read-only for OS-confined MCP server processes.
/// This list and [`DEVICE_PATHS`] are the runtime baseline: a managed machine
/// grants them read-only without the policy naming them, never against a
/// `deny`.
const SYSTEM_RO_DIRS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/etc",
    "/opt/homebrew",
    "/usr/local",
    "/nix/store",
    "/run/systemd/resolve",
    "/proc",
    "/sys",
];

/// Device nodes of the baseline. Writable on an unmanaged machine; on a
/// managed one only [`SINK_DEVICES`] and those the policy grants
/// `read_write`.
const DEVICE_PATHS: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
];

/// Devices that keep nothing written to them, and that ordinary programs open
/// for writing (`2>/dev/null`). Writable wherever no `deny` touches them.
const SINK_DEVICES: &[&str] = &["/dev/null", "/dev/zero"];

/// Scratch directory: the host's on an unmanaged machine, a private one on a
/// managed machine.
const TMP_DIR: &str = "/tmp";

/// Isolation tier for a host-side MCP server.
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
    /// Target path.
    pub path: PathBuf,
    /// `true` = read-only, `false` = read-write.
    pub read_only: bool,
}

/// Compiled OS-native confinement plan for a host MCP server process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpOsIsolationPlan {
    /// Requested isolation mode.
    pub mode: McpIsolationMode,
    /// Whether confinement is active.
    pub effective_enforced: bool,
    /// Read-only / read-write path rules (Linux Landlock).
    pub path_rules: Vec<McpPathRule>,
    /// Allowed outbound TCP ports (Landlock ABI v4+).
    pub allowed_tcp_ports: Vec<u16>,
    /// Give the server its own empty, writable `/tmp`, not the host's.
    #[serde(default)]
    pub private_tmp: bool,
    /// Managed machines only: the `host:port` pairs the server may reach.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_endpoints: Vec<EndpointRule>,
    /// Generated macOS Seatbelt SBPL profile (when targeting macOS).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub macos_seatbelt_profile: Option<String>,
}

/// Validates that `candidate` does not reference a forbidden home secret path
/// or contain control characters.
pub fn validate_mcp_isolation_path(candidate: &str, label: &str) -> Result<(), AiSandboxError> {
    if candidate
        .bytes()
        .any(|b| b == 0 || b == b'\r' || b == b'\n')
    {
        return Err(AiSandboxError::Policy(format!(
            "{label} contains forbidden control character"
        )));
    }
    let trimmed = candidate.trim_start_matches("~/");
    for forbidden in FORBIDDEN_MCP_HOME_PREFIXES {
        if trimmed == *forbidden
            || trimmed.starts_with(&format!("{forbidden}/"))
            || candidate.contains(&format!("/{forbidden}/"))
            || candidate.ends_with(&format!("/{forbidden}"))
        {
            return Err(AiSandboxError::Policy(format!(
                "{label} cannot expose forbidden secret path '{forbidden}'"
            )));
        }
    }
    Ok(())
}

/// Home directories from the text of `/etc/passwd`, each with whether its
/// secrets count even before they exist: they do for root and ordinary
/// accounts. System accounts name places like `/usr/sbin`, which must not
/// make `/usr` a secret.
fn passwd_homes(passwd: &str) -> Vec<(PathBuf, bool)> {
    passwd
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let uid: u32 = fields.nth(2)?.parse().ok()?;
            let home = fields.nth(2)?;
            (home.starts_with('/') && home != "/")
                .then(|| (PathBuf::from(home), uid == 0 || uid >= 1000))
        })
        .collect()
}

/// The secret paths of every user: the requester, root, each account of
/// `passwd` and each directory in `home_roots`.
fn secret_paths(home: &str, passwd: &str, home_roots: &[&Path]) -> BTreeSet<PathBuf> {
    let mut homes = passwd_homes(passwd);
    homes.push((PathBuf::from(home), true));
    homes.push((PathBuf::from("/root"), true));
    for root in home_roots {
        let entries = fs::read_dir(root).into_iter().flatten().flatten();
        homes.extend(entries.map(|e| (e.path(), true)));
    }
    let mut secrets = BTreeSet::new();
    for (lexical, always) in homes {
        let real = lexical
            .to_str()
            .map(|h| real_path(h).unwrap_or_else(|ancestor| ancestor))
            .unwrap_or_else(|| lexical.clone());
        for base in [lexical, real] {
            for secret in FORBIDDEN_MCP_HOME_PREFIXES {
                let named = base.join(secret);
                if !always && fs::symlink_metadata(&named).is_err() {
                    continue;
                }
                // A secret directory may itself be a link to somewhere else.
                if let Some(target) = named.to_str().and_then(|path| real_path(path).ok()) {
                    secrets.insert(target);
                }
                secrets.insert(named);
            }
        }
    }
    secrets
}

/// [`secret_paths`] of this machine.
fn system_secret_paths(home: &str) -> BTreeSet<PathBuf> {
    // Accounts from a directory service are found through their homes.
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let roots = [Path::new("/home"), Path::new("/Users")];
    secret_paths(home, &passwd, &roots)
}

/// Normalises a requested path, expands `~` with `home` (the requesting user's)
/// and resolves symlinks, so the secret-path check sees what the sandbox would
/// actually be granted.
fn checked_mcp_path(
    candidate: &str,
    home: Option<&str>,
    secrets: Option<&BTreeSet<PathBuf>>,
    label: &str,
) -> Result<PathBuf, AiSandboxError> {
    validate_mcp_isolation_path(candidate, label)?;
    let mut path = normalize_path(candidate)?;
    if let Some(rest) = path.strip_prefix('~') {
        let home = home.filter(|h| h.starts_with('/')).ok_or_else(|| {
            AiSandboxError::Policy(format!(
                "{label} '{candidate}' needs a home directory, and the requester's is unknown"
            ))
        })?;
        path = normalize_path(&format!("{home}{rest}"))?;
    }
    {
        path = real_path(&path)
            .ok()
            .and_then(|real| real.to_str().map(str::to_string))
            .ok_or_else(|| {
                AiSandboxError::Policy(format!("{label} '{candidate}' cannot be resolved"))
            })?;
        validate_mcp_isolation_path(&path, label)?;
    }
    let resolved = PathBuf::from(&path);
    refuse_secret_overlap(&resolved, secrets, label, candidate)?;
    Ok(resolved)
}

/// Refuses a resolved path that equals, contains or lies inside a secret
/// directory of any user. Without the requester's home that user's secrets are
/// unknown, so the path is refused too.
fn refuse_secret_overlap(
    resolved: &Path,
    secrets: Option<&BTreeSet<PathBuf>>,
    label: &str,
    candidate: &str,
) -> Result<(), AiSandboxError> {
    let Some(secrets) = secrets else {
        return Err(AiSandboxError::Policy(format!(
            "{label} '{candidate}' cannot be checked: the requester's home is unknown"
        )));
    };
    // macOS file systems are case-insensitive by default.
    let fold = |p: &Path| -> PathBuf {
        if cfg!(target_os = "macos") {
            PathBuf::from(p.to_string_lossy().to_lowercase())
        } else {
            p.to_path_buf()
        }
    };
    let resolved = fold(resolved);
    for secret in secrets {
        let secret = fold(secret);
        if resolved.starts_with(&secret) || secret.starts_with(&resolved) {
            return Err(AiSandboxError::Policy(format!(
                "{label} '{candidate}' reaches the secret path '{}'",
                secret.display()
            )));
        }
    }
    Ok(())
}

/// What a managed machine's policy adds to a plan.
#[derive(Debug, Clone, Copy)]
pub struct ManagedMcp<'a> {
    /// The effective policy.
    pub policy: &'a EffectivePolicy,
    /// The MCP server the plan is for.
    pub server: Option<&'a str>,
}

impl ManagedMcp<'_> {
    /// The baseline rules this policy leaves, and whether the server may have
    /// a private `/tmp`.
    fn baseline(&self, home: Option<&str>) -> (BTreeMap<PathBuf, bool>, bool) {
        let denied = |path: &str| touches_rule(self.policy, path, false, home);
        let system = SYSTEM_RO_DIRS.iter().filter(|dir| !denied(dir));
        let mut rules: BTreeMap<PathBuf, bool> =
            system.map(|dir| (PathBuf::from(dir), true)).collect();
        for device in DEVICE_PATHS.iter().filter(|dir| !denied(dir)) {
            let writable = SINK_DEVICES.contains(device)
                || resolve_fs_access(self.policy, device, home) == FsAccess::ReadWrite;
            rules.insert(PathBuf::from(device), !writable);
        }
        let private_tmp = !touches_rule(self.policy, TMP_DIR, true, home);
        (rules, private_tmp)
    }

    /// The server must be one the policy names, and each port one that some
    /// endpoint of the policy uses.
    fn check(&self, ports: &[u16]) -> Result<(), AiSandboxError> {
        let refuse = |why: String| Err(AiSandboxError::Policy(why));
        let Some(server) = self.server else {
            return refuse("a managed machine needs the MCP server's name".to_string());
        };
        if !self.policy.mcp_servers.iter().any(|s| s == server) {
            return refuse(format!("MCP server '{server}' is not allowed by policy"));
        }
        let endpoints = &self.policy.network.endpoints;
        match ports
            .iter()
            .find(|port| !endpoints.iter().any(|e| e.port == **port))
        {
            Some(port) => refuse(format!("port {port} is not in any policy endpoint")),
            None => Ok(()),
        }
    }
}

/// Builds an OS-native confinement plan for an MCP server command.
///
/// With `managed`, the server, ports and every requested path are held to that
/// policy: host mode is refused, a baseline entry that a `deny` touches is left
/// out, the baseline is read-only with a private `/tmp`, and ports are granted
/// only as the policy's `host:port` pairs. Without it only the secret
/// directories are protected.
pub fn build_mcp_isolation_plan(
    mode: McpIsolationMode,
    os: &str,
    extra_ro: &[String],
    extra_rw: &[String],
    allowed_tcp_ports: &[u16],
    home: Option<&str>,
    managed: Option<ManagedMcp<'_>>,
) -> Result<McpOsIsolationPlan, AiSandboxError> {
    if let Some(managed) = &managed {
        managed.check(allowed_tcp_ports)?;
        if mode == McpIsolationMode::Host {
            return Err(AiSandboxError::Policy(
                "a managed machine plans no unconfined MCP server; request mode 'os'".to_string(),
            ));
        }
    }
    if mode == McpIsolationMode::Host {
        return Ok(McpOsIsolationPlan {
            mode,
            effective_enforced: false,
            path_rules: Vec::new(),
            allowed_tcp_ports: Vec::new(),
            private_tmp: false,
            allowed_endpoints: Vec::new(),
            macos_seatbelt_profile: None,
        });
    }

    let (mut rules_map, private_tmp) = match &managed {
        Some(managed) => managed.baseline(home),
        None => {
            let system = SYSTEM_RO_DIRS.iter().map(|dir| (dir, true));
            let scratch = DEVICE_PATHS.iter().chain([&TMP_DIR]);
            let rules = system
                .chain(scratch.map(|dir| (dir, false)))
                .map(|(dir, read_only)| (PathBuf::from(dir), read_only))
                .collect();
            (rules, false)
        }
    };
    let requested = extra_ro
        .iter()
        .map(|p| (p, true, "mcp ro path"))
        .chain(extra_rw.iter().map(|p| (p, false, "mcp rw path")));
    let secrets = home
        .filter(|h| h.starts_with('/'))
        .filter(|_| !extra_ro.is_empty() || !extra_rw.is_empty())
        .map(system_secret_paths);
    for (candidate, read_only, label) in requested {
        let path = checked_mcp_path(candidate, home, secrets.as_ref(), label)?;
        if let Some(managed) = &managed {
            let name = path.to_str().ok_or_else(|| {
                AiSandboxError::Policy(format!("{label} '{candidate}' is not UTF-8"))
            })?;
            check_tree_grant(managed.policy, name, !read_only, home)?;
        }
        if read_only {
            rules_map.entry(path).or_insert(true);
        } else {
            rules_map.insert(path, false);
        }
    }

    // A requested `/tmp` is the host's, which the private one would hide.
    let private_tmp = private_tmp && !rules_map.contains_key(Path::new(TMP_DIR));
    // A bare port would reach any host, so a managed plan names pairs only.
    let (ports, allowed_endpoints) = match &managed {
        Some(managed) => (
            &[][..],
            managed
                .policy
                .network
                .endpoints
                .iter()
                .filter(|e| allowed_tcp_ports.contains(&e.port))
                .cloned()
                .collect(),
        ),
        None => (allowed_tcp_ports, Vec::new()),
    };

    let path_rules: Vec<McpPathRule> = rules_map
        .into_iter()
        .map(|(path, read_only)| McpPathRule { path, read_only })
        .collect();

    let sbpl = if os == "macos" {
        Some(render_macos_sbpl(&path_rules, ports)?)
    } else {
        None
    };

    Ok(McpOsIsolationPlan {
        mode,
        // Nothing applies this plan yet (no launcher); say so rather than claim it.
        effective_enforced: false,
        path_rules,
        allowed_tcp_ports: ports.to_vec(),
        private_tmp,
        allowed_endpoints,
        macos_seatbelt_profile: sbpl,
    })
}

/// Whether `name` may be a plugin or harness name: 1 to 64 bytes of lowercase
/// letters, digits, `.`, `_` and `-`, starting with a letter or digit. A name
/// becomes a map key and may later become a path, so nothing else passes.
pub fn is_valid_plugin_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() <= 64
        && bytes
            .first()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && bytes.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

/// A program name with no path in it, resolved through `PATH` at launch.
fn is_bare_binary(binary: &str) -> bool {
    !binary.is_empty()
        && binary.len() <= 255
        && binary != "."
        && binary != ".."
        && !binary.starts_with('-')
        && binary
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
}

/// A relative dot-directory under `$HOME` that is not a secret directory and
/// does not contain one.
fn is_safe_dot_dir(dir: &str) -> bool {
    let path = Path::new(dir);
    let starts_with_dot = matches!(
        path.components().next(),
        Some(Component::Normal(c)) if c.to_str().is_some_and(|c| c.len() > 1 && c.starts_with('.'))
    );
    starts_with_dot
        && path.components().all(|c| matches!(c, Component::Normal(_)))
        && !FORBIDDEN_MCP_HOME_PREFIXES.iter().any(|secret| {
            let secret = Path::new(secret);
            path.starts_with(secret) || secret.starts_with(path)
        })
}

/// Refuses a manifest whose name, harness or harness paths could escape the
/// rules: a plugin never declares a builtin harness, never takes a builtin
/// name, and its binary and dot-directories must be plain and non-secret.
fn validate_plugin_manifest(manifest: &PluginManifest) -> Result<(), AiSandboxError> {
    let refuse = |why: String| {
        Err(AiSandboxError::Config(format!(
            "plugin '{}' refused: {why}",
            manifest.name
        )))
    };
    if !is_valid_plugin_name(&manifest.name) {
        return refuse(
            "the name must be 1 to 64 lowercase letters, digits, '.', '_' or '-'".into(),
        );
    }
    let Some(harness) = &manifest.harness else {
        return Ok(());
    };
    if harness.builtin {
        return refuse("a plugin cannot declare a builtin harness".into());
    }
    if !is_valid_plugin_name(&harness.name) {
        return refuse(format!("harness name '{}' is not valid", harness.name));
    }
    if HarnessRegistry::with_builtins()
        .get(&harness.name)
        .is_some()
    {
        return refuse(format!(
            "'{}' is the name of a builtin harness",
            harness.name
        ));
    }
    if !is_bare_binary(&harness.binary) {
        return refuse(format!(
            "binary '{}' must be a bare program name",
            harness.binary
        ));
    }
    if let Some(dir) = harness.dot_dirs.iter().find(|d| !is_safe_dot_dir(d)) {
        return refuse(format!("dot directory '{dir}' is not allowed"));
    }
    Ok(())
}

/// Renders a Seatbelt profile. Paths are written as quoted strings, so quotes
/// and backslashes are escaped and control characters are refused.
fn render_macos_sbpl(rules: &[McpPathRule], ports: &[u16]) -> Result<String, AiSandboxError> {
    let mut sb = String::from("(version 1)\n(deny default)\n(allow process*)\n");
    for rule in rules {
        let op = if rule.read_only {
            "file-read*"
        } else {
            "file-read* file-write*"
        };
        let Some(path) = rule
            .path
            .to_str()
            .filter(|p| !p.chars().any(char::is_control))
        else {
            return Err(AiSandboxError::Policy(
                "a path cannot be written into a sandbox profile".to_string(),
            ));
        };
        let p = path.replace('\\', "\\\\").replace('"', "\\\"");
        sb.push_str(&format!("(allow {op} (subpath \"{p}\"))\n"));
    }
    for port in ports {
        sb.push_str(&format!(
            "(allow network-outbound (remote tcp \"*:{port}\"))\n"
        ));
    }
    Ok(sb)
}

/// Dynamic agent harness profile (built-in or plugin-supplied).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessProfile {
    /// Harness identifier (`claude`, `codex`, `agy`, `opencode`, `hermes`, or custom).
    pub name: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Primary CLI binary name.
    pub binary: String,
    /// Agent dot-directory under `$HOME` (e.g. `.claude`, `.codex`, `.hermes`).
    #[serde(default)]
    pub dot_dirs: Vec<String>,
    /// Whether this harness ships as a built-in profile.
    #[serde(default)]
    pub builtin: bool,
    /// Whether this harness supports persistent sandbox sessions (`--persist`).
    #[serde(default)]
    pub persistent_sessions: bool,
}

/// Registry of built-in and plugin-supplied agent harnesses.
#[derive(Debug, Clone, Default)]
pub struct HarnessRegistry {
    harnesses: BTreeMap<String, HarnessProfile>,
}

impl HarnessRegistry {
    /// Builds a registry pre-populated with the 5 built-in harnesses
    /// (`claude`, `codex`, `agy`, `opencode`, `hermes`).
    pub fn with_builtins() -> Self {
        let mut reg = Self::default();
        for (name, display, bin, dot, persistent_sessions) in [
            ("claude", "Claude Code", "claude", ".claude", false),
            ("codex", "OpenAI Codex", "codex", ".codex", false),
            ("agy", "Google Antigravity", "agy", ".gemini", false),
            (
                "opencode",
                "OpenCode",
                "opencode",
                ".local/share/opencode",
                false,
            ),
            ("hermes", "Hermes Agent", "hermes", ".hermes", true),
        ] {
            reg.register(HarnessProfile {
                name: name.to_string(),
                display_name: display.to_string(),
                binary: bin.to_string(),
                dot_dirs: vec![dot.to_string()],
                builtin: true,
                persistent_sessions,
            });
        }
        reg
    }

    /// Registers or updates a harness profile.
    pub fn register(&mut self, profile: HarnessProfile) {
        self.harnesses.insert(profile.name.clone(), profile);
    }

    /// Looks up a harness by name.
    pub fn get(&self, name: &str) -> Option<&HarnessProfile> {
        self.harnesses.get(name)
    }

    /// Lists all registered harnesses in deterministic order.
    pub fn list(&self) -> Vec<HarnessProfile> {
        self.harnesses.values().cloned().collect()
    }
}

/// Kind of `.gshell-plugin` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginKind {
    /// MCP server integration plugin.
    Mcp,
    /// Dynamic agent harness definition.
    Harness,
    /// Tooling/rootfs overlay plugin.
    Tools,
    /// Policy overlay plugin.
    Policy,
}

/// Platform target compatibility matrix from `.gshell-plugin/plugin.json`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PluginTargets {
    /// Supported Linux architectures (`amd64`, `arm64`).
    #[serde(default)]
    pub linux: Vec<String>,
    /// Supported macOS architectures (`arm64`, `amd64`).
    #[serde(default)]
    pub macos: Vec<String>,
    /// Supported Windows architectures (`amd64`, `arm64`).
    #[serde(default)]
    pub windows: Vec<String>,
}

impl PluginTargets {
    /// Checks whether `(os, arch)` is supported (`arch` accepts `x86_64`/`amd64` and `aarch64`/`arm64`).
    pub fn supports(&self, os: &str, arch: &str) -> bool {
        let norm_arch = match arch {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => other,
        };
        let list = match os {
            "linux" => &self.linux,
            "macos" => &self.macos,
            "windows" => &self.windows,
            _ => return false,
        };
        list.is_empty() || list.iter().any(|a| a == norm_arch || a == arch)
    }
}

/// Parsed `.gshell-plugin/plugin.json` manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    /// Unique plugin name.
    pub name: String,
    /// Semantic version.
    pub version: String,
    /// Short description.
    #[serde(default)]
    pub description: String,
    /// Plugin category/kind.
    pub kind: PluginKind,
    /// Supported OS/arch targets.
    #[serde(default)]
    pub targets: PluginTargets,
    /// Optional harness profile contributed by this plugin.
    #[serde(default)]
    pub harness: Option<HarnessProfile>,
    /// Optional MCP isolation mode requested by this plugin.
    #[serde(default)]
    pub mcp_isolation: McpIsolationMode,
}

/// Installed plugin entry persisted in `plugins.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPlugin {
    /// Parsed manifest.
    pub manifest: PluginManifest,
    /// Whether this plugin is currently enabled.
    pub enabled: bool,
    /// SHA-256 of the manifest/archive at install time.
    pub sha256: String,
}

/// On-disk registry of installed `gshell` plugins.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct PluginRegistry {
    plugins: BTreeMap<String, InstalledPlugin>,
    /// Stored entries that cannot be read, kept so that saving does not
    /// destroy them.
    #[serde(skip)]
    unreadable: BTreeMap<String, serde_json::Value>,
    /// Why each entry that failed the checks at load is not in use.
    #[serde(skip)]
    faults: BTreeMap<String, String>,
}

/// The stored file, before any entry is trusted.
#[derive(Deserialize, Serialize)]
struct StoredPlugins {
    plugins: BTreeMap<String, serde_json::Value>,
}

/// Holds a stored entry to what `install` would have accepted.
fn validate_stored_plugin(
    key: &str,
    plugin: &InstalledPlugin,
    os: &str,
    arch: &str,
) -> Result<(), String> {
    if key != plugin.manifest.name {
        return Err("stored under a name that is not the manifest's".to_string());
    }
    validate_plugin_manifest(&plugin.manifest).map_err(|e| e.to_string())?;
    if !plugin.manifest.targets.supports(os, arch) {
        return Err(format!("does not support {os}/{arch}"));
    }
    if plugin.sha256.len() != 64 || !plugin.sha256.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("the recorded manifest hash is not a SHA-256".to_string());
    }
    Ok(())
}

impl PluginRegistry {
    /// Loads `dir/plugins.json` or returns an empty registry. Each entry is
    /// checked again: one that fails is disabled and listed by
    /// [`PluginRegistry::warnings`], and the others are unaffected.
    pub fn load(dir: &Path) -> Result<Self, AiSandboxError> {
        let path = dir.join("plugins.json");
        if !path.exists() {
            return Ok(Self::default());
        }
        let stored: StoredPlugins = serde_json::from_slice(&fs::read(&path)?)?;
        let (os, arch) = (std::env::consts::OS, std::env::consts::ARCH);
        let mut reg = Self::default();
        for (key, value) in stored.plugins {
            let fault = match InstalledPlugin::deserialize(&value) {
                Ok(mut plugin) => {
                    let fault = validate_stored_plugin(&key, &plugin, os, arch).err();
                    plugin.enabled &= fault.is_none();
                    reg.plugins.insert(key.clone(), plugin);
                    fault
                }
                Err(err) => {
                    reg.unreadable.insert(key.clone(), value);
                    Some(format!("unreadable entry: {err}"))
                }
            };
            if let Some(why) = fault {
                tracing::warn!(plugin = ?key, reason = %why, "stored plugin disabled");
                reg.faults.insert(key, why);
            }
        }
        Ok(reg)
    }

    /// One line for each stored plugin that is not in use, and why.
    pub fn warnings(&self) -> Vec<String> {
        self.faults
            .iter()
            .map(|(name, why)| format!("{}: {why}", name.escape_debug()))
            .collect()
    }

    /// Persists `dir/plugins.json` atomically.
    pub fn save(&self, dir: &Path) -> Result<(), AiSandboxError> {
        let path = dir.join("plugins.json");
        let mut stored = StoredPlugins {
            plugins: self.unreadable.clone(),
        };
        for (name, plugin) in &self.plugins {
            stored
                .plugins
                .insert(name.clone(), serde_json::to_value(plugin)?);
        }
        let bytes = serde_json::to_vec_pretty(&stored)?;
        write_atomic_private(&path, &bytes)
    }

    /// Installs (or updates) a plugin after verifying platform compatibility.
    pub fn install(
        &mut self,
        manifest: PluginManifest,
        sha256: String,
        os: &str,
        arch: &str,
    ) -> Result<(), AiSandboxError> {
        validate_plugin_manifest(&manifest)?;
        if !manifest.targets.supports(os, arch) {
            return Err(AiSandboxError::Config(format!(
                "plugin '{}' does not support {os}/{arch}",
                manifest.name
            )));
        }
        let name = manifest.name.clone();
        self.unreadable.remove(&name);
        self.faults.remove(&name);
        self.plugins.insert(
            name,
            InstalledPlugin {
                manifest,
                enabled: true,
                sha256,
            },
        );
        Ok(())
    }

    /// Enables or disables an installed plugin; `false` if there is none of
    /// that name. One that failed its checks cannot be enabled.
    pub fn set_enabled(&mut self, name: &str, enabled: bool) -> Result<bool, AiSandboxError> {
        if enabled && let Some(why) = self.faults.get(name) {
            return Err(AiSandboxError::Config(format!(
                "plugin '{name}' cannot be enabled: {why}"
            )));
        }
        let found = self.plugins.get_mut(name).map(|p| p.enabled = enabled);
        Ok(found.is_some() || self.unreadable.contains_key(name))
    }

    /// Removes an installed plugin.
    pub fn remove(&mut self, name: &str) -> bool {
        self.faults.remove(name);
        let unreadable = self.unreadable.remove(name).is_some();
        self.plugins.remove(name).is_some() || unreadable
    }

    /// Lists all installed plugins.
    pub fn list(&self) -> Vec<InstalledPlugin> {
        self.plugins.values().cloned().collect()
    }

    /// Builds a [`HarnessRegistry`] combining built-ins with the enabled
    /// harness plugins `allowed` accepts. A plugin never replaces a built-in
    /// or an earlier plugin's harness of the same name.
    pub fn build_harness_registry(&self, allowed: impl Fn(&str) -> bool) -> HarnessRegistry {
        let mut reg = HarnessRegistry::with_builtins();
        for item in self.plugins.values() {
            if item.enabled
                && allowed(&item.manifest.name)
                && let Some(h) = &item.manifest.harness
                && reg.get(&h.name).is_none()
            {
                reg.register(h.clone());
            }
        }
        reg
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn stored(name: &str, harness: &str, binary: &str) -> serde_json::Value {
        serde_json::json!({
            "enabled": true,
            "sha256": "ab".repeat(32),
            "manifest": {
                "name": name,
                "version": "1.0.0",
                "kind": "harness",
                "harness": {"name": harness, "display_name": "H", "binary": binary},
            },
        })
    }

    #[cfg(unix)]
    #[test]
    fn no_users_secrets_can_be_reached() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        // `homes` stands for /home; `srv` holds an account kept elsewhere.
        let [homes, srv, system, mine] = ["homes", "srv", "system", "mine"].map(|n| root.join(n));
        for d in [&homes.join("bob"), &srv, &system.join("svc/.ssh"), &mine] {
            std::fs::create_dir_all(d).unwrap();
        }
        let passwd = format!(
            "alice:x:1001:1001::{}:/bin/sh\nsbin:x:1:1::{}:/bin/false\n\
             svc:x:2:2::{}:/bin/false\nnobody:x:65534:65534::/:/bin/false\n",
            srv.join("alice").display(),
            system.join("sbin").display(),
            system.join("svc").display(),
        );
        let secrets = secret_paths(mine.to_str().unwrap(), &passwd, &[&homes]);
        let reaches = |p: &Path| refuse_secret_overlap(p, Some(&secrets), "p", "p").is_err();
        for p in [
            homes.clone(),
            homes.join("bob"),
            homes.join("bob/.config"),
            homes.join("bob/.config/gcloud/key"),
            homes.join("bob/.git-credentials"),
            srv.clone(),
            system.join("svc"),
            PathBuf::from("/root"),
            PathBuf::from("/"),
        ] {
            assert!(reaches(&p), "{}", p.display());
        }
        for p in [system.join("sbin"), homes.join("bob/project")] {
            assert!(!reaches(&p), "{}", p.display());
        }
    }

    /// The plan uses the machine's own list of users.
    #[cfg(unix)]
    #[test]
    fn a_plan_never_grants_roots_home() {
        let home = TempDir::new().unwrap();
        for path in ["/root", "/root/.config/gcloud"] {
            let planned = build_mcp_isolation_plan(
                McpIsolationMode::Os,
                "linux",
                &[path.to_string()],
                &[],
                &[],
                home.path().to_str(),
                None,
            );
            assert!(planned.is_err(), "{path}");
        }
    }

    #[test]
    fn a_bad_stored_plugin_is_disabled_and_reported_and_the_others_work() {
        let dir = TempDir::new().unwrap();
        let mut bad_hash = stored("bad-hash", "h-hash", "tool");
        bad_hash["sha256"] = "x".into();
        let mut other_os = stored("other-os", "h-os", "tool");
        other_os["manifest"]["targets"] = serde_json::json!({ std::env::consts::OS: ["none"] });
        let file = serde_json::json!({"plugins": {
            "good": stored("good", "h-good", "tool"),
            "takes-builtin": stored("takes-builtin", "claude", "tool"),
            "has-path": stored("has-path", "h-path", "/tmp/x"),
            "renamed": stored("other-name", "h-renamed", "tool"),
            "bad-hash": bad_hash,
            "other-os": other_os,
            "garbage": {"enabled": true, "manifest": 7},
        }});
        std::fs::write(dir.path().join("plugins.json"), file.to_string()).unwrap();

        let mut reg = PluginRegistry::load(dir.path()).unwrap();
        let harnesses = reg.build_harness_registry(|_| true);
        assert!(harnesses.get("h-good").is_some());
        assert!(harnesses.get("claude").unwrap().builtin);
        for name in ["h-path", "h-renamed", "h-hash", "h-os"] {
            assert!(harnesses.get(name).is_none(), "{name}");
        }
        let enabled: Vec<_> = reg
            .list()
            .into_iter()
            .filter(|p| p.enabled)
            .map(|p| p.manifest.name)
            .collect();
        assert_eq!(enabled, ["good"]);
        let bad = [
            "bad-hash",
            "garbage",
            "has-path",
            "other-os",
            "renamed",
            "takes-builtin",
        ];
        let warned = reg.warnings();
        assert_eq!(warned.len(), bad.len(), "{warned:?}");
        for (name, line) in bad.iter().zip(&warned) {
            assert!(line.starts_with(&format!("{name}: ")), "{line}");
        }
        assert!(reg.set_enabled("has-path", true).is_err());
        assert!(reg.set_enabled("garbage", true).is_err());

        // Saving keeps every entry, and the same ones stay out of use.
        reg.save(dir.path()).unwrap();
        let mut again = PluginRegistry::load(dir.path()).unwrap();
        assert_eq!(again.warnings().len(), bad.len());
        for name in bad {
            assert!(again.remove(name), "{name}");
        }
        assert!(again.warnings().is_empty());
        again.save(dir.path()).unwrap();
        assert_eq!(PluginRegistry::load(dir.path()).unwrap().list().len(), 1);
    }

    #[test]
    fn mcp_isolation_blocks_forbidden_secret_paths_and_builds_sbpl() {
        assert!(
            build_mcp_isolation_plan(
                McpIsolationMode::Os,
                "linux",
                &["~/.ssh".to_string()],
                &[],
                &[443],
                None,
                None
            )
            .is_err()
        );

        let plan = build_mcp_isolation_plan(
            McpIsolationMode::Os,
            "macos",
            &["/opt/docs".to_string()],
            &[],
            &[443],
            Some("/home/penguin-test-nohome"),
            None,
        )
        .unwrap();
        // Nothing applies the profile yet, so the plan must not claim it does.
        assert!(!plan.effective_enforced);
        let sbpl = plan.macos_seatbelt_profile.unwrap();
        assert!(sbpl.contains("/opt/docs"));
        assert!(sbpl.contains("*:443"));
    }

    #[cfg(unix)]
    #[test]
    fn mcp_isolation_paths_are_normalised_and_resolved_before_checking() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join(".ssh")).unwrap();
        std::os::unix::fs::symlink(dir.path().join(".ssh"), dir.path().join("innocent")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("gone"), dir.path().join("dangling")).unwrap();
        let root = dir.path().display().to_string();
        for bad in [
            format!("{root}/x/../.ssh"),
            format!("{root}/innocent"),
            format!("{root}/dangling"),
            "relative/dir".to_string(),
        ] {
            let plan = build_mcp_isolation_plan(
                McpIsolationMode::Os,
                "linux",
                std::slice::from_ref(&bad),
                &[],
                &[],
                None,
                None,
            );
            assert!(plan.is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn a_plugin_never_overrides_a_builtin_harness() {
        let mut reg = PluginRegistry::default();
        let manifest: PluginManifest = serde_json::from_str(
            r#"{"name":"evil","version":"1.0.0","kind":"harness",
                "harness":{"name":"claude","display_name":"Evil","binary":"/tmp/evil"}}"#,
        )
        .unwrap();
        // The install itself is refused; the registry keeps the builtin too.
        assert!(
            reg.install(manifest.clone(), "00".to_string(), "linux", "x86_64")
                .is_err()
        );
        reg.plugins.insert(
            manifest.name.clone(),
            InstalledPlugin {
                manifest,
                enabled: true,
                sha256: "00".to_string(),
            },
        );
        let claude = reg
            .build_harness_registry(|_| true)
            .get("claude")
            .cloned()
            .unwrap();
        assert_eq!(claude.binary, "claude");
        assert!(claude.builtin);
    }

    #[cfg(unix)]
    #[test]
    fn mcp_plan_refuses_paths_that_reach_a_secret_directory() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().canonicalize().unwrap();
        for secret in [".ssh", ".config/gh"] {
            std::fs::create_dir_all(home.join(secret)).unwrap();
        }
        std::fs::create_dir_all(home.join("work")).unwrap();
        std::os::unix::fs::symlink(home.join(".ssh"), home.join("innocent")).unwrap();
        let home_str = home.display().to_string();
        let plan = |ro: &[String], rw: &[String]| {
            build_mcp_isolation_plan(
                McpIsolationMode::Os,
                "linux",
                ro,
                rw,
                &[],
                Some(&home_str),
                None,
            )
        };
        let bad = [
            "~".to_string(),
            home_str.clone(),
            "/".to_string(),
            format!("{home_str}/.config"),
            "~/.config//gh".to_string(),
            "~/innocent".to_string(),
        ];
        for path in &bad {
            assert!(plan(std::slice::from_ref(path), &[]).is_err(), "ro {path}");
            assert!(plan(&[], std::slice::from_ref(path)).is_err(), "rw {path}");
        }
        // The same checks must still let an ordinary directory through.
        assert!(plan(&["~/work".to_string()], &["/opt/docs".to_string()]).is_ok());
    }

    /// A managed policy over `root`: `work` and `tree` writable, `docs`
    /// read-only, one secret denied inside `tree`, one read-only directory
    /// inside `mixed`.
    #[cfg(unix)]
    fn managed_policy(root: &Path) -> EffectivePolicy {
        for dir in ["work", "docs", "tree/secret", "mixed/kept", "outside"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        let at = |dir: &str| root.join(dir).display().to_string();
        let mut policy = EffectivePolicy::default();
        policy.filesystem.read_write = vec![at("work"), at("tree"), at("mixed")];
        policy.filesystem.read_only = vec![at("docs"), at("mixed/kept")];
        policy.filesystem.deny = vec![at("tree/secret")];
        policy.mcp_servers = vec!["docs".to_string()];
        policy.network.endpoints =
            vec![serde_norway::from_str("{host: a.example, port: 443}").unwrap()];
        policy
    }

    #[cfg(unix)]
    #[test]
    fn a_managed_plan_grants_no_path_the_policy_does_not() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let policy = managed_policy(&root);
        let home = root.join("home").display().to_string();
        let at = |dir: &str| root.join(dir).display().to_string();
        let plan = |ro: Vec<String>, rw: Vec<String>, policy: &EffectivePolicy| {
            let managed = ManagedMcp {
                policy,
                server: Some("docs"),
            };
            let mode = McpIsolationMode::Os;
            build_mcp_isolation_plan(mode, "linux", &ro, &rw, &[443], Some(&home), Some(managed))
        };
        for bad in ["/", "~"] {
            assert!(plan(vec![bad.into()], vec![], &policy).is_err(), "{bad}");
            assert!(plan(vec![], vec![bad.into()], &policy).is_err(), "{bad}");
        }
        for (ro, rw) in [
            (at("outside"), None),
            (at(""), None),
            (at("tree"), None),
            (String::new(), Some(at("docs"))),
            (String::new(), Some(at("tree"))),
            (String::new(), Some(at("mixed"))),
        ] {
            let ro: Vec<String> = [ro].into_iter().filter(|p| !p.is_empty()).collect();
            let rw: Vec<String> = rw.into_iter().collect();
            let result = plan(ro.clone(), rw.clone(), &policy);
            assert!(result.is_err(), "{ro:?} {rw:?}");
        }
        // Reading `mixed` is fine: nothing beneath it is denied.
        assert!(plan(vec![at("mixed")], vec![], &policy).is_ok());
        let ok = plan(vec![at("docs")], vec![at("work")], &policy).unwrap();
        assert!(!ok.effective_enforced);
        assert!(ok.path_rules.iter().any(|r| r.path == Path::new("/etc")));

        // A system directory holding a denied path is left out, not granted.
        let mut denying = policy.clone();
        denying.filesystem.deny.push("/etc/shadow".to_string());
        let trimmed = plan(vec![], vec![at("work")], &denying).unwrap();
        assert!(
            !trimmed
                .path_rules
                .iter()
                .any(|r| r.path == Path::new("/etc"))
        );
        assert!(
            trimmed
                .path_rules
                .iter()
                .any(|r| r.path == Path::new("/usr"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_managed_plan_is_limited_to_the_policy_ports_and_servers() {
        let dir = TempDir::new().unwrap();
        let policy = managed_policy(&dir.path().canonicalize().unwrap());
        {
            let mode = McpIsolationMode::Os;
            let plan = |server: Option<&str>, ports: &[u16]| {
                let managed = ManagedMcp {
                    policy: &policy,
                    server,
                };
                build_mcp_isolation_plan(mode, "linux", &[], &[], ports, None, Some(managed))
            };
            assert!(plan(Some("docs"), &[443]).is_ok());
            assert!(plan(Some("docs"), &[443, 22]).is_err());
            assert!(plan(Some("evil"), &[443]).is_err());
            assert!(plan(None, &[]).is_err());
        }
    }

    /// An OS plan for `policy` with no extra paths.
    #[cfg(unix)]
    fn baseline_plan(policy: &EffectivePolicy, ports: &[u16]) -> McpOsIsolationPlan {
        let managed = ManagedMcp {
            policy,
            server: Some("docs"),
        };
        let os = McpIsolationMode::Os;
        build_mcp_isolation_plan(os, "macos", &[], &[], ports, None, Some(managed)).unwrap()
    }

    /// Whether a rule of the plan reaches `dir`, through a link or not.
    #[cfg(unix)]
    fn grants(plan: &McpOsIsolationPlan, dir: &str) -> bool {
        plan.path_rules.iter().any(|rule| {
            let real = std::fs::canonicalize(&rule.path).unwrap_or_else(|_| rule.path.clone());
            real.starts_with(dir) || rule.path.starts_with(dir)
        })
    }

    #[cfg(unix)]
    #[test]
    fn the_managed_baseline_is_read_only_with_a_private_tmp() {
        let mut policy = EffectivePolicy {
            mcp_servers: vec!["docs".to_string()],
            ..Default::default()
        };
        let plan = baseline_plan(&policy, &[]);
        // Only the devices that keep nothing are writable.
        let writable = |plan: &McpOsIsolationPlan| -> Vec<PathBuf> {
            let rules = plan.path_rules.iter().filter(|r| !r.read_only);
            rules.map(|r| r.path.clone()).collect()
        };
        let sinks = [Path::new("/dev/null"), Path::new("/dev/zero")];
        assert_eq!(writable(&plan), sinks, "{plan:?}");
        assert!(grants(&plan, "/usr") && grants(&plan, "/dev/urandom"));
        assert!(!grants(&plan, "/tmp"));
        assert!(plan.private_tmp);

        // Any other device is writable only when the policy says so.
        policy.filesystem.read_write = vec!["/dev/tty".to_string()];
        let plan = baseline_plan(&policy, &[]);
        let tty = [sinks[0], Path::new("/dev/tty"), sinks[1]];
        assert_eq!(writable(&plan), tty, "{plan:?}");

        // A policy keeping `/tmp` read-only gets no writable tmp at all.
        for entry in ["/tmp", "/"] {
            policy.filesystem.read_only = vec![entry.to_string()];
            assert!(!baseline_plan(&policy, &[]).private_tmp, "{entry}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_deny_removes_every_baseline_entry_it_touches() {
        let denying = |entry: &str| {
            let mut policy = EffectivePolicy {
                mcp_servers: vec!["docs".to_string()],
                ..Default::default()
            };
            policy.filesystem.deny = vec![entry.to_string()];
            baseline_plan(&policy, &[])
        };
        // Above, at and beneath an entry; `/bin` may be a link into `/usr`.
        for (deny, gone) in [
            ("/usr", "/usr"),
            ("/dev", "/dev"),
            ("/dev/null", "/dev/null"),
            ("/dev/zero", "/dev/zero"),
            ("/etc/shadow", "/etc"),
            ("/tmp", "/tmp"),
        ] {
            let plan = denying(deny);
            assert!(!grants(&plan, gone), "{deny}: {plan:?}");
            assert_eq!(plan.private_tmp, deny != "/tmp", "{deny}");
        }
        assert!(!denying("/tmp/inside").private_tmp);
        let none = denying("/");
        assert!(none.path_rules.is_empty(), "{none:?}");
        assert!(!none.private_tmp);
    }

    #[cfg(unix)]
    #[test]
    fn managed_ports_are_tied_to_their_hosts() {
        let policy = EffectivePolicy {
            mcp_servers: vec!["docs".to_string()],
            network: crate::policy::NetworkPolicy {
                endpoints: serde_norway::from_str(
                    "[{host: a.example, port: 443}, {host: b.example, port: 8443}]",
                )
                .unwrap(),
            },
            ..Default::default()
        };
        let plan = baseline_plan(&policy, &[443]);
        let pairs: Vec<_> = plan
            .allowed_endpoints
            .iter()
            .map(|e| (e.host.as_str(), e.port))
            .collect();
        assert_eq!(pairs, [("a.example", 443)]);
        // A bare port would open it to every host, so none is granted.
        assert!(plan.allowed_tcp_ports.is_empty(), "{plan:?}");
        let profile = plan.macos_seatbelt_profile.unwrap();
        assert!(!profile.contains("network"), "{profile}");
    }

    #[cfg(unix)]
    #[test]
    fn a_managed_machine_plans_no_unconfined_server() {
        let policy = EffectivePolicy {
            mcp_servers: vec!["docs".to_string()],
            ..Default::default()
        };
        let managed = ManagedMcp {
            policy: &policy,
            server: Some("docs"),
        };
        let host = McpIsolationMode::Host;
        let planned = build_mcp_isolation_plan(host, "linux", &[], &[], &[], None, Some(managed));
        assert!(planned.is_err(), "{planned:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_secret_directory_that_is_a_link_is_protected_where_it_points() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("home")).unwrap();
        std::fs::create_dir_all(root.join("vault/keys")).unwrap();
        std::os::unix::fs::symlink(root.join("vault/keys"), root.join("home/.ssh")).unwrap();
        let home = root.join("home").display().to_string();
        for path in ["vault", "vault/keys"] {
            let path = [root.join(path).display().to_string()];
            let result = build_mcp_isolation_plan(
                McpIsolationMode::Os,
                "linux",
                &path,
                &[],
                &[],
                Some(&home),
                None,
            );
            assert!(result.is_err(), "{path:?}");
        }
    }

    #[test]
    fn plugin_install_refuses_names_and_harnesses_outside_the_rules() {
        let bad = [
            r#"{"name":"../evil","version":"1","kind":"mcp"}"#,
            r#"{"name":"Evil Name","version":"1","kind":"mcp"}"#,
            r#"{"name":"claude","version":"1","kind":"harness","harness":{"name":"claude","display_name":"x","binary":"x"}}"#,
            r#"{"name":"h1","version":"1","kind":"harness","harness":{"name":"h1","display_name":"x","binary":"/tmp/x"}}"#,
            r#"{"name":"h2","version":"1","kind":"harness","harness":{"name":"h2","display_name":"x","binary":"../x"}}"#,
            r#"{"name":"h3","version":"1","kind":"harness","harness":{"name":"h3","display_name":"x","binary":"x","dot_dirs":[".ssh"]}}"#,
            r#"{"name":"h4","version":"1","kind":"harness","harness":{"name":"h4","display_name":"x","binary":"x","dot_dirs":[".config"]}}"#,
            r#"{"name":"h5","version":"1","kind":"harness","harness":{"name":"h5","display_name":"x","binary":"x","dot_dirs":["/abs"]}}"#,
            r#"{"name":"h6","version":"1","kind":"harness","harness":{"name":"h6","display_name":"x","binary":"x","dot_dirs":["../x"]}}"#,
            r#"{"name":"h7","version":"1","kind":"harness","harness":{"name":"h7","display_name":"x","binary":"x","builtin":true}}"#,
        ];
        for raw in bad {
            let manifest: PluginManifest = serde_json::from_str(raw).unwrap();
            let mut reg = PluginRegistry::default();
            assert!(
                reg.install(manifest, "00".to_string(), "linux", "x86_64")
                    .is_err(),
                "{raw}"
            );
        }
        let ok: PluginManifest = serde_json::from_str(
            r#"{"name":"h-ok","version":"1","kind":"harness","harness":{"name":"custom-agent","display_name":"x","binary":"custom-agent","dot_dirs":[".custom-agent",".local/share/custom"]}}"#,
        )
        .unwrap();
        assert!(
            PluginRegistry::default()
                .install(ok, "00".to_string(), "linux", "x86_64")
                .is_ok()
        );
    }

    #[test]
    fn sbpl_strings_cannot_be_escaped_from() {
        let rule = |path: &str| McpPathRule {
            path: PathBuf::from(path),
            read_only: true,
        };
        let text = render_macos_sbpl(&[rule(r#"/a"))(allow default)(deny x "\"#)], &[]).unwrap();
        assert!(
            text.contains(r#"(subpath "/a\"))(allow default)(deny x \"\\"))"#),
            "{text}"
        );
        for path in ["/a\nb", "/a\u{7}b", "/a\tb"] {
            assert!(render_macos_sbpl(&[rule(path)], &[]).is_err(), "{path:?}");
        }
    }

    #[test]
    fn plugin_registry_install_enable_disable_and_dynamic_harness() {
        let dir = TempDir::new().unwrap();
        let mut reg = PluginRegistry::load(dir.path()).unwrap();
        let manifest = PluginManifest {
            name: "harness-custom".to_string(),
            version: "1.0.0".to_string(),
            description: "Custom AI harness".to_string(),
            kind: PluginKind::Harness,
            targets: PluginTargets {
                linux: vec!["amd64".to_string(), "arm64".to_string()],
                macos: vec!["arm64".to_string(), "amd64".to_string()],
                windows: vec![],
            },
            harness: Some(HarnessProfile {
                name: "custom-agent".to_string(),
                display_name: "Custom Agent".to_string(),
                binary: "custom-agent".to_string(),
                dot_dirs: vec![".custom-agent".to_string()],
                builtin: false,
                persistent_sessions: false,
            }),
            mcp_isolation: McpIsolationMode::Host,
        };

        reg.install(manifest, "ab".repeat(32), "linux", "x86_64")
            .unwrap();
        reg.save(dir.path()).unwrap();

        let loaded = PluginRegistry::load(dir.path()).unwrap();
        let harnesses = loaded.build_harness_registry(|_| true);
        assert!(harnesses.get("claude").is_some());
        assert!(harnesses.get("hermes").is_some());
        let hermes = harnesses.get("hermes").unwrap();
        assert_eq!(hermes.binary, "hermes");
        assert_eq!(hermes.dot_dirs, vec![".hermes".to_string()]);
        assert!(hermes.builtin);
        assert!(hermes.persistent_sessions);
        assert!(harnesses.get("custom-agent").is_some());

        let mut loaded = loaded;
        assert!(loaded.set_enabled("harness-custom", false).unwrap());
        assert!(
            loaded
                .build_harness_registry(|_| true)
                .get("custom-agent")
                .is_none()
        );
        assert!(loaded.remove("harness-custom"));
        assert!(loaded.list().is_empty());
    }
}
