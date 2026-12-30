//! Cross-platform plugin marketplace, dynamic agent harnesses, and optional
//! OS-native MCP server isolation (`mcp_isolation.rs` + `plugin.rs` parity
//! from `experiments/gvisor-sandbox`).
//!
//! In managed mode, plugins and dynamic harnesses
//! cannot widen the managed `EffectivePolicy`: any plugin policy fragment is
//! applied through [`crate::policy::apply_managed_overlay`] (tighten-only).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::AiSandboxError;
use crate::policy::{normalize_path, real_path};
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
];

/// System directories mounted read-only for OS-confined MCP server processes.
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

/// Device and scratch paths granted read-write to OS-confined MCP servers.
const SYSTEM_RW_PATHS: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/tmp",
];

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

/// Normalises a requested path, expands `~` with `home` (the requesting user's)
/// and resolves symlinks, so the secret-path check sees what the sandbox would
/// actually be granted.
fn checked_mcp_path(
    candidate: &str,
    home: Option<&str>,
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
    refuse_secret_overlap(&resolved, home, label, candidate)?;
    Ok(resolved)
}

/// Refuses a resolved path that equals, contains or lies inside one of the
/// requesting user's secret directories. Without that user's home the secret
/// directories are unknown, so the path is refused too.
fn refuse_secret_overlap(
    resolved: &Path,
    home: Option<&str>,
    label: &str,
    candidate: &str,
) -> Result<(), AiSandboxError> {
    let Some(home) = home.filter(|h| h.starts_with('/')) else {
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
    let lexical = PathBuf::from(home);
    let real = real_path(home).unwrap_or_else(|ancestor| ancestor);
    for base in [lexical, real] {
        for secret in FORBIDDEN_MCP_HOME_PREFIXES {
            let secret = fold(&base.join(secret));
            if resolved.starts_with(&secret) || secret.starts_with(&resolved) {
                return Err(AiSandboxError::Policy(format!(
                    "{label} '{candidate}' reaches the secret path '{}'",
                    secret.display()
                )));
            }
        }
    }
    Ok(())
}

/// Builds an OS-native confinement plan for an MCP server command.
pub fn build_mcp_isolation_plan(
    mode: McpIsolationMode,
    os: &str,
    extra_ro: &[String],
    extra_rw: &[String],
    allowed_tcp_ports: &[u16],
    home: Option<&str>,
) -> Result<McpOsIsolationPlan, AiSandboxError> {
    if mode == McpIsolationMode::Host {
        return Ok(McpOsIsolationPlan {
            mode,
            effective_enforced: false,
            path_rules: Vec::new(),
            allowed_tcp_ports: Vec::new(),
            macos_seatbelt_profile: None,
        });
    }

    let mut rules_map: BTreeMap<PathBuf, bool> = BTreeMap::new();
    for d in SYSTEM_RO_DIRS {
        rules_map.insert(PathBuf::from(d), true);
    }
    for d in SYSTEM_RW_PATHS {
        rules_map.insert(PathBuf::from(d), false);
    }
    for p in extra_ro {
        let path = checked_mcp_path(p, home, "mcp ro path")?;
        rules_map.entry(path).or_insert(true);
    }
    for p in extra_rw {
        let path = checked_mcp_path(p, home, "mcp rw path")?;
        rules_map.insert(path, false);
    }

    let path_rules: Vec<McpPathRule> = rules_map
        .into_iter()
        .map(|(path, read_only)| McpPathRule { path, read_only })
        .collect();

    let sbpl = if os == "macos" {
        Some(render_macos_sbpl(&path_rules, allowed_tcp_ports)?)
    } else {
        None
    };

    Ok(McpOsIsolationPlan {
        mode,
        // Nothing applies this plan yet (no launcher); say so rather than claim it.
        effective_enforced: false,
        path_rules,
        allowed_tcp_ports: allowed_tcp_ports.to_vec(),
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
    /// Harness identifier (`claude`, `codex`, `agy`, `opencode`, or custom).
    pub name: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Primary CLI binary name.
    pub binary: String,
    /// Agent dot-directory under `$HOME` (e.g. `.claude`, `.codex`).
    #[serde(default)]
    pub dot_dirs: Vec<String>,
    /// Whether this harness ships as a built-in profile.
    #[serde(default)]
    pub builtin: bool,
}

/// Registry of built-in and plugin-supplied agent harnesses.
#[derive(Debug, Clone, Default)]
pub struct HarnessRegistry {
    harnesses: BTreeMap<String, HarnessProfile>,
}

impl HarnessRegistry {
    /// Builds a registry pre-populated with the 4 built-in harnesses
    /// (`claude`, `codex`, `agy`, `opencode`).
    pub fn with_builtins() -> Self {
        let mut reg = Self::default();
        for (name, display, bin, dot) in [
            ("claude", "Claude Code", "claude", ".claude"),
            ("codex", "OpenAI Codex", "codex", ".codex"),
            ("agy", "Google Antigravity", "agy", ".gemini"),
            ("opencode", "OpenCode", "opencode", ".local/share/opencode"),
        ] {
            reg.register(HarnessProfile {
                name: name.to_string(),
                display_name: display.to_string(),
                binary: bin.to_string(),
                dot_dirs: vec![dot.to_string()],
                builtin: true,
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
}

impl PluginRegistry {
    /// Loads `dir/plugins.json` or returns an empty registry.
    pub fn load(dir: &Path) -> Result<Self, AiSandboxError> {
        let path = dir.join("plugins.json");
        if !path.exists() {
            return Ok(Self::default());
        }
        let bytes = fs::read(&path)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Persists `dir/plugins.json` atomically.
    pub fn save(&self, dir: &Path) -> Result<(), AiSandboxError> {
        let path = dir.join("plugins.json");
        let bytes = serde_json::to_vec_pretty(self)?;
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

    /// Enables or disables an installed plugin.
    pub fn set_enabled(&mut self, name: &str, enabled: bool) -> bool {
        if let Some(p) = self.plugins.get_mut(name) {
            p.enabled = enabled;
            true
        } else {
            false
        }
    }

    /// Removes an installed plugin.
    pub fn remove(&mut self, name: &str) -> bool {
        self.plugins.remove(name).is_some()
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

    #[test]
    fn mcp_isolation_blocks_forbidden_secret_paths_and_builds_sbpl() {
        assert!(
            build_mcp_isolation_plan(
                McpIsolationMode::Os,
                "linux",
                &["~/.ssh".to_string()],
                &[],
                &[443],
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
            build_mcp_isolation_plan(McpIsolationMode::Os, "linux", ro, rw, &[], Some(&home_str))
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
                linux: vec!["amd64".to_string()],
                macos: vec!["arm64".to_string()],
                windows: vec![],
            },
            harness: Some(HarnessProfile {
                name: "custom-agent".to_string(),
                display_name: "Custom Agent".to_string(),
                binary: "custom-agent".to_string(),
                dot_dirs: vec![".custom-agent".to_string()],
                builtin: false,
            }),
            mcp_isolation: McpIsolationMode::Host,
        };

        reg.install(manifest, "deadbeef".to_string(), "linux", "x86_64")
            .unwrap();
        reg.save(dir.path()).unwrap();

        let loaded = PluginRegistry::load(dir.path()).unwrap();
        let harnesses = loaded.build_harness_registry(|_| true);
        assert!(harnesses.get("claude").is_some());
        assert!(harnesses.get("custom-agent").is_some());

        let mut loaded = loaded;
        assert!(loaded.set_enabled("harness-custom", false));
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
