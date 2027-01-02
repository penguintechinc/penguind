//! Dynamic coding-agent harness profiles for startup scoping, wrappers, and mount isolation.
//!
//! Defines the built-in agent set (`claude`, `codex`, `agy`, `opencode`), the
//! open [`AgentKind::Custom`] variant loaded from `<config_dir>/harnesses.d/*.yaml`
//! (and `<org_dir>/harnesses.d/*.yaml`), and the declarative [`HarnessSpec`] schema.

use crate::flags::FeatureFlags;
use crate::layering::default_org_config_dir;
use crate::yaml::parse_yaml;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Guest mount destination receiving only the active agent's staged directory (`ro`).
pub const GUEST_AGENT_MOUNT_DIR: &str = "/opt/gshell-agent";
/// Guest binary directory prepended to `PATH` when an agent directory is mounted.
pub const GUEST_AGENT_BIN_DIR: &str = "/opt/gshell-agent/bin";

/// Forbidden home-relative dot-directory prefixes that harnesses may never mount.
const FORBIDDEN_HARNESS_DOT_PREFIXES: &[&str] =
    &[".ssh", ".gnupg", ".aws", ".kube", ".local/share/keyrings"];

/// Returns `true` when `raw` is a valid harness identifier (`[a-z][a-z0-9_-]{1,31}`).
pub fn is_valid_harness_slug(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

/// Validates a safe POSIX environment variable name (`[A-Za-z_][A-Za-z0-9_]*`).
fn is_valid_env_key(raw: &str) -> bool {
    let mut bytes = raw.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Validates a normalized home-relative path without absolute prefix, `..`, or forbidden dirs.
fn validate_safe_home_rel_path(raw: &str, field: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') || trimmed.contains('\\') {
        return Err(format!(
            "{field} '{trimmed}' must be a forward-slash relative path"
        ));
    }
    if trimmed.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(format!("{field} contains forbidden control characters"));
    }
    let path = Path::new(trimmed);
    for comp in path.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(format!(
                    "{field} '{trimmed}' must not contain '..', '.', or root prefixes"
                ));
            }
        }
    }
    for forbidden in FORBIDDEN_HARNESS_DOT_PREFIXES {
        if trimmed == *forbidden
            || trimmed
                .strip_prefix(forbidden)
                .map(|rest| rest.starts_with('/'))
                .unwrap_or(false)
        {
            return Err(format!(
                "{field} '{trimmed}' references protected credential directory '{forbidden}'"
            ));
        }
    }
    Ok(())
}

/// Windows base directory anchor for native Windows agent state or MCP config files.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowsDotDirSpec {
    /// Environment anchor (`"userprofile"`, `"appdata"`, or `"localappdata"`).
    pub base: String,
    /// Forward-slash relative path beneath `base` (for example `".claude"` or `"opencode"`).
    pub rel_path: String,
}

impl WindowsDotDirSpec {
    /// Validates `base` and `rel_path`.
    pub fn validate(&self, prefix: &str) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        if !matches!(
            self.base.to_ascii_lowercase().as_str(),
            "userprofile" | "appdata" | "localappdata"
        ) {
            errors.push(format!(
                "{prefix}.base '{}' must be userprofile, appdata, or localappdata",
                self.base
            ));
        }
        if let Err(err) = validate_safe_home_rel_path(&self.rel_path, &format!("{prefix}.rel_path"))
        {
            errors.push(err);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

/// Returns default MCP top-level JSON/TOML key (`"mcpServers"`).
fn default_mcp_top_key() -> String {
    "mcpServers".to_string()
}

/// Returns default MCP config format (`"none"`).
fn default_mcp_format() -> String {
    "none".to_string()
}

/// Returns `true` for serde defaults.
fn default_true() -> bool {
    true
}

/// Returns default harness schema version (`1`).
fn default_version() -> u32 {
    1
}

/// Declarative MCP configuration sync rule for a coding-agent harness.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HarnessMcpConfigSpec {
    /// Config format (`"json_mcp_servers"`, `"json_opencode"`, `"toml_codex"`, `"yaml_mcp_servers"`, or `"none"`).
    #[serde(default = "default_mcp_format")]
    pub format: String,
    /// Home-relative config path on Linux/macOS/WSL (e.g. `".config/goose/mcp.json"`).
    #[serde(default)]
    pub rel_path: String,
    /// Optional Windows host config location for dual-home sync.
    #[serde(default)]
    pub windows_rel_path: Option<WindowsDotDirSpec>,
    /// Top-level JSON/TOML section key (`"mcpServers"`, `"mcp"`, or `"mcp_servers"`).
    #[serde(default = "default_mcp_top_key")]
    pub top_key: String,
    /// Whether JSON entries include `"type": "stdio"` (required by Claude Code).
    #[serde(default)]
    pub include_type_stdio: bool,
    /// Whether newly created config files are chmod'd to `0600`.
    #[serde(default)]
    pub chmod_0600: bool,
}

impl Default for HarnessMcpConfigSpec {
    /// Constructs a no-op MCP sync spec (`format: "none"`).
    fn default() -> Self {
        Self {
            format: default_mcp_format(),
            rel_path: String::new(),
            windows_rel_path: None,
            top_key: default_mcp_top_key(),
            include_type_stdio: false,
            chmod_0600: false,
        }
    }
}

impl HarnessMcpConfigSpec {
    /// Validates format, relative path safety, and optional Windows path spec.
    pub fn validate(&self, prefix: &str) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        if !matches!(
            self.format.as_str(),
            "json_mcp_servers" | "json_opencode" | "toml_codex" | "yaml_mcp_servers" | "none"
        ) {
            errors.push(format!(
                "{prefix}.format '{}' must be json_mcp_servers, json_opencode, toml_codex, yaml_mcp_servers, or none",
                self.format
            ));
        }
        if self.format != "none" {
            if let Err(err) =
                validate_safe_home_rel_path(&self.rel_path, &format!("{prefix}.rel_path"))
            {
                errors.push(err);
            }
            if self.top_key.trim().is_empty()
                || !self
                    .top_key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                errors.push(format!(
                    "{prefix}.top_key '{}' must be non-empty alphanumeric/underscore/hyphen",
                    self.top_key
                ));
            }
        }
        if let Some(ref win) = self.windows_rel_path
            && let Err(errs) = win.validate(&format!("{prefix}.windows_rel_path"))
        {
            errors.extend(errs);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

/// Declarative coding-agent harness manifest loaded from `harness.yaml` / `harnesses.d/*.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HarnessSpec {
    /// Harness schema version (must be `1`).
    #[serde(default = "default_version")]
    pub version: u32,
    /// Canonical lowercase harness slug (`[a-z][a-z0-9_-]{1,31}`).
    pub name: String,
    /// Optional human-friendly display name.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Optional alternate CLI names resolving to this harness.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Executable filename invoked inside the sandbox (defaults to `name`).
    #[serde(default)]
    pub binary: Option<String>,
    /// Default CLI flags inserted before user arguments by generated wrappers.
    #[serde(default)]
    pub default_args: Vec<String>,
    /// Default home-relative dot-directory mounted read-write into the sandbox.
    pub dot_dir: String,
    /// Optional Windows host dot-directory location.
    #[serde(default)]
    pub windows_dot_dir: Option<WindowsDotDirSpec>,
    /// Additional home-relative writable data dirs mounted for this harness.
    #[serde(default)]
    pub extra_data_dirs: Vec<String>,
    /// Mirror `dot_dir` at its canonical host path as well as `/root/<dot_dir>`.
    #[serde(default)]
    pub mirror_host_dot: bool,
    /// Pre-seed sandbox keyring and inject `GSHELL_ENABLE_KEYRING=1`.
    #[serde(default = "default_true")]
    pub enable_keyring: bool,
    /// Host keychain / WinCred secret names required by this harness.
    #[serde(default)]
    pub keychain_keys: Vec<String>,
    /// Credential vault providers allowed for this harness (`["*"]` permits all).
    #[serde(default)]
    pub credential_providers: Vec<String>,
    /// Named `network_policies` keys exclusively owned by this harness.
    #[serde(default)]
    pub network_rule_keys: Vec<String>,
    /// Permitted `model_providers` endpoint families (`anthropic`, `openai`, `google`, `opencode`, or `*`).
    #[serde(default)]
    pub allowed_model_families: Vec<String>,
    /// Safe `$HOME`-relative binary search directories added for host-rootfs discovery.
    #[serde(default)]
    pub host_search_dirs: Vec<String>,
    /// Guest binary paths inside `/opt/gshell-agent`.
    #[serde(default)]
    pub staged_binary_paths: Vec<String>,
    /// Legacy `/usr/local/...` installation paths masked for other agents.
    #[serde(default)]
    pub legacy_binary_paths: Vec<String>,
    /// Declarative MCP configuration sync rule.
    #[serde(default)]
    pub mcp_config: HarnessMcpConfigSpec,
}

impl HarnessSpec {
    /// Parses a [`HarnessSpec`] from YAML text.
    pub fn from_yaml_str(raw: &str) -> Result<Self, String> {
        let val = parse_yaml(raw).map_err(|e| format!("failed to parse harness YAML: {e}"))?;
        serde_json::from_value(val).map_err(|e| format!("invalid harness manifest schema: {e}"))
    }

    /// Returns the effective executable filename for this harness.
    pub fn effective_binary(&self) -> &str {
        self.binary
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.name)
    }

    /// Validates slug syntax, safe relative paths, env key names, and MCP config rules.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        if self.version != 1 {
            errors.push(format!(
                "unsupported harness schema version {} (expected 1)",
                self.version
            ));
        }
        if !is_valid_harness_slug(&self.name) {
            errors.push(format!(
                "harness name '{}' must match [a-z][a-z0-9_-]{{1,31}}",
                self.name
            ));
        }
        for (idx, alias) in self.aliases.iter().enumerate() {
            if !is_valid_harness_slug(alias) {
                errors.push(format!(
                    "aliases[{idx}] '{alias}' must match [a-z][a-z0-9_-]{{1,31}}"
                ));
            }
        }
        if let Some(ref bin) = self.binary
            && (bin.trim().is_empty()
                || bin.contains('/')
                || bin.contains('\\')
                || bin.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n'))
        {
            errors.push(format!(
                "binary '{bin}' must be a plain executable basename without path separators"
            ));
        }
        if let Err(err) = validate_safe_home_rel_path(&self.dot_dir, "dot_dir") {
            errors.push(err);
        }
        if let Some(ref win) = self.windows_dot_dir
            && let Err(errs) = win.validate("windows_dot_dir")
        {
            errors.extend(errs);
        }
        for (idx, rel) in self.extra_data_dirs.iter().enumerate() {
            if let Err(err) = validate_safe_home_rel_path(rel, &format!("extra_data_dirs[{idx}]")) {
                errors.push(err);
            }
        }
        for (idx, key) in self.keychain_keys.iter().enumerate() {
            if !is_valid_env_key(key) {
                errors.push(format!(
                    "keychain_keys[{idx}] '{key}' must be a valid POSIX env var name"
                ));
            }
        }
        for (idx, fam) in self.allowed_model_families.iter().enumerate() {
            if !matches!(
                fam.to_ascii_lowercase().as_str(),
                "anthropic" | "openai" | "google" | "opencode" | "*"
            ) {
                errors.push(format!(
                    "allowed_model_families[{idx}] '{fam}' must be anthropic, openai, google, opencode, or *"
                ));
            }
        }
        for (idx, rel) in self.host_search_dirs.iter().enumerate() {
            if let Err(err) = validate_safe_home_rel_path(rel, &format!("host_search_dirs[{idx}]"))
            {
                errors.push(err);
            }
        }
        for (idx, p) in self.staged_binary_paths.iter().enumerate() {
            if !p.starts_with('/') || p.contains("..") {
                errors.push(format!(
                    "staged_binary_paths[{idx}] '{p}' must be a normalized absolute guest path"
                ));
            }
        }
        for (idx, p) in self.legacy_binary_paths.iter().enumerate() {
            if !p.starts_with('/') || p.contains("..") {
                errors.push(format!(
                    "legacy_binary_paths[{idx}] '{p}' must be a normalized absolute guest path"
                ));
            }
        }
        if let Err(errs) = self.mcp_config.validate("mcp_config") {
            errors.extend(errs);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

/// Resolves the active user `gshell` configuration directory.
fn default_user_config_dir() -> PathBuf {
    if let Some(dir) = env::var_os("GSHELL_CONFIG_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    let base = env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join("gshell")
}

/// Collects sorted valid harness specs from `<org>/harnesses.d` and `<cfg>/harnesses.d`.
///
/// Skips `30-plugin-*` files when `gshell.disable-plugins` is active.
pub fn discover_installed_harnesses(
    config_dir_override: Option<&Path>,
    org_dir_override: Option<&Path>,
) -> BTreeMap<String, HarnessSpec> {
    let org_dir = org_dir_override
        .map(Path::to_path_buf)
        .unwrap_or_else(default_org_config_dir);
    let cfg_dir = config_dir_override
        .map(Path::to_path_buf)
        .unwrap_or_else(default_user_config_dir);
    let plugins_on = FeatureFlags::load().plugins_enabled();
    let mut out = BTreeMap::new();

    for root in [org_dir, cfg_dir] {
        let dir = root.join("harnesses.d");
        let Ok(read_dir) = fs::read_dir(&dir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = read_dir
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && matches!(
                        p.extension().and_then(|s| s.to_str()),
                        Some("yaml") | Some("yml")
                    )
            })
            .collect();
        files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));

        for file in files {
            let fname = file.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !plugins_on && fname.starts_with("30-plugin-") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&file) else {
                tracing::warn!(path = %file.display(), "failed reading harness drop-in");
                continue;
            };
            match HarnessSpec::from_yaml_str(&raw) {
                Ok(spec) => {
                    if let Err(errs) = spec.validate() {
                        tracing::warn!(
                            path = %file.display(),
                            errors = %errs.join("; "),
                            "ignoring invalid harness drop-in"
                        );
                        continue;
                    }
                    out.insert(spec.name.clone(), spec);
                }
                Err(err) => {
                    tracing::warn!(
                        path = %file.display(),
                        error = %err,
                        "ignoring malformed harness drop-in"
                    );
                }
            }
        }
    }
    out
}

/// Returns the compiled-in [`HarnessSpec`] for one of the 4 built-in agents.
fn builtin_harness_spec(agent: &AgentKind) -> Option<HarnessSpec> {
    match agent {
        AgentKind::Claude => Some(HarnessSpec {
            version: 1,
            name: "claude".to_string(),
            display_name: Some("Claude Code".to_string()),
            aliases: Vec::new(),
            binary: Some("claude".to_string()),
            default_args: Vec::new(),
            dot_dir: ".claude".to_string(),
            windows_dot_dir: Some(WindowsDotDirSpec {
                base: "userprofile".to_string(),
                rel_path: ".claude".to_string(),
            }),
            extra_data_dirs: Vec::new(),
            mirror_host_dot: false,
            enable_keyring: true,
            keychain_keys: vec!["ANTHROPIC_API_KEY".to_string(), "GITHUB_TOKEN".to_string()],
            credential_providers: vec!["anthropic".to_string(), "github".to_string()],
            network_rule_keys: vec!["claude_auth".to_string()],
            allowed_model_families: vec!["anthropic".to_string()],
            host_search_dirs: Vec::new(),
            staged_binary_paths: vec![
                "/opt/gshell-agent/bin/claude".to_string(),
                "/opt/gshell-agent/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"
                    .to_string(),
            ],
            legacy_binary_paths: vec![
                "/usr/local/bin/claude".to_string(),
                "/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"
                    .to_string(),
            ],
            mcp_config: HarnessMcpConfigSpec {
                format: "json_mcp_servers".to_string(),
                rel_path: ".claude.json".to_string(),
                windows_rel_path: Some(WindowsDotDirSpec {
                    base: "userprofile".to_string(),
                    rel_path: ".claude.json".to_string(),
                }),
                top_key: "mcpServers".to_string(),
                include_type_stdio: true,
                chmod_0600: true,
            },
        }),
        AgentKind::Codex => Some(HarnessSpec {
            version: 1,
            name: "codex".to_string(),
            display_name: Some("OpenAI Codex CLI".to_string()),
            aliases: Vec::new(),
            binary: Some("codex".to_string()),
            default_args: Vec::new(),
            dot_dir: ".codex".to_string(),
            windows_dot_dir: Some(WindowsDotDirSpec {
                base: "userprofile".to_string(),
                rel_path: ".codex".to_string(),
            }),
            extra_data_dirs: Vec::new(),
            mirror_host_dot: false,
            enable_keyring: true,
            keychain_keys: vec!["OPENAI_API_KEY".to_string(), "GITHUB_TOKEN".to_string()],
            credential_providers: vec!["openai".to_string(), "github".to_string()],
            network_rule_keys: vec!["codex_openai".to_string()],
            allowed_model_families: vec!["openai".to_string()],
            host_search_dirs: vec![".codex/packages/standalone/releases".to_string()],
            staged_binary_paths: vec![
                "/opt/gshell-agent/bin/codex".to_string(),
                "/opt/gshell-agent/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex".to_string(),
                "/opt/gshell-agent/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-arm64/vendor/aarch64-unknown-linux-musl/bin/codex".to_string(),
                "/opt/gshell-agent/lib/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex".to_string(),
                "/opt/gshell-agent/lib/node_modules/@openai/codex-linux-arm64/vendor/aarch64-unknown-linux-musl/bin/codex".to_string(),
            ],
            legacy_binary_paths: vec![
                "/usr/local/bin/codex".to_string(),
                "/usr/local/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex".to_string(),
                "/usr/local/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-arm64/vendor/aarch64-unknown-linux-musl/bin/codex".to_string(),
                "/usr/local/lib/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex".to_string(),
                "/usr/local/lib/node_modules/@openai/codex-linux-arm64/vendor/aarch64-unknown-linux-musl/bin/codex".to_string(),
            ],
            mcp_config: HarnessMcpConfigSpec {
                format: "toml_codex".to_string(),
                rel_path: ".codex/config.toml".to_string(),
                windows_rel_path: Some(WindowsDotDirSpec {
                    base: "userprofile".to_string(),
                    rel_path: ".codex/config.toml".to_string(),
                }),
                top_key: "mcp_servers".to_string(),
                include_type_stdio: false,
                chmod_0600: false,
            },
        }),
        AgentKind::Agy => Some(HarnessSpec {
            version: 1,
            name: "agy".to_string(),
            display_name: Some("Google Antigravity".to_string()),
            aliases: vec!["antigravity".to_string()],
            binary: Some("agy".to_string()),
            default_args: vec!["--no-server".to_string()],
            dot_dir: ".gemini".to_string(),
            windows_dot_dir: Some(WindowsDotDirSpec {
                base: "userprofile".to_string(),
                rel_path: ".gemini".to_string(),
            }),
            extra_data_dirs: Vec::new(),
            mirror_host_dot: true,
            enable_keyring: true,
            keychain_keys: vec!["GEMINI_API_KEY".to_string(), "GITHUB_TOKEN".to_string()],
            credential_providers: vec!["gemini".to_string(), "github".to_string()],
            network_rule_keys: vec!["gemini_google".to_string()],
            allowed_model_families: vec!["google".to_string()],
            host_search_dirs: vec![".gemini/bin".to_string()],
            staged_binary_paths: vec!["/opt/gshell-agent/bin/agy".to_string()],
            legacy_binary_paths: vec!["/usr/local/bin/agy".to_string()],
            mcp_config: HarnessMcpConfigSpec {
                format: "json_mcp_servers".to_string(),
                rel_path: ".gemini/config/mcp_config.json".to_string(),
                windows_rel_path: Some(WindowsDotDirSpec {
                    base: "userprofile".to_string(),
                    rel_path: ".gemini/config/mcp_config.json".to_string(),
                }),
                top_key: "mcpServers".to_string(),
                include_type_stdio: false,
                chmod_0600: false,
            },
        }),
        AgentKind::Opencode => Some(HarnessSpec {
            version: 1,
            name: "opencode".to_string(),
            display_name: Some("OpenCode".to_string()),
            aliases: Vec::new(),
            binary: Some("opencode".to_string()),
            default_args: Vec::new(),
            dot_dir: ".config/opencode".to_string(),
            windows_dot_dir: Some(WindowsDotDirSpec {
                base: "appdata".to_string(),
                rel_path: "opencode".to_string(),
            }),
            extra_data_dirs: vec![".local/share/opencode".to_string()],
            mirror_host_dot: false,
            enable_keyring: false,
            keychain_keys: vec![
                "ANTHROPIC_API_KEY".to_string(),
                "OPENAI_API_KEY".to_string(),
                "GEMINI_API_KEY".to_string(),
                "GITHUB_TOKEN".to_string(),
            ],
            credential_providers: vec!["*".to_string()],
            network_rule_keys: vec![
                "opencode_upstream".to_string(),
                "opencode_local_llm".to_string(),
            ],
            allowed_model_families: vec!["*".to_string()],
            host_search_dirs: Vec::new(),
            staged_binary_paths: vec!["/opt/gshell-agent/bin/opencode".to_string()],
            legacy_binary_paths: vec!["/usr/local/bin/opencode".to_string()],
            mcp_config: HarnessMcpConfigSpec {
                format: "json_opencode".to_string(),
                rel_path: ".config/opencode/opencode.json".to_string(),
                windows_rel_path: Some(WindowsDotDirSpec {
                    base: "appdata".to_string(),
                    rel_path: "opencode/opencode.json".to_string(),
                }),
                top_key: "mcp".to_string(),
                include_type_stdio: false,
                chmod_0600: false,
            },
        }),
        AgentKind::Custom(_) => None,
    }
}

/// Supported coding-agent identities selectable via `gshell run --agent <name>`.
///
/// Built-in variants cover `claude`, `codex`, `agy`, and `opencode`; custom
/// harnesses installed via `<config_dir>/harnesses.d/*.yaml` map to [`Self::Custom`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AgentKind {
    /// Anthropic Claude Code (`claude`).
    Claude,
    /// OpenAI Codex CLI (`codex`).
    Codex,
    /// Google Antigravity CLI (`agy`, also accepts `"antigravity"`).
    Agy,
    /// OpenCode multi-provider CLI (`opencode`).
    Opencode,
    /// Declarative custom agent harness installed from a plugin or `harnesses.d/`.
    Custom(String),
}

impl Serialize for AgentKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for AgentKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        let norm = raw.trim().to_ascii_lowercase();
        match norm.as_str() {
            "claude" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "agy" | "antigravity" => Ok(Self::Agy),
            "opencode" => Ok(Self::Opencode),
            other if is_valid_harness_slug(other) => Ok(Self::Custom(other.to_string())),
            other => Err(serde::de::Error::custom(format!(
                "invalid agent identifier '{other}'"
            ))),
        }
    }
}

impl AgentKind {
    /// Built-in agent kinds in canonical display order.
    pub const ALL: [AgentKind; 4] = [
        AgentKind::Claude,
        AgentKind::Codex,
        AgentKind::Agy,
        AgentKind::Opencode,
    ];

    /// Alias for [`Self::ALL`] naming the compiled-in agent subset explicitly.
    pub const BUILTIN: [AgentKind; 4] = Self::ALL;

    /// Returns all built-in agents followed by any installed custom harnesses.
    pub fn all_registered() -> Vec<AgentKind> {
        let mut out = Self::ALL.to_vec();
        let installed = discover_installed_harnesses(None, None);
        for name in installed.keys() {
            if matches!(name.as_str(), "claude" | "codex" | "agy" | "opencode") {
                continue;
            }
            out.push(AgentKind::Custom(name.clone()));
        }
        out
    }

    /// Parses a single agent name using built-ins plus an explicit harness map.
    pub fn parse_with_harnesses(
        raw: &str,
        harnesses: &BTreeMap<String, HarnessSpec>,
    ) -> Result<Self, String> {
        let norm = raw.trim().to_ascii_lowercase();
        match norm.as_str() {
            "claude" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "agy" | "antigravity" => Ok(Self::Agy),
            "opencode" => Ok(Self::Opencode),
            other => {
                if let Some(spec) = harnesses.get(other) {
                    return Ok(Self::Custom(spec.name.clone()));
                }
                for spec in harnesses.values() {
                    if spec.aliases.iter().any(|a| a.eq_ignore_ascii_case(other)) {
                        return Ok(Self::Custom(spec.name.clone()));
                    }
                }
                let mut known = vec![
                    "claude".to_string(),
                    "codex".to_string(),
                    "agy".to_string(),
                    "antigravity".to_string(),
                    "opencode".to_string(),
                ];
                for name in harnesses.keys() {
                    if !known.contains(name) {
                        known.push(name.clone());
                    }
                }
                Err(format!(
                    "unknown agent '{other}' (expected one of: {})",
                    known.join(", ")
                ))
            }
        }
    }

    /// Parses a single agent name case-insensitively, accepting built-ins and installed harnesses.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let norm = raw.trim().to_ascii_lowercase();
        match norm.as_str() {
            "claude" => return Ok(Self::Claude),
            "codex" => return Ok(Self::Codex),
            "agy" | "antigravity" => return Ok(Self::Agy),
            "opencode" => return Ok(Self::Opencode),
            _ => {}
        }
        let installed = discover_installed_harnesses(None, None);
        Self::parse_with_harnesses(raw, &installed)
    }

    /// Parses a comma-separated list of agent names, deduplicating while preserving order.
    pub fn parse_csv(raw: &str) -> Result<Vec<Self>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(
                "empty agent list (expected comma-separated: claude,codex,agy,opencode,...)"
                    .to_string(),
            );
        }
        let mut out = Vec::new();
        for part in trimmed.split(',') {
            let p = part.trim();
            if p.is_empty() {
                return Err(format!("empty entry in agent list '{raw}'"));
            }
            let kind = Self::parse(p)?;
            if !out.contains(&kind) {
                out.push(kind);
            }
        }
        Ok(out)
    }

    /// Returns the canonical lowercase identifier for this agent.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Agy => "agy",
            Self::Opencode => "opencode",
            Self::Custom(name) => name.as_str(),
        }
    }

    /// Resolves the effective [`HarnessSpec`] (checking `harnesses.d/` overrides first).
    pub fn resolve_spec(&self) -> HarnessSpec {
        let installed = discover_installed_harnesses(None, None);
        self.resolve_spec_with(&installed)
    }

    /// Resolves the effective [`HarnessSpec`] using a pre-loaded harness map.
    pub fn resolve_spec_with(&self, installed: &BTreeMap<String, HarnessSpec>) -> HarnessSpec {
        if let Some(spec) = installed.get(self.as_str()) {
            return spec.clone();
        }
        if let Some(spec) = builtin_harness_spec(self) {
            return spec;
        }
        HarnessSpec {
            version: 1,
            name: self.as_str().to_string(),
            display_name: None,
            aliases: Vec::new(),
            binary: Some(self.as_str().to_string()),
            default_args: Vec::new(),
            dot_dir: format!(".{}", self.as_str()),
            windows_dot_dir: Some(WindowsDotDirSpec {
                base: "userprofile".to_string(),
                rel_path: format!(".{}", self.as_str()),
            }),
            extra_data_dirs: Vec::new(),
            mirror_host_dot: false,
            enable_keyring: true,
            keychain_keys: vec!["GITHUB_TOKEN".to_string()],
            credential_providers: vec!["github".to_string()],
            network_rule_keys: Vec::new(),
            allowed_model_families: vec!["*".to_string()],
            host_search_dirs: Vec::new(),
            staged_binary_paths: vec![format!("{GUEST_AGENT_BIN_DIR}/{}", self.as_str())],
            legacy_binary_paths: vec![format!("/usr/local/bin/{}", self.as_str())],
            mcp_config: HarnessMcpConfigSpec::default(),
        }
    }

    /// Returns the primary executable filename invoked inside the sandbox.
    pub fn binary_name(&self) -> String {
        self.resolve_spec().effective_binary().to_string()
    }

    /// Returns the default host-home-relative dot-directory for this agent.
    pub fn default_dot_rel(&self) -> String {
        self.resolve_spec().dot_dir
    }

    /// Returns the minimal host keychain secret names required by this agent.
    pub fn keychain_keys(&self) -> Vec<String> {
        self.resolve_spec().keychain_keys
    }

    /// Returns `true` when `agents_dir/<agent>/bin/<bin>` exists on disk (file or symlink).
    pub fn is_staged_in(&self, agents_dir: &Path) -> bool {
        let stage_dir = agents_dir.join(self.as_str());
        stage_dir.is_dir()
            && stage_dir
                .join("bin")
                .join(self.binary_name())
                .symlink_metadata()
                .is_ok()
    }

    /// Returns `true` when `rootfs/usr/local/bin/<bin>` exists on disk (file or symlink).
    pub fn is_bundled_in(&self, rootfs: &Path) -> bool {
        rootfs
            .join("usr/local/bin")
            .join(self.binary_name())
            .symlink_metadata()
            .is_ok()
    }

    /// Returns guest binary paths inside the read-only `/opt/gshell-agent` mount.
    pub fn staged_binary_paths(&self) -> Vec<String> {
        self.resolve_spec().staged_binary_paths
    }

    /// Returns legacy `/usr/local/...` installation paths used before per-agent staging.
    pub fn legacy_binary_paths(&self) -> Vec<String> {
        self.resolve_spec().legacy_binary_paths
    }

    /// Returns deduplicated, sorted legacy binary and package dirs for all other agents.
    pub fn other_agents_legacy_deny_paths(&self) -> Vec<String> {
        let installed = discover_installed_harnesses(None, None);
        let mut paths = Vec::new();
        for other in Self::all_registered() {
            if other == *self {
                continue;
            }
            let spec = other.resolve_spec_with(&installed);
            paths.extend(spec.legacy_binary_paths);
            match other {
                Self::Claude => {
                    paths.push("/usr/local/lib/node_modules/@anthropic-ai/claude-code".to_string());
                }
                Self::Codex => {
                    paths.push("/usr/local/lib/node_modules/@openai/codex".to_string());
                }
                _ => {}
            }
        }
        paths.sort();
        paths.dedup();
        paths
    }

    /// Identifies which [`AgentKind`] owns a staged, legacy, or `/bin/<agent>` path.
    pub fn owner_of_binary_path(path: &str) -> Option<AgentKind> {
        let installed = discover_installed_harnesses(None, None);
        for agent in Self::all_registered() {
            let spec = agent.resolve_spec_with(&installed);
            if spec.staged_binary_paths.iter().any(|p| p == path)
                || spec.legacy_binary_paths.iter().any(|p| p == path)
            {
                return Some(agent);
            }
            let bin = spec.effective_binary();
            let usr_merge = format!("/bin/{bin}");
            let usr_bin = format!("/usr/bin/{bin}");
            if path == usr_merge || path == usr_bin {
                return Some(agent);
            }
        }
        None
    }

    /// Returns `true` when this agent may access the named credential vault provider.
    pub fn allows_credential_provider(&self, provider: &str) -> bool {
        let spec = self.resolve_spec();
        if spec.credential_providers.iter().any(|p| p == "*") {
            return true;
        }
        let lower = provider.to_ascii_lowercase();
        if spec
            .credential_providers
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&lower))
        {
            return true;
        }
        // Unclaimed custom providers remain allowed for all harnesses unless restricted.
        !matches!(lower.as_str(), "anthropic" | "openai" | "gemini")
    }

    /// Returns `true` when the named `network_policies` rule key applies to this agent.
    pub fn allows_network_rule_key(&self, rule_key: &str) -> bool {
        let installed = discover_installed_harnesses(None, None);
        let self_spec = self.resolve_spec_with(&installed);
        if self_spec.network_rule_keys.iter().any(|k| k == rule_key) {
            return true;
        }
        for other in Self::all_registered() {
            if other == *self {
                continue;
            }
            if other
                .resolve_spec_with(&installed)
                .network_rule_keys
                .iter()
                .any(|k| k == rule_key)
            {
                return false;
            }
        }
        true
    }

    /// Returns `true` when a `model_providers` endpoint host is permitted for this agent.
    pub fn allows_model_provider_host(&self, host: &str) -> bool {
        let spec = self.resolve_spec();
        if spec.allowed_model_families.iter().any(|f| f == "*") {
            return true;
        }
        let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let family = if norm == "anthropic.com"
            || norm.ends_with(".anthropic.com")
            || norm == "claude.ai"
            || norm.ends_with(".claude.ai")
            || norm == "claude.com"
            || norm.ends_with(".claude.com")
        {
            Some("anthropic")
        } else if norm == "openai.com"
            || norm.ends_with(".openai.com")
            || norm == "chatgpt.com"
            || norm.ends_with(".chatgpt.com")
        {
            Some("openai")
        } else if norm == "googleapis.com"
            || norm.ends_with(".googleapis.com")
            || norm == "accounts.google.com"
            || norm == "ai.google.dev"
            || norm.ends_with(".ai.google.dev")
            || norm == "antigravity.google"
            || norm.ends_with(".antigravity.google")
            || norm == "codeassist.google.com"
        {
            Some("google")
        } else if norm == "opencode.ai" || norm.ends_with(".opencode.ai") || norm == "models.dev" {
            Some("opencode")
        } else {
            None
        };
        match family {
            None => true,
            Some(fam) => spec
                .allowed_model_families
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(fam)),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::crypto::generate_capability_token;
    use std::os::unix::fs::symlink;

    #[test]
    fn test_parse_and_parse_csv() {
        assert_eq!(
            AgentKind::parse("claude").expect("claude"),
            AgentKind::Claude
        );
        assert_eq!(AgentKind::parse("CODEX").expect("codex"), AgentKind::Codex);
        assert_eq!(AgentKind::parse("agy").expect("agy"), AgentKind::Agy);
        assert_eq!(
            AgentKind::parse("antigravity").expect("alias"),
            AgentKind::Agy
        );
        assert_eq!(
            AgentKind::parse("opencode").expect("opencode"),
            AgentKind::Opencode
        );
        assert!(AgentKind::parse("unknown").is_err());

        let parsed = AgentKind::parse_csv("claude, antigravity, claude, opencode").expect("csv");
        assert_eq!(
            parsed,
            vec![AgentKind::Claude, AgentKind::Agy, AgentKind::Opencode]
        );
        assert!(AgentKind::parse_csv("").is_err());
        assert!(AgentKind::parse_csv("claude,,codex").is_err());
        assert!(AgentKind::parse_csv("claude,nope").is_err());
    }

    #[test]
    fn test_owner_and_scoping_predicates() {
        assert_eq!(
            AgentKind::owner_of_binary_path("/opt/gshell-agent/bin/claude"),
            Some(AgentKind::Claude)
        );
        assert_eq!(
            AgentKind::owner_of_binary_path(
                "/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"
            ),
            Some(AgentKind::Claude)
        );
        assert_eq!(
            AgentKind::owner_of_binary_path("/usr/local/bin/codex"),
            Some(AgentKind::Codex)
        );
        assert_eq!(
            AgentKind::owner_of_binary_path(
                "/usr/local/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex"
            ),
            Some(AgentKind::Codex)
        );
        assert_eq!(
            AgentKind::owner_of_binary_path(
                "/opt/gshell-agent/lib/node_modules/@openai/codex-linux-arm64/vendor/aarch64-unknown-linux-musl/bin/codex"
            ),
            Some(AgentKind::Codex)
        );
        assert_eq!(
            AgentKind::owner_of_binary_path("/bin/agy"),
            Some(AgentKind::Agy)
        );
        assert_eq!(
            AgentKind::owner_of_binary_path("/opt/gshell-agent/bin/opencode"),
            Some(AgentKind::Opencode)
        );
        assert_eq!(AgentKind::owner_of_binary_path("/usr/bin/curl"), None);
        assert_eq!(AgentKind::owner_of_binary_path("/usr/local/bin/aia"), None);

        assert!(AgentKind::Claude.allows_credential_provider("anthropic"));
        assert!(AgentKind::Claude.allows_credential_provider("github"));
        assert!(!AgentKind::Claude.allows_credential_provider("openai"));
        assert!(!AgentKind::Claude.allows_credential_provider("gemini"));
        assert!(AgentKind::Opencode.allows_credential_provider("anthropic"));
        assert!(AgentKind::Opencode.allows_credential_provider("openai"));
        assert!(AgentKind::Opencode.allows_credential_provider("gemini"));

        assert!(AgentKind::Claude.allows_network_rule_key("claude_auth"));
        assert!(!AgentKind::Claude.allows_network_rule_key("codex_openai"));
        assert!(!AgentKind::Claude.allows_network_rule_key("gemini_google"));
        assert!(!AgentKind::Claude.allows_network_rule_key("opencode_upstream"));
        assert!(!AgentKind::Claude.allows_network_rule_key("opencode_local_llm"));
        assert!(AgentKind::Codex.allows_network_rule_key("codex_openai"));
        assert!(!AgentKind::Codex.allows_network_rule_key("opencode_upstream"));
        assert!(!AgentKind::Codex.allows_network_rule_key("opencode_local_llm"));
        assert!(AgentKind::Agy.allows_network_rule_key("gemini_google"));
        assert!(!AgentKind::Agy.allows_network_rule_key("opencode_upstream"));
        assert!(!AgentKind::Agy.allows_network_rule_key("opencode_local_llm"));
        assert!(!AgentKind::Opencode.allows_network_rule_key("claude_auth"));
        assert!(AgentKind::Opencode.allows_network_rule_key("opencode_upstream"));
        assert!(AgentKind::Opencode.allows_network_rule_key("opencode_local_llm"));
        assert!(AgentKind::Opencode.allows_network_rule_key("model_providers"));

        assert!(AgentKind::Claude.allows_model_provider_host("api.anthropic.com"));
        assert!(AgentKind::Claude.allows_model_provider_host("*.anthropic.com"));
        assert!(AgentKind::Claude.allows_model_provider_host("*.claude.ai"));
        assert!(AgentKind::Claude.allows_model_provider_host("*.claude.com"));
        assert!(AgentKind::Claude.allows_model_provider_host("llm.internal.example"));
        assert!(!AgentKind::Claude.allows_model_provider_host("api.openai.com"));
        assert!(!AgentKind::Claude.allows_model_provider_host("*.chatgpt.com"));
        assert!(!AgentKind::Claude.allows_model_provider_host("generativelanguage.googleapis.com"));
        assert!(!AgentKind::Claude.allows_model_provider_host("antigravity.google"));
        assert!(!AgentKind::Claude.allows_model_provider_host("opencode.ai"));
        assert!(!AgentKind::Claude.allows_model_provider_host("models.dev"));
        assert!(AgentKind::Codex.allows_model_provider_host("api.openai.com"));
        assert!(AgentKind::Codex.allows_model_provider_host("*.chatgpt.com"));
        assert!(!AgentKind::Codex.allows_model_provider_host("claude.ai"));
        assert!(!AgentKind::Codex.allows_model_provider_host("auth.claude.ai"));
        assert!(!AgentKind::Codex.allows_model_provider_host("codeassist.google.com"));
        assert!(!AgentKind::Codex.allows_model_provider_host("opencode.ai"));
        assert!(AgentKind::Agy.allows_model_provider_host("ai.google.dev"));
        assert!(AgentKind::Agy.allows_model_provider_host("antigravity.google"));
        assert!(AgentKind::Agy.allows_model_provider_host("*.antigravity.google"));
        assert!(AgentKind::Agy.allows_model_provider_host("codeassist.google.com"));
        assert!(!AgentKind::Agy.allows_model_provider_host("chatgpt.com"));
        assert!(!AgentKind::Agy.allows_model_provider_host("platform.claude.com"));
        assert!(!AgentKind::Agy.allows_model_provider_host("opencode.ai"));
        assert!(AgentKind::Opencode.allows_model_provider_host("api.openai.com"));
        assert!(AgentKind::Opencode.allows_model_provider_host("api.anthropic.com"));
        assert!(
            AgentKind::Opencode.allows_model_provider_host("generativelanguage.googleapis.com")
        );
        assert!(AgentKind::Opencode.allows_model_provider_host("opencode.ai"));
        assert!(AgentKind::Opencode.allows_model_provider_host("models.dev"));

        let deny = AgentKind::Claude.other_agents_legacy_deny_paths();
        assert!(deny.contains(&"/usr/local/bin/codex".to_string()));
        assert!(deny.contains(&"/usr/local/lib/node_modules/@openai/codex".to_string()));
        assert!(deny.contains(
            &"/usr/local/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex".to_string()
        ));
        assert!(deny.contains(
            &"/usr/local/lib/node_modules/@openai/codex-linux-arm64/vendor/aarch64-unknown-linux-musl/bin/codex".to_string()
        ));
        assert!(!deny.contains(&"/usr/local/bin/claude".to_string()));
    }

    #[test]
    fn test_custom_harness_validation_and_discovery() {
        let bad = HarnessSpec::from_yaml_str(
            r#"
version: 1
name: BadName
dot_dir: .ssh/keys
keychain_keys: ["not-valid"]
mcp_config:
  format: json_mcp_servers
  rel_path: ../escape.json
"#,
        )
        .expect("parse bad harness");
        let errs = bad.validate().expect_err("must reject invalid harness");
        assert!(errs.iter().any(|e| e.contains("name")));
        assert!(errs.iter().any(|e| e.contains(".ssh")));
        assert!(errs.iter().any(|e| e.contains("keychain_keys")));
        assert!(errs.iter().any(|e| e.contains("rel_path")));

        let root = std::env::temp_dir().join(format!(
            "gshell-harness-disc-{}",
            generate_capability_token().expect("rand")
        ));
        let cfg = root.join("cfg");
        let org = root.join("org");
        fs::create_dir_all(cfg.join("harnesses.d")).expect("mkdir cfg");
        fs::create_dir_all(org.join("harnesses.d")).expect("mkdir org");
        fs::write(
            cfg.join("harnesses.d/30-plugin-harness-goose.yaml"),
            r#"
version: 1
name: goose
display_name: Goose
aliases: [block-goose]
dot_dir: .config/goose
enable_keyring: false
keychain_keys: [ANTHROPIC_API_KEY, OPENAI_API_KEY]
credential_providers: ["*"]
allowed_model_families: ["*"]
mcp_config:
  format: json_mcp_servers
  rel_path: .config/goose/mcp.json
  top_key: mcpServers
"#,
        )
        .expect("write goose");

        let found = discover_installed_harnesses(Some(&cfg), Some(&org));
        assert!(found.contains_key("goose"));
        assert_eq!(
            AgentKind::parse_with_harnesses("block-goose", &found).expect("alias"),
            AgentKind::Custom("goose".to_string())
        );
        let roundtrip: AgentKind = serde_json::from_str(
            &serde_json::to_string(&AgentKind::Custom("goose".to_string())).expect("ser"),
        )
        .expect("de");
        assert_eq!(roundtrip, AgentKind::Custom("goose".to_string()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_hermes_yaml_mcp_harness_spec() {
        let spec = HarnessSpec::from_yaml_str(
            r#"
version: 1
name: hermes
display_name: Hermes Agent
aliases: [hermes-agent]
binary: hermes
dot_dir: .hermes
windows_dot_dir:
  base: userprofile
  rel_path: .hermes
mirror_host_dot: true
enable_keyring: false
keychain_keys: [OPENROUTER_API_KEY, ANTHROPIC_API_KEY, OPENAI_API_KEY, GEMINI_API_KEY, NOUS_API_KEY, GITHUB_TOKEN]
credential_providers: ["*"]
network_rule_keys: [hermes_providers, hermes_local_llm]
allowed_model_families: ["*"]
host_search_dirs:
  - .hermes/hermes-agent/.hermes/bin
  - .hermes/hermes-agent/venv/bin
  - .hermes/hermes-agent/.venv/bin
staged_binary_paths:
  - /opt/gshell-agent/bin/hermes
legacy_binary_paths:
  - /usr/local/bin/hermes
  - /usr/local/bin/hermes-agent
mcp_config:
  format: yaml_mcp_servers
  rel_path: .hermes/config.yaml
  windows_rel_path:
    base: userprofile
    rel_path: .hermes/config.yaml
  top_key: mcp_servers
"#,
        )
        .expect("parse hermes harness");
        spec.validate().expect("valid hermes harness");
        assert!(spec.mirror_host_dot);
        assert_eq!(spec.aliases, vec!["hermes-agent"]);
        assert_eq!(spec.mcp_config.format, "yaml_mcp_servers");
        assert_eq!(spec.mcp_config.rel_path, ".hermes/config.yaml");
        assert_eq!(spec.mcp_config.top_key, "mcp_servers");
    }

    #[test]
    fn test_is_staged_in() {
        let base = std::env::temp_dir().join(format!(
            "gshell-agent-staged-{}",
            generate_capability_token().expect("rand")
        ));
        let _ = fs::remove_dir_all(&base);
        assert!(!AgentKind::Claude.is_staged_in(&base));
        let empty_claude = base.join("claude");
        fs::create_dir_all(&empty_claude).expect("mkdir empty");
        assert!(!AgentKind::Claude.is_staged_in(&base));
        let bin_dir = empty_claude.join("bin");
        fs::create_dir_all(&bin_dir).expect("mkdir bin");
        fs::write(bin_dir.join("claude"), b"elf").expect("write bin");
        assert!(AgentKind::Claude.is_staged_in(&base));
        let codex_bin_dir = base.join("codex/bin");
        fs::create_dir_all(&codex_bin_dir).expect("mkdir codex bin");
        symlink(
            "/opt/gshell-agent/lib/node_modules/@openai/codex/bin/codex.js",
            codex_bin_dir.join("codex"),
        )
        .expect("create symlink");
        assert!(AgentKind::Codex.is_staged_in(&base));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_is_bundled_in() {
        let rootfs = std::env::temp_dir().join(format!(
            "gshell-agent-bundled-{}",
            generate_capability_token().expect("rand")
        ));
        let _ = fs::remove_dir_all(&rootfs);
        assert!(!AgentKind::Claude.is_bundled_in(&rootfs));
        let bin_dir = rootfs.join("usr/local/bin");
        fs::create_dir_all(&bin_dir).expect("mkdir usr/local/bin");
        assert!(!AgentKind::Agy.is_bundled_in(&rootfs));
        fs::write(bin_dir.join("agy"), b"elf").expect("write agy");
        assert!(AgentKind::Agy.is_bundled_in(&rootfs));
        symlink(
            "/usr/local/lib/node_modules/@openai/codex/bin/codex.js",
            bin_dir.join("codex"),
        )
        .expect("create codex symlink");
        assert!(AgentKind::Codex.is_bundled_in(&rootfs));
        assert!(!AgentKind::Opencode.is_bundled_in(&rootfs));
        let _ = fs::remove_dir_all(&rootfs);
    }
}
