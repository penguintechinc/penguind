//! Cross-platform, multi-arch `gshell` plugin marketplace engine.
//!
//! Supports unified plugins (`mcp`, `config`, `harness`, `profile`, `suite`),
//! OS × architecture `targets` matrices (`linux/amd64`, `linux/arm64`,
//! `windows/amd64`, `windows/arm64`, `macos/arm64`), Claude `.claude-plugin` /
//! `.mcp.json` import compatibility, strict no-isolation-downgrade validation,
//! immutable git marketplace pinning, multi-target archive builds, and atomic
//! drop-in materialization into `{policy,tools,harnesses}.d/`.

use crate::agent::{HarnessSpec, is_valid_harness_slug};
use crate::crypto::sha256_file;
use crate::flags::FeatureFlags;
use crate::layering::{merge_policy_values, merge_tools_values};
use crate::policy::{
    GitParentRepoMount, McpIsolationConfig, McpIsolationMode, PolicyManifest,
    is_valid_mcp_server_name, validate_mcp_isolation_path, validate_mcp_tool_glob,
};
use crate::tools::ToolsManifest;
use crate::yaml::{parse_yaml, to_yaml};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// Synthetic baseline `tools.yaml` digest used when validating partial `tools.yaml` fragments.
const BASELINE_TOOLS_DIGEST: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// Supported target operating systems for `gshell` plugins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostPlatform {
    /// Linux host running gVisor `runsc`.
    Linux,
    /// macOS Apple Silicon host running `sentrydarwin` + Seatbelt.
    Macos,
    /// Windows 11 host running `gwshell.exe` + WSL2/WSL3 gVisor.
    Windows,
}

impl HostPlatform {
    /// Returns the canonical lowercase platform identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Macos => "macos",
            Self::Windows => "windows",
        }
    }

    /// Parses a platform string (`linux`, `macos`/`darwin`, `windows`/`wsl`/`wsl2`/`wsl3`/`win11`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "linux" => Ok(Self::Linux),
            "macos" | "darwin" | "osx" => Ok(Self::Macos),
            "windows" | "win" | "win32" | "win11" | "wsl" | "wsl2" | "wsl3" => Ok(Self::Windows),
            other => Err(format!(
                "unsupported plugin platform '{other}' (expected linux, macos, or windows)"
            )),
        }
    }

    /// Detects the active host platform, honoring `GSHELL_HOST_OS` and WSL env markers.
    pub fn detect() -> Self {
        if let Ok(raw) = env::var("GSHELL_HOST_OS")
            && let Ok(p) = Self::parse(&raw)
        {
            return p;
        }
        if env::var("WSL_DISTRO_NAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .is_some()
            || env::var("WSL_INTEROP")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .is_some()
        {
            return Self::Windows;
        }
        if cfg!(target_os = "macos") {
            Self::Macos
        } else {
            Self::Linux
        }
    }
}

/// Supported CPU architectures for `gshell` plugins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginArch {
    /// 64-bit x86 (`amd64` / `x86_64`).
    Amd64,
    /// 64-bit ARM (`arm64` / `aarch64`).
    Arm64,
}

impl PluginArch {
    /// Returns the canonical lowercase architecture identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Amd64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }

    /// Parses an architecture alias (`amd64`/`x86_64`/`x64` or `arm64`/`aarch64`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "amd64" | "x86_64" | "x64" => Ok(Self::Amd64),
            "arm64" | "aarch64" => Ok(Self::Arm64),
            other => Err(format!(
                "unsupported plugin architecture '{other}' (expected amd64 or arm64)"
            )),
        }
    }

    /// Detects the active host architecture, honoring `GSHELL_HOST_ARCH`.
    pub fn detect() -> Result<Self, String> {
        if let Ok(raw) = env::var("GSHELL_HOST_ARCH")
            && !raw.trim().is_empty()
        {
            return Self::parse(&raw);
        }
        Self::parse(env::consts::ARCH)
    }
}

/// Concrete `(os, arch)` build/install target pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PluginTarget {
    /// Target operating system.
    pub os: HostPlatform,
    /// Target CPU architecture.
    pub arch: PluginArch,
}

impl PluginTarget {
    /// Returns `<os>/<arch>` target string (for example `"linux/amd64"`).
    pub fn target_id(self) -> String {
        format!("{}/{}", self.os.as_str(), self.arch.as_str())
    }

    /// Returns `<os>-<arch>` canonical tag string (for example `"linux-amd64"`).
    pub fn tag(self) -> String {
        format!("{}-{}", self.os.as_str(), self.arch.as_str())
    }

    /// Parses `<os>/<arch>` or `<os>-<arch>` into a validated [`PluginTarget`].
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (os_s, arch_s) = trimmed
            .split_once('/')
            .or_else(|| trimmed.split_once('-'))
            .ok_or_else(|| {
                format!("invalid target '{trimmed}' (expected <os>/<arch>, e.g. linux/amd64)")
            })?;
        let os = HostPlatform::parse(os_s)?;
        let arch = PluginArch::parse(arch_s)?;
        if os == HostPlatform::Macos && arch == PluginArch::Amd64 {
            return Err(
                "unsupported target 'macos/amd64': sentrydarwin targets Apple Silicon (macos/arm64) only"
                    .to_string(),
            );
        }
        Ok(Self { os, arch })
    }

    /// Detects the active `(os, arch)` host target pair.
    pub fn detect() -> Self {
        Self {
            os: HostPlatform::detect(),
            arch: PluginArch::detect().unwrap_or(PluginArch::Amd64),
        }
    }
}

impl Serialize for PluginTarget {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.target_id())
    }
}

impl<'de> Deserialize<'de> for PluginTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        PluginTarget::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Default 5-target matrix: amd64 for linux & windows, arm64 for linux, windows, & macos.
pub const DEFAULT_BUILD_TARGETS: [PluginTarget; 5] = [
    PluginTarget {
        os: HostPlatform::Linux,
        arch: PluginArch::Amd64,
    },
    PluginTarget {
        os: HostPlatform::Linux,
        arch: PluginArch::Arm64,
    },
    PluginTarget {
        os: HostPlatform::Windows,
        arch: PluginArch::Amd64,
    },
    PluginTarget {
        os: HostPlatform::Windows,
        arch: PluginArch::Arm64,
    },
    PluginTarget {
        os: HostPlatform::Macos,
        arch: PluginArch::Arm64,
    },
];

/// Parses a comma-separated target list, or returns [`DEFAULT_BUILD_TARGETS`] when `None`.
pub fn parse_targets_csv(raw: Option<&str>) -> Result<Vec<PluginTarget>, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(DEFAULT_BUILD_TARGETS.to_vec());
    };
    let mut out = Vec::new();
    for item in s.split(',') {
        let t = PluginTarget::parse(item)?;
        if !out.contains(&t) {
            out.push(t);
        }
    }
    if out.is_empty() {
        return Err("target list must not be empty".to_string());
    }
    Ok(out)
}

/// Declarative OS × architecture support matrix for a plugin.
///
/// Accepts either object form (`{"linux":["amd64","arm64"],"windows":["amd64","arm64"],"macos":["arm64"]}`)
/// or array form (`["linux/amd64","windows/amd64","macos/arm64"]`) on deserialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginTargetMatrix {
    /// Supported architectures keyed by operating system.
    pub by_os: BTreeMap<HostPlatform, Vec<PluginArch>>,
}

impl Default for PluginTargetMatrix {
    fn default() -> Self {
        Self::default_cross_platform()
    }
}

impl PluginTargetMatrix {
    /// Constructs the default 5-target matrix (`linux/{amd64,arm64}`, `windows/{amd64,arm64}`, `macos/arm64`).
    pub fn default_cross_platform() -> Self {
        let mut by_os = BTreeMap::new();
        by_os.insert(
            HostPlatform::Linux,
            vec![PluginArch::Amd64, PluginArch::Arm64],
        );
        by_os.insert(
            HostPlatform::Windows,
            vec![PluginArch::Amd64, PluginArch::Arm64],
        );
        by_os.insert(HostPlatform::Macos, vec![PluginArch::Arm64]);
        Self { by_os }
    }

    /// Returns `true` when `(os, arch)` is listed in this matrix.
    pub fn supports(&self, os: HostPlatform, arch: PluginArch) -> bool {
        self.by_os
            .get(&os)
            .map(|arches| arches.contains(&arch))
            .unwrap_or(false)
    }

    /// Returns all unique `(os, arch)` pairs in deterministic order.
    pub fn iter_pairs(&self) -> Vec<PluginTarget> {
        let mut out = Vec::new();
        for (&os, arches) in &self.by_os {
            for &arch in arches {
                let t = PluginTarget { os, arch };
                if !out.contains(&t) {
                    out.push(t);
                }
            }
        }
        out
    }

    /// Returns sorted canonical `<os>-<arch>` tag strings matching this matrix.
    pub fn canonical_target_tags(&self) -> Vec<String> {
        let mut tags: Vec<String> = self
            .iter_pairs()
            .into_iter()
            .map(PluginTarget::tag)
            .collect();
        tags.sort();
        tags.dedup();
        tags
    }

    /// Validates non-emptiness and rejects unsupported `macos/amd64` entries.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        if self.by_os.is_empty() {
            errors.push("targets matrix must declare at least one OS and architecture".to_string());
            return Err(errors);
        }
        for (&os, arches) in &self.by_os {
            if arches.is_empty() {
                errors.push(format!(
                    "targets.{} must list at least one architecture",
                    os.as_str()
                ));
            }
            if os == HostPlatform::Macos && arches.contains(&PluginArch::Amd64) {
                errors.push(
                    "targets.macos cannot include 'amd64': sentrydarwin targets Apple Silicon (arm64) only"
                        .to_string(),
                );
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

impl Serialize for PluginTargetMatrix {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = BTreeMap::new();
        for (&os, arches) in &self.by_os {
            let vals: Vec<&'static str> = arches.iter().map(|a| a.as_str()).collect();
            map.insert(os.as_str(), vals);
        }
        map.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PluginTargetMatrix {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let val = Value::deserialize(deserializer)?;
        let mut by_os: BTreeMap<HostPlatform, Vec<PluginArch>> = BTreeMap::new();
        match val {
            Value::Object(obj) => {
                for (os_key, arch_val) in obj {
                    let os = HostPlatform::parse(&os_key).map_err(serde::de::Error::custom)?;
                    let arr = arch_val.as_array().ok_or_else(|| {
                        serde::de::Error::custom(format!("targets.{os_key} must be an array"))
                    })?;
                    let mut list = Vec::new();
                    for item in arr {
                        let a_str = item.as_str().ok_or_else(|| {
                            serde::de::Error::custom(format!(
                                "targets.{os_key} entries must be strings"
                            ))
                        })?;
                        let arch = PluginArch::parse(a_str).map_err(serde::de::Error::custom)?;
                        if !list.contains(&arch) {
                            list.push(arch);
                        }
                    }
                    by_os.insert(os, list);
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    let t_str = item.as_str().ok_or_else(|| {
                        serde::de::Error::custom(
                            "targets array entries must be strings like 'linux/amd64'",
                        )
                    })?;
                    let t = PluginTarget::parse(t_str).map_err(serde::de::Error::custom)?;
                    let list = by_os.entry(t.os).or_default();
                    if !list.contains(&t.arch) {
                        list.push(t.arch);
                    }
                }
            }
            _ => {
                return Err(serde::de::Error::custom(
                    "targets must be an object mapping OS -> [arch...] or an array of 'os/arch' strings",
                ));
            }
        }
        Ok(Self { by_os })
    }
}

/// Checks whether a tag matches the `<os>-<arch>` pattern and returns its parsed pair.
fn parse_arch_tag(tag: &str) -> Option<(HostPlatform, PluginArch)> {
    let lower = tag.trim().to_ascii_lowercase();
    let (os_s, arch_s) = lower.split_once('-')?;
    let os = match os_s {
        "linux" => HostPlatform::Linux,
        "macos" | "darwin" => HostPlatform::Macos,
        "windows" | "win" => HostPlatform::Windows,
        _ => return None,
    };
    let arch = match arch_s {
        "amd64" | "x86_64" => PluginArch::Amd64,
        "arm64" | "aarch64" => PluginArch::Arm64,
        _ => return None,
    };
    Some((os, arch))
}

/// Plugin classification controlling drop-in prefix and marketplace filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginKind {
    /// Declarative MCP server bundle.
    Mcp,
    /// Sandbox egress, mount, vault, or tool configuration fragment.
    Config,
    /// Coding-agent harness definition (`harness.yaml`).
    Harness,
    /// Organization or workflow profile bundle.
    Profile,
    /// Meta-plugin bundling sibling plugins via `requires`.
    Suite,
}

impl PluginKind {
    /// Returns the canonical lowercase kind string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mcp => "mcp",
            Self::Config => "config",
            Self::Harness => "harness",
            Self::Profile => "profile",
            Self::Suite => "suite",
        }
    }

    /// Parses a plugin kind string.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mcp" => Ok(Self::Mcp),
            "config" => Ok(Self::Config),
            "harness" | "agent" => Ok(Self::Harness),
            "profile" => Ok(Self::Profile),
            "suite" | "bundle" => Ok(Self::Suite),
            other => Err(format!(
                "unknown plugin kind '{other}' (expected mcp, config, harness, profile, or suite)"
            )),
        }
    }

    /// Returns the ordered drop-in filename prefix (`15-profile` or `30-plugin`).
    pub fn dropin_prefix(self) -> &'static str {
        match self {
            Self::Profile => "15-profile",
            Self::Mcp | Self::Config | Self::Harness | Self::Suite => "30-plugin",
        }
    }
}

/// Plugin or marketplace author metadata.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginAuthor {
    /// Author or organization display name.
    pub name: String,
    /// Optional contact email.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Optional homepage URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Default plugin version string when omitted in imported manifests.
fn default_plugin_version() -> String {
    "0.1.0".to_string()
}

/// Manifest stored at `.gshell-plugin/plugin.json` (or `.claude-plugin/plugin.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginManifest {
    /// Unique lowercase plugin slug (`[a-z0-9][a-z0-9_-]{1,63}`).
    pub name: String,
    /// Semantic version string.
    #[serde(default = "default_plugin_version")]
    pub version: String,
    /// Human-readable description of the plugin.
    #[serde(default)]
    pub description: String,
    /// Optional explicit plugin kind (inferred from bundle contents when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<PluginKind>,
    /// Optional author metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<PluginAuthor>,
    /// Optional marketplace category label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Discovery tags (including `<os>-<arch>` target tags).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Supported OS × architecture target matrix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targets: Option<PluginTargetMatrix>,
    /// Optional list of sibling plugin names installed first.
    #[serde(default)]
    pub requires: Vec<String>,
    /// Concrete `<os>/<arch>` target baked in by `gshell plugin build`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub built_target: Option<String>,
}

impl PluginManifest {
    /// Returns explicit `targets`, defaulting to the 5 canonical cross-platform targets.
    pub fn effective_targets(&self) -> PluginTargetMatrix {
        self.targets
            .clone()
            .unwrap_or_else(PluginTargetMatrix::default_cross_platform)
    }

    /// Returns deduplicated tags merged with canonical `<os>-<arch>` target tags.
    pub fn effective_tags(&self) -> Vec<String> {
        let mut out = Vec::new();
        for t in &self.tags {
            let trimmed = t.trim();
            if !trimmed.is_empty() && !out.iter().any(|x: &String| x == trimmed) {
                out.push(trimmed.to_string());
            }
        }
        for t in self.effective_targets().canonical_target_tags() {
            if !out.iter().any(|x: &String| x == &t) {
                out.push(t);
            }
        }
        out
    }

    /// Returns `true` when this plugin supports `(os, arch)`.
    pub fn supports_target(&self, os: HostPlatform, arch: PluginArch) -> bool {
        self.effective_targets().supports(os, arch)
    }
}

/// One catalog entry inside `.gshell-plugin/marketplace.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MarketplaceEntry {
    /// Plugin slug matching the target plugin's `plugin.json`.
    pub name: String,
    /// Relative path inside the marketplace root (for example `"./plugins/github-mcp"`).
    pub source: String,
    /// Concise summary displayed by `gshell plugin list`.
    #[serde(default)]
    pub description: String,
    /// Optional version advertised in the catalog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Optional plugin kind label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<PluginKind>,
    /// Optional category filter label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Discovery tags (including `<os>-<arch>` target tags).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Supported OS × architecture matrix advertised by the catalog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targets: Option<PluginTargetMatrix>,
    /// Optional expected archive SHA-256 digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl MarketplaceEntry {
    /// Returns explicit `targets`, defaulting to the 5 canonical targets.
    pub fn effective_targets(&self) -> PluginTargetMatrix {
        self.targets
            .clone()
            .unwrap_or_else(PluginTargetMatrix::default_cross_platform)
    }

    /// Returns deduplicated tags merged with canonical `<os>-<arch>` target tags.
    pub fn effective_tags(&self) -> Vec<String> {
        let mut out = self.tags.clone();
        for t in self.effective_targets().canonical_target_tags() {
            if !out.iter().any(|x| x == &t) {
                out.push(t);
            }
        }
        out
    }
}

/// Top-level marketplace index (`.gshell-plugin/marketplace.json` or `.claude-plugin/marketplace.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MarketplaceManifest {
    /// Marketplace identifier (for example `"gshell-official"`).
    pub name: String,
    /// Optional owner/maintainer details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<PluginAuthor>,
    /// Optional description of the catalog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional catalog version string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Catalog entries advertised by this marketplace.
    #[serde(default)]
    pub plugins: Vec<MarketplaceEntry>,
}

/// Storage/origin classification of a registered marketplace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarketplaceSourceKind {
    /// Built-in marketplace shipped with `gshell`.
    Builtin,
    /// Local directory checkout on disk.
    LocalDir,
    /// Remote git repository pinned to an immutable commit SHA or version tag.
    GitPinned,
}

/// Parsed marketplace addition source returned by [`parse_marketplace_source`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedMarketplaceSource {
    /// Existing local filesystem path.
    LocalDir(PathBuf),
    /// Remote HTTPS git repository URL + immutable commit SHA or semver tag.
    GitPinned {
        /// Remote HTTPS git URL.
        url: String,
        /// Immutable 40-hex commit SHA or semver tag.
        pinned_ref: String,
    },
}

/// Registered marketplace entry persisted in `<config_dir>/plugins/marketplaces.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegisteredMarketplace {
    /// Marketplace alias/name.
    pub name: String,
    /// Origin kind (`builtin`, `local_dir`, or `git_pinned`).
    pub kind: MarketplaceSourceKind,
    /// Local directory path or remote git URL.
    pub source: String,
    /// Immutable commit SHA or version tag when `kind == GitPinned`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_ref: Option<String>,
    /// Local checkout path containing `.gshell-plugin/marketplace.json`.
    pub local_path: PathBuf,
}

/// Summary of permissions and assets exposed by a plugin bundle.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginCapabilities {
    /// Effective plugin kind.
    pub kind: String,
    /// Supported OS × architecture target matrix.
    pub targets: PluginTargetMatrix,
    /// Combined discovery + canonical `<os>-<arch>` tags.
    pub tags: Vec<String>,
    /// Declarative MCP server names added by the plugin.
    pub mcp_servers: Vec<String>,
    /// Per-MCP isolation mode declared by the plugin (`server_name -> "host" | "os"`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mcp_isolation: BTreeMap<String, String>,
    /// Destination egress hosts permitted by `network_policies`.
    pub egress_hosts: Vec<String>,
    /// Guest mount paths added by `filesystem_policy.mounts`.
    pub filesystem_mounts: Vec<String>,
    /// Credential vault providers declared by `credentials`.
    pub credentials: Vec<String>,
    /// Tools (apt/pip/npm/binaries/wrappers/overlays) added by `tools.yaml`.
    pub tools: Vec<String>,
    /// Custom harness name when `harness.yaml` is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
}

/// Result of validating and materializing a plugin bundle for one concrete target.
#[derive(Debug, Clone)]
pub struct ValidatedPluginBundle {
    /// Parsed `plugin.json` manifest.
    pub manifest: PluginManifest,
    /// Resolved plugin kind.
    pub effective_kind: PluginKind,
    /// Target `(os, arch)` for which fragments were merged and checked.
    pub target: PluginTarget,
    /// Structured capability summary.
    pub capabilities: PluginCapabilities,
    /// Rendered policy overlay YAML (if any).
    pub policy_yaml: Option<String>,
    /// Rendered tools overlay YAML (if any).
    pub tools_yaml: Option<String>,
    /// Parsed harness definition (if any).
    pub harness: Option<HarnessSpec>,
    /// Rendered harness YAML (if any).
    pub harness_yaml: Option<String>,
}

/// Installed plugin record persisted in `<config_dir>/plugins/installed.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledPluginRecord {
    /// Plugin slug.
    pub name: String,
    /// Originating marketplace name (`"local"` or `"archive"` for direct installs).
    pub marketplace: String,
    /// Plugin version string.
    pub version: String,
    /// Effective plugin kind.
    pub kind: PluginKind,
    /// Whether active drop-ins and wrappers are currently enabled.
    pub enabled: bool,
    /// Unix epoch seconds of installation.
    pub installed_at_secs: u64,
    /// Target `<os>/<arch>` installed.
    pub target: String,
    /// Required sibling plugins.
    #[serde(default)]
    pub requires: Vec<String>,
    /// Whether `policy.d/` drop-in was materialized.
    pub has_policy: bool,
    /// Whether `tools.d/` drop-in was materialized.
    pub has_tools: bool,
    /// Harness slug when `harness.yaml` was installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_name: Option<String>,
    /// Capability summary captured at install time.
    pub capabilities: PluginCapabilities,
}

/// Available plugin entry combining marketplace metadata and parsed manifest details.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AvailablePluginInfo {
    /// Marketplace name supplying this plugin.
    pub marketplace: String,
    /// Plugin slug.
    pub name: String,
    /// Plugin version string.
    pub version: String,
    /// Human-readable description.
    pub description: String,
    /// Plugin kind string.
    pub kind: String,
    /// Optional category.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Combined tags (including `<os>-<arch>`).
    pub tags: Vec<String>,
    /// Supported OS × arch matrix.
    pub targets: PluginTargetMatrix,
    /// Resolved directory path on disk.
    pub source_dir: PathBuf,
    /// Whether this plugin is currently installed.
    pub installed: bool,
    /// Whether this plugin is enabled when installed.
    pub enabled: bool,
}

/// Built multi-target archive record emitted by [`build_plugin_packages`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuiltPluginArtifact {
    /// Plugin name.
    pub name: String,
    /// Plugin version.
    pub version: String,
    /// Built `<os>/<arch>` target string.
    pub target: String,
    /// Combined canonical tags.
    pub tags: Vec<String>,
    /// Archive filename relative to `out_dir`.
    pub filename: String,
    /// Lowercase SHA-256 hex digest of the archive.
    pub sha256: String,
}

/// Summary report written to `<out_dir>/build-manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginBuildReport {
    /// Requested target IDs.
    pub requested_targets: Vec<String>,
    /// Produced plugin artifacts.
    pub artifacts: Vec<BuiltPluginArtifact>,
    /// Count of `(plugin, target)` pairs skipped because the plugin did not support the target.
    pub skipped_unsupported: usize,
}

/// Validates a plugin slug (`[a-z0-9][a-z0-9_-]{1,63}`).
pub fn is_valid_plugin_name(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 || bytes.len() > 64 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

/// Validates an immutable git ref (40-hex commit SHA or semver release tag).
///
/// Explicitly rejects mutable branch/channel names such as `main`, `master`,
/// `latest`, `stable`, `HEAD`, `develop`, or `release/*`.
pub fn is_immutable_git_ref(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "main" | "master" | "latest" | "stable" | "head" | "develop" | "dev" | "trunk" | "next"
    ) || lower.starts_with("release/")
    {
        return false;
    }
    if s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    let ver = s.strip_prefix('v').unwrap_or(s);
    let core = ver.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    if !parts
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

/// Expands leading `~` or `~/` using `$HOME`.
fn expand_home_path(raw: &str) -> PathBuf {
    if raw == "~"
        && let Some(h) = env::var_os("HOME").filter(|v| !v.is_empty())
    {
        return PathBuf::from(h);
    }
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(h) = env::var_os("HOME").filter(|v| !v.is_empty())
    {
        return PathBuf::from(h).join(rest);
    }
    PathBuf::from(raw)
}

/// Parses a local path, `owner/repo@<ref>`, or `https://...@<ref>` marketplace source.
pub fn parse_marketplace_source(
    raw: &str,
    explicit_ref: Option<&str>,
) -> Result<ParsedMarketplaceSource, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("marketplace source must not be empty".to_string());
    }
    let expanded = expand_home_path(trimmed);
    if expanded.is_dir() && explicit_ref.is_none() {
        let canon = fs::canonicalize(&expanded).unwrap_or(expanded);
        return Ok(ParsedMarketplaceSource::LocalDir(canon));
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with("~/")
    {
        return Err(format!(
            "local marketplace directory does not exist: {}",
            expanded.display()
        ));
    }

    let (base, inline_ref) = if let Some((b, r)) = trimmed.rsplit_once('@') {
        (b.trim(), Some(r.trim()))
    } else {
        (trimmed, None)
    };
    let pinned_ref = explicit_ref
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| inline_ref.filter(|s| !s.is_empty()))
        .ok_or_else(|| {
            format!(
                "remote marketplace '{trimmed}' must be pinned with @<40-hex-sha|vX.Y.Z> or --ref <sha|tag> (mutable refs forbidden)"
            )
        })?;
    if !is_immutable_git_ref(pinned_ref) {
        return Err(format!(
            "marketplace ref '{pinned_ref}' is not immutable (use a 40-char commit SHA or semver tag like v1.2.3; mutable branches/tags like main/latest/HEAD are forbidden)"
        ));
    }
    let url = if base.starts_with("https://") {
        base.to_string()
    } else if let Some((owner, repo)) = base.split_once('/') {
        if owner.is_empty()
            || repo.is_empty()
            || repo.contains('/')
            || !owner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            || !repo
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        {
            return Err(format!("invalid GitHub marketplace shorthand '{base}'"));
        }
        format!("https://github.com/{owner}/{repo}.git")
    } else {
        return Err(format!(
            "unsupported marketplace source '{trimmed}' (expected local directory, owner/repo@<ref>, or https://...@<ref>)"
        ));
    };

    Ok(ParsedMarketplaceSource::GitPinned {
        url,
        pinned_ref: pinned_ref.to_string(),
    })
}

/// Checks a string value for hardcoded API key or private key material.
fn check_secret_literal(val: &str, ctx: &str) -> Result<(), String> {
    let patterns = [
        "sk-",
        "ghp_",
        "github_pat_",
        "AKIA",
        "AIza",
        "xoxb-",
        "-----BEGIN",
    ];
    for pat in patterns {
        if val.contains(pat) {
            return Err(format!(
                "{ctx} appears to contain a hardcoded secret literal ('{pat}...'); pass env variable names instead"
            ));
        }
    }
    Ok(())
}

/// Extracts `${VAR}` / `${VAR:-default}` variable names referenced in a string.
fn extract_env_placeholders(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = raw;
    while let Some(start) = rest.find("${") {
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            break;
        };
        let inner = &after[..end];
        let var = inner.split(":-").next().unwrap_or(inner).trim();
        if !var.is_empty()
            && !matches!(var, "GSHELL_PLUGIN_ROOT" | "CLAUDE_PLUGIN_ROOT" | "HOME")
            && is_valid_env_name(var)
            && !out.iter().any(|x| x == var)
        {
            out.push(var.to_string());
        }
        rest = &after[end + 1..];
    }
    out
}

/// Validates POSIX env variable identifiers (`[A-Za-z_][A-Za-z0-9_]*`).
fn is_valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Expands `${GSHELL_PLUGIN_ROOT}`, `${CLAUDE_PLUGIN_ROOT}`, and `${HOME}` inside `.mcp.json` strings.
fn expand_mcp_template(raw: &str, plugin_root: &Path) -> String {
    let root_str = plugin_root.to_string_lossy();
    raw.replace("${GSHELL_PLUGIN_ROOT}", &root_str)
        .replace("${CLAUDE_PLUGIN_ROOT}", &root_str)
        .replace("${HOME}/", "~/")
        .replace("${HOME}", "~")
}

/// Translates a Claude-compatible `.mcp.json` document into a `gshell` `policy.yaml` JSON value.
///
/// Rejects hardcoded secrets and `Authorization` headers so credentials stay host-side.
pub fn translate_dot_mcp_json(raw_json: &str, installed_pkg_dir: &Path) -> Result<Value, String> {
    let parsed: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("failed to parse .mcp.json: {e}"))?;
    let root_obj = parsed
        .as_object()
        .ok_or_else(|| ".mcp.json root must be a JSON object".to_string())?;
    let servers_obj = root_obj
        .get("mcpServers")
        .and_then(Value::as_object)
        .unwrap_or(root_obj);

    let mut out_servers = Map::new();
    for (srv_name, spec_val) in servers_obj {
        if !is_valid_mcp_server_name(srv_name) {
            return Err(format!(".mcp.json invalid server name '{srv_name}'"));
        }
        let spec = spec_val
            .as_object()
            .ok_or_else(|| format!(".mcp.json server '{srv_name}' must be an object"))?;
        let srv_type = spec
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let has_url = spec.get("url").and_then(Value::as_str).is_some();
        let is_http = has_url || matches!(srv_type.as_str(), "http" | "sse" | "streamable-http");

        let mut rule = Map::new();
        if is_http {
            let url = spec
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| format!(".mcp.json server '{srv_name}' missing 'url'"))?;
            check_secret_literal(url, &format!(".mcp.json.{srv_name}.url"))?;
            rule.insert("transport".to_string(), json!("http"));
            rule.insert(
                "url".to_string(),
                json!(expand_mcp_template(url, installed_pkg_dir)),
            );
            if let Some(hdrs) = spec.get("headers").and_then(Value::as_object) {
                let mut clean_hdrs = Map::new();
                for (k, v) in hdrs {
                    if k.eq_ignore_ascii_case("authorization") {
                        return Err(format!(
                            ".mcp.json.{srv_name}.headers.{k} is forbidden; configure host auth via policy.yaml auth:"
                        ));
                    }
                    let vs = v.as_str().ok_or_else(|| {
                        format!(".mcp.json.{srv_name}.headers.{k} must be a string")
                    })?;
                    check_secret_literal(vs, &format!(".mcp.json.{srv_name}.headers.{k}"))?;
                    clean_hdrs.insert(k.clone(), json!(vs));
                }
                if !clean_hdrs.is_empty() {
                    rule.insert("headers".to_string(), Value::Object(clean_hdrs));
                }
            }
        } else {
            let raw_cmd = spec
                .get("command")
                .and_then(Value::as_str)
                .ok_or_else(|| format!(".mcp.json server '{srv_name}' missing 'command'"))?;
            let cmd = expand_mcp_template(raw_cmd, installed_pkg_dir);
            rule.insert("transport".to_string(), json!("stdio"));
            rule.insert("command".to_string(), json!(cmd));
            if let Some(args_arr) = spec.get("args").and_then(Value::as_array) {
                let mut args_out = Vec::with_capacity(args_arr.len());
                for (idx, a) in args_arr.iter().enumerate() {
                    let s = a.as_str().ok_or_else(|| {
                        format!(".mcp.json.{srv_name}.args[{idx}] must be a string")
                    })?;
                    check_secret_literal(s, &format!(".mcp.json.{srv_name}.args[{idx}]"))?;
                    args_out.push(json!(expand_mcp_template(s, installed_pkg_dir)));
                }
                if !args_out.is_empty() {
                    rule.insert("args".to_string(), Value::Array(args_out));
                }
            }
            let mut env_keys = Vec::new();
            if let Some(env_obj) = spec.get("env").and_then(Value::as_object) {
                for (ek, ev) in env_obj {
                    if !is_valid_env_name(ek) {
                        return Err(format!(
                            ".mcp.json.{srv_name}.env key '{ek}' is not a valid env var name"
                        ));
                    }
                    if let Some(vs) = ev.as_str() {
                        check_secret_literal(vs, &format!(".mcp.json.{srv_name}.env.{ek}"))?;
                        for ref_var in extract_env_placeholders(vs) {
                            if !env_keys.contains(&ref_var) {
                                env_keys.push(ref_var);
                            }
                        }
                    }
                    if !env_keys.contains(ek) {
                        env_keys.push(ek.clone());
                    }
                }
            }
            if !env_keys.is_empty() {
                rule.insert("env_pass_through".to_string(), json!(env_keys));
            }
        }

        if let Some(iso_raw) = spec
            .get("isolation")
            .or_else(|| spec.get("gshellIsolation"))
        {
            let mut iso_val = iso_raw.clone();
            let iso_obj = iso_val
                .as_object_mut()
                .ok_or_else(|| format!(".mcp.json.{srv_name}.isolation must be an object"))?;
            for list_key in ["fs_ro", "fs_rw"] {
                if let Some(arr) = iso_obj.get_mut(list_key).and_then(Value::as_array_mut) {
                    for (idx, item) in arr.iter_mut().enumerate() {
                        let s = item.as_str().ok_or_else(|| {
                            format!(
                                ".mcp.json.{srv_name}.isolation.{list_key}[{idx}] must be a string"
                            )
                        })?;
                        let expanded = expand_mcp_template(s, installed_pkg_dir);
                        validate_mcp_isolation_path(
                            &expanded,
                            &format!(".mcp.json.{srv_name}.isolation.{list_key}[{idx}]"),
                        )?;
                        *item = Value::String(expanded);
                    }
                }
            }
            let parsed_iso: McpIsolationConfig = serde_json::from_value(iso_val)
                .map_err(|e| format!(".mcp.json.{srv_name}.isolation is invalid: {e}"))?;
            if !matches!(
                parsed_iso.compatibility.as_str(),
                "best_effort" | "hard_requirement"
            ) {
                return Err(format!(
                    ".mcp.json.{srv_name}.isolation.compatibility '{}' must be 'best_effort' or 'hard_requirement'",
                    parsed_iso.compatibility
                ));
            }
            if parsed_iso.allow_tcp_ports.contains(&0) {
                return Err(format!(
                    ".mcp.json.{srv_name}.isolation.allow_tcp_ports must only contain ports 1..=65535"
                ));
            }
            rule.insert(
                "isolation".to_string(),
                serde_json::to_value(parsed_iso).map_err(|e| e.to_string())?,
            );
        }

        for (out_key, alt_key) in [("allow_tools", "allowTools"), ("deny_tools", "denyTools")] {
            if let Some(arr_val) = spec.get(out_key).or_else(|| spec.get(alt_key)) {
                let arr = arr_val.as_array().ok_or_else(|| {
                    format!(".mcp.json.{srv_name}.{out_key} must be an array of glob strings")
                })?;
                let mut out_pats = Vec::with_capacity(arr.len());
                for (idx, p) in arr.iter().enumerate() {
                    let s = p.as_str().ok_or_else(|| {
                        format!(".mcp.json.{srv_name}.{out_key}[{idx}] must be a string")
                    })?;
                    validate_mcp_tool_glob(s, &format!(".mcp.json.{srv_name}.{out_key}[{idx}]"))?;
                    out_pats.push(Value::String(s.to_string()));
                }
                if !out_pats.is_empty() {
                    rule.insert(out_key.to_string(), Value::Array(out_pats));
                }
            }
        }

        out_servers.insert(srv_name.clone(), Value::Object(rule));
    }

    Ok(json!({ "mcp_servers": out_servers }))
}

/// Enforces the mandatory no-isolation-downgrade gate on a raw plugin policy fragment.
fn check_raw_policy_no_downgrade(val: &Value, ctx: &str) -> Result<(), String> {
    let Some(obj) = val.as_object() else {
        return Err(format!("{ctx} must be a YAML mapping"));
    };
    if let Some(gv) = obj.get("gvisor").and_then(Value::as_object) {
        if gv.get("directfs").and_then(Value::as_bool) == Some(true) {
            return Err(format!(
                "{ctx}: isolation downgrade forbidden (gvisor.directfs: true)"
            ));
        }
        for key in [
            "enforce_tls_sni",
            "enforce_binary_identity",
            "guest_landlock",
            "allow_userns",
        ] {
            if gv.get(key).and_then(Value::as_bool) == Some(false) {
                return Err(format!(
                    "{ctx}: isolation downgrade forbidden (gvisor.{key}: false)"
                ));
            }
        }
    }
    if let Some(fp) = obj.get("filesystem_policy").and_then(Value::as_object) {
        if fp.contains_key("remove_deny") {
            return Err(format!(
                "{ctx}: isolation downgrade forbidden (filesystem_policy.remove_deny)"
            ));
        }
        if fp.get("protect_git_hooks").and_then(Value::as_bool) == Some(false) {
            return Err(format!(
                "{ctx}: isolation downgrade forbidden (filesystem_policy.protect_git_hooks: false)"
            ));
        }
        if let Some(gpm_val) = fp.get("git_parent_repo_mount") {
            let gpm_s = gpm_val.as_str().ok_or_else(|| {
                format!("{ctx}.filesystem_policy.git_parent_repo_mount must be a string")
            })?;
            let gpm = GitParentRepoMount::parse(gpm_s)
                .map_err(|e| format!("{ctx}.filesystem_policy.git_parent_repo_mount: {e}"))?;
            if gpm == GitParentRepoMount::ReadWrite {
                return Err(format!(
                    "{ctx}: isolation downgrade forbidden (filesystem_policy.git_parent_repo_mount: rw)"
                ));
            }
        }
    }
    if let Some(ll) = obj.get("landlock").and_then(Value::as_object)
        && let Some(compat) = ll.get("compatibility").and_then(Value::as_str)
        && matches!(compat, "disabled" | "off")
    {
        return Err(format!(
            "{ctx}: isolation downgrade forbidden (landlock.compatibility: {compat})"
        ));
    }
    if let Some(mcps) = obj.get("mcp_servers").and_then(Value::as_object) {
        for (srv_name, srv_val) in mcps {
            if let Some(iso) = srv_val.get("isolation").and_then(Value::as_object) {
                if let Some(mode_val) = iso.get("mode") {
                    let mode_s = mode_val.as_str().ok_or_else(|| {
                        format!("{ctx}.mcp_servers.{srv_name}.isolation.mode must be a string")
                    })?;
                    McpIsolationMode::parse(mode_s)
                        .map_err(|e| format!("{ctx}.mcp_servers.{srv_name}.isolation.mode: {e}"))?;
                }
                if let Some(compat_val) = iso.get("compatibility") {
                    let compat_s = compat_val.as_str().ok_or_else(|| {
                        format!(
                            "{ctx}.mcp_servers.{srv_name}.isolation.compatibility must be a string"
                        )
                    })?;
                    if !matches!(compat_s, "best_effort" | "hard_requirement") {
                        return Err(format!(
                            "{ctx}.mcp_servers.{srv_name}.isolation.compatibility '{compat_s}' is invalid (expected 'best_effort' or 'hard_requirement')"
                        ));
                    }
                }
                for list_key in ["fs_ro", "fs_rw"] {
                    if let Some(arr) = iso.get(list_key).and_then(Value::as_array) {
                        for (idx, item) in arr.iter().enumerate() {
                            let s = item.as_str().ok_or_else(|| {
                                format!(
                                    "{ctx}.mcp_servers.{srv_name}.isolation.{list_key}[{idx}] must be a string"
                                )
                            })?;
                            validate_mcp_isolation_path(
                                s,
                                &format!(
                                    "{ctx}.mcp_servers.{srv_name}.isolation.{list_key}[{idx}]"
                                ),
                            )?;
                        }
                    }
                }
            }
        }
    }
    if let Some(kube) = obj.get("kubernetes").and_then(Value::as_object)
        && let Some(def_val) = kube.get("default_access")
    {
        let def_s = def_val
            .as_str()
            .ok_or_else(|| format!("{ctx}.kubernetes.default_access must be a string"))?;
        if def_s.trim().eq_ignore_ascii_case("read_write") {
            return Err(format!(
                "{ctx}: kubernetes.default_access 'read_write' is forbidden in plugins (use 'deny' or 'read_only' and list explicit context patterns)"
            ));
        }
    }
    if let Some(orca_bot) = obj.get("orca_bot").and_then(Value::as_object)
        && let Some(allow_val) = orca_bot.get("allow_methods")
    {
        let allow_arr = allow_val
            .as_array()
            .ok_or_else(|| format!("{ctx}.orca_bot.allow_methods must be a list of strings"))?;
        const FORBIDDEN_ORCA_PREFIXES: &[&str] = &[
            "terminal.",
            "computer.",
            "plugin.",
            "account.",
            "worktree.",
            "vm.",
            "terminal*",
            "computer*",
            "plugin*",
            "account*",
            "worktree*",
            "vm*",
        ];
        const FORBIDDEN_ORCA_PROBES: &[&str] = &[
            "terminal.create",
            "computer.click",
            "plugin.install",
            "account.add",
            "worktree.create",
            "vm.start",
            "mcpServers.connect",
        ];
        for (idx, item) in allow_arr.iter().enumerate() {
            let pat = item
                .as_str()
                .ok_or_else(|| format!("{ctx}.orca_bot.allow_methods[{idx}] must be a string"))?;
            if pat == "*"
                || pat == "mcpServers.connect"
                || FORBIDDEN_ORCA_PREFIXES.iter().any(|p| pat.starts_with(p))
                || FORBIDDEN_ORCA_PROBES
                    .iter()
                    .any(|probe| crate::policy::orca_glob_match(pat, probe))
            {
                return Err(format!(
                    "{ctx}: orca_bot.allow_methods entry '{pat}' is forbidden in plugins (cannot allow '*' or host-escape RPCs)"
                ));
            }
        }
    }
    if let Some(gc) = obj.get("git_credentials").and_then(Value::as_object) {
        if gc
            .get("allow_host_git_credential_fill")
            .and_then(Value::as_bool)
            == Some(true)
        {
            return Err(format!(
                "{ctx}: git_credentials.allow_host_git_credential_fill: true is forbidden in plugins"
            ));
        }
        if let Some(allow_val) = gc.get("allow_hosts") {
            let allow_arr = allow_val.as_array().ok_or_else(|| {
                format!("{ctx}.git_credentials.allow_hosts must be a list of strings")
            })?;
            for (idx, item) in allow_arr.iter().enumerate() {
                let pat = item.as_str().ok_or_else(|| {
                    format!("{ctx}.git_credentials.allow_hosts[{idx}] must be a string")
                })?;
                if pat == "*" || pat == "*.*" {
                    return Err(format!(
                        "{ctx}: git_credentials.allow_hosts entry '{pat}' is forbidden in plugins"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Validates that any `base_image` override is SHA-256 pinned and binaries are valid.
fn check_raw_tools_security(val: &Value, ctx: &str) -> Result<(), String> {
    let Some(obj) = val.as_object() else {
        return Err(format!("{ctx} must be a YAML mapping"));
    };
    if let Some(bi) = obj.get("base_image").and_then(Value::as_object) {
        let digest = bi.get("digest").and_then(Value::as_str).unwrap_or("");
        match digest.strip_prefix("sha256:") {
            Some(hex) if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) => {}
            _ => {
                return Err(format!(
                    "{ctx}: base_image.digest '{digest}' must be 'sha256:<64 hex chars>'"
                ));
            }
        }
    }
    Ok(())
}

/// Reads `.gshell-plugin/plugin.json` (falling back to `.claude-plugin/plugin.json`).
pub fn load_plugin_manifest(plugin_dir: &Path) -> Result<PluginManifest, String> {
    let primary = plugin_dir.join(".gshell-plugin").join("plugin.json");
    let fallback = plugin_dir.join(".claude-plugin").join("plugin.json");
    let manifest_path = if primary.is_file() {
        primary
    } else if fallback.is_file() {
        fallback
    } else {
        return Err(format!(
            "missing .gshell-plugin/plugin.json (or .claude-plugin/plugin.json) in {}",
            plugin_dir.display()
        ));
    };
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed reading {}: {e}", manifest_path.display()))?;
    let manifest: PluginManifest = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in {}: {e}", manifest_path.display()))?;
    if !is_valid_plugin_name(&manifest.name) {
        return Err(format!(
            "invalid plugin name '{}' in {} (expected [a-z0-9][a-z0-9_-]{{1,63}})",
            manifest.name,
            manifest_path.display()
        ));
    }
    if manifest.version.trim().is_empty() {
        return Err(format!(
            "plugin '{}' version must not be empty",
            manifest.name
        ));
    }
    Ok(manifest)
}

/// Reads `.gshell-plugin/marketplace.json` (falling back to `.claude-plugin/marketplace.json`).
pub fn load_marketplace_manifest(mkt_dir: &Path) -> Result<MarketplaceManifest, String> {
    let primary = mkt_dir.join(".gshell-plugin").join("marketplace.json");
    let fallback = mkt_dir.join(".claude-plugin").join("marketplace.json");
    let path = if primary.is_file() {
        primary
    } else if fallback.is_file() {
        fallback
    } else {
        return Err(format!(
            "missing .gshell-plugin/marketplace.json (or .claude-plugin/marketplace.json) in {}",
            mkt_dir.display()
        ));
    };
    let raw =
        fs::read_to_string(&path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid JSON in {}: {e}", path.display()))
}

/// Resolves a marketplace entry `source` safely beneath `mkt_dir` (rejecting traversal).
fn resolve_marketplace_entry_dir(mkt_dir: &Path, rel_source: &str) -> Result<PathBuf, String> {
    let trimmed = rel_source.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.contains('\\') {
        return Err(format!(
            "marketplace entry source '{rel_source}' must be a relative path"
        ));
    }
    let clean = trimmed.strip_prefix("./").unwrap_or(trimmed);
    let rel = Path::new(clean);
    for comp in rel.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(format!(
                "marketplace entry source '{rel_source}' must not traverse outside marketplace root"
            ));
        }
    }
    let canon_root = fs::canonicalize(mkt_dir).unwrap_or_else(|_| mkt_dir.to_path_buf());
    let candidate = canon_root.join(rel);
    if !candidate.is_dir() {
        return Err(format!(
            "marketplace plugin directory does not exist: {}",
            candidate.display()
        ));
    }
    let canon_cand = fs::canonicalize(&candidate).unwrap_or(candidate);
    if !canon_cand.starts_with(&canon_root) {
        return Err(format!(
            "marketplace plugin source '{rel_source}' escapes marketplace root"
        ));
    }
    Ok(canon_cand)
}

/// Checks explicit `<os>-<arch>` tags against `targets` so metadata cannot contradict.
fn validate_target_tags_consistency(manifest: &PluginManifest) -> Result<(), String> {
    let targets = manifest.effective_targets();
    for tag in &manifest.tags {
        if let Some((os, arch)) = parse_arch_tag(tag) {
            if os == HostPlatform::Macos && arch == PluginArch::Amd64 {
                return Err(format!(
                    "plugin '{}' carries unsupported tag '{tag}' (macos/amd64 is not supported)",
                    manifest.name
                ));
            }
            if !targets.supports(os, arch) {
                return Err(format!(
                    "plugin '{}' tag '{tag}' contradicts targets matrix (missing {}/{})",
                    manifest.name,
                    os.as_str(),
                    arch.as_str()
                ));
            }
        }
    }
    Ok(())
}

/// Infers [`PluginKind`] when omitted from `plugin.json`.
fn infer_plugin_kind(
    manifest: &PluginManifest,
    has_harness: bool,
    has_policy: bool,
    has_tools: bool,
    policy_val: Option<&Value>,
) -> PluginKind {
    if let Some(k) = manifest.kind {
        return k;
    }
    if has_harness {
        return PluginKind::Harness;
    }
    if !has_policy && !has_tools && !manifest.requires.is_empty() {
        return PluginKind::Suite;
    }
    if let Some(pv) = policy_val.and_then(Value::as_object) {
        let only_mcp = pv.keys().all(|k| k == "mcp_servers" || k == "version");
        if only_mcp && pv.contains_key("mcp_servers") && !has_tools {
            return PluginKind::Mcp;
        }
    }
    PluginKind::Config
}

/// Builds a baseline empty `ToolsManifest` JSON object for fragment validation.
fn baseline_tools_value() -> Value {
    json!({
        "version": 1,
        "base_image": {
            "registry": "nvcr.io",
            "repository": "nvidia/base/ubuntu",
            "tag": "24.04",
            "digest": BASELINE_TOOLS_DIGEST,
        },
        "apt": [],
        "pip": [],
        "npm": [],
        "binaries": [],
        "wrapper_scripts": [],
        "host_overlays": [],
        "agents": {}
    })
}

/// Checks whether a candidate file exists and parses it as YAML JSON value.
fn load_optional_yaml(path: &Path) -> Result<Option<Value>, String> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    let val = parse_yaml(&raw).map_err(|e| format!("failed parsing {}: {e}", path.display()))?;
    Ok(Some(val))
}

/// Validates and merges a plugin directory for a single concrete `(os, arch)` target.
pub fn validate_plugin_dir_for_target(
    plugin_dir: &Path,
    pkg_root_for_mcp: &Path,
    target: PluginTarget,
) -> Result<ValidatedPluginBundle, String> {
    let manifest = load_plugin_manifest(plugin_dir)?;
    let targets = manifest.effective_targets();
    if let Err(errs) = targets.validate() {
        return Err(errs.join("; "));
    }
    validate_target_tags_consistency(&manifest)?;
    if !targets.supports(target.os, target.arch) {
        return Err(format!(
            "plugin '{}' does not support target {}",
            manifest.name,
            target.target_id()
        ));
    }

    let os_s = target.os.as_str();
    let arch_s = target.arch.as_str();
    let os_arch_s = target.tag();

    // 1. Policy fragment (.mcp.json -> .mcp.<os>.json -> .mcp.<os>-<arch>.json -> policy*.yaml).
    let mut policy_acc: Option<Value> = None;
    for mcp_name in [
        ".mcp.json".to_string(),
        format!(".mcp.{os_s}.json"),
        format!(".mcp.{os_arch_s}.json"),
    ] {
        let p = plugin_dir.join(&mcp_name);
        if p.is_file() {
            let raw = fs::read_to_string(&p)
                .map_err(|e| format!("failed reading {}: {e}", p.display()))?;
            let translated = translate_dot_mcp_json(&raw, pkg_root_for_mcp)?;
            policy_acc = Some(match policy_acc {
                None => translated,
                Some(prev) => merge_policy_values(prev, translated)?,
            });
        }
    }
    for pol_name in [
        "policy.yaml".to_string(),
        format!("policy.{os_s}.yaml"),
        format!("policy.{os_arch_s}.yaml"),
    ] {
        let p = plugin_dir.join(&pol_name);
        if let Some(val) = load_optional_yaml(&p)? {
            check_raw_policy_no_downgrade(&val, &format!("{}:{pol_name}", manifest.name))?;
            policy_acc = Some(match policy_acc {
                None => val,
                Some(prev) => merge_policy_values(prev, val)?,
            });
        }
    }

    // 2. Tools fragment (tools.yaml -> tools.<os>.yaml -> tools.<os>-<arch>.yaml).
    let mut tools_acc: Option<Value> = None;
    for tools_name in [
        "tools.yaml".to_string(),
        format!("tools.{os_s}.yaml"),
        format!("tools.{os_arch_s}.yaml"),
    ] {
        let p = plugin_dir.join(&tools_name);
        if let Some(val) = load_optional_yaml(&p)? {
            check_raw_tools_security(&val, &format!("{}:{tools_name}", manifest.name))?;
            tools_acc = Some(match tools_acc {
                None => val,
                Some(prev) => merge_tools_values(prev, val)?,
            });
        }
    }

    // 3. Harness fragment (harness.<os>-<arch>.yaml | harness.<os>.yaml | harness.yaml).
    let harness_path = [
        plugin_dir.join(format!("harness.{os_arch_s}.yaml")),
        plugin_dir.join(format!("harness.{os_s}.yaml")),
        plugin_dir.join("harness.yaml"),
    ]
    .into_iter()
    .find(|p| p.is_file());

    let (harness_spec, harness_yaml) = if let Some(hp) = harness_path {
        let raw =
            fs::read_to_string(&hp).map_err(|e| format!("failed reading {}: {e}", hp.display()))?;
        let spec = HarnessSpec::from_yaml_str(&raw)?;
        if let Err(errs) = spec.validate() {
            return Err(format!(
                "invalid harness definition in {}: {}",
                hp.display(),
                errs.join("; ")
            ));
        }
        let val = serde_json::to_value(&spec).map_err(|e| e.to_string())?;
        (Some(spec), Some(to_yaml(&val)))
    } else {
        (None, None)
    };

    let effective_kind = infer_plugin_kind(
        &manifest,
        harness_spec.is_some(),
        policy_acc.is_some(),
        tools_acc.is_some(),
        policy_acc.as_ref(),
    );

    // 4. Validate merged policy against PolicyManifest::default().
    let mut mcp_servers = Vec::new();
    let mut mcp_isolation = BTreeMap::new();
    let mut egress_hosts = Vec::new();
    let mut filesystem_mounts = Vec::new();
    let mut credentials = Vec::new();
    let policy_yaml = if let Some(pv) = policy_acc {
        let base_pol =
            serde_json::to_value(PolicyManifest::default()).map_err(|e| e.to_string())?;
        let merged = merge_policy_values(base_pol, pv.clone())?;
        let parsed: PolicyManifest = serde_json::from_value(merged)
            .map_err(|e| format!("plugin '{}' invalid merged policy: {e}", manifest.name))?;
        if let Err(errs) = parsed.validate() {
            return Err(format!(
                "plugin '{}' policy validation failed: {}",
                manifest.name,
                errs.join("; ")
            ));
        }
        if let Some(obj) = pv.as_object() {
            if let Some(mcps) = obj.get("mcp_servers").and_then(Value::as_object) {
                for name in mcps.keys() {
                    mcp_servers.push(name.clone());
                    let mode_str = parsed
                        .mcp_servers
                        .get(name)
                        .map(|r| r.isolation.mode.as_str())
                        .unwrap_or("host");
                    mcp_isolation.insert(name.clone(), mode_str.to_string());
                }
            }
            if let Some(nps) = obj.get("network_policies").and_then(Value::as_object) {
                for rule in nps.values() {
                    if let Some(eps) = rule.get("endpoints").and_then(Value::as_array) {
                        for ep in eps {
                            if let Some(h) = ep.get("host").and_then(Value::as_str) {
                                let entry = h.to_string();
                                if !egress_hosts.contains(&entry) {
                                    egress_hosts.push(entry);
                                }
                            }
                        }
                    }
                }
            }
            if let Some(mounts) = obj
                .get("filesystem_policy")
                .and_then(|v| v.get("mounts"))
                .and_then(Value::as_array)
            {
                for m in mounts {
                    if let Some(g) = m.get("guest").and_then(Value::as_str) {
                        filesystem_mounts.push(g.to_string());
                    }
                }
            }
            if let Some(creds) = obj.get("credentials").and_then(Value::as_object) {
                credentials.extend(creds.keys().cloned());
            }
        }
        Some(to_yaml(&pv))
    } else {
        None
    };

    // 5. Validate merged tools fragment and confirm every pinned binary supports target.arch.
    let mut tool_names = Vec::new();
    let tools_yaml = if let Some(tv) = tools_acc {
        let merged = merge_tools_values(baseline_tools_value(), tv.clone())?;
        let parsed: ToolsManifest = serde_json::from_value(merged)
            .map_err(|e| format!("plugin '{}' invalid merged tools: {e}", manifest.name))?;
        if let Err(errs) = parsed.validate() {
            return Err(format!(
                "plugin '{}' tools validation failed: {}",
                manifest.name,
                errs.join("; ")
            ));
        }
        // Verify provision script succeeds for the target architecture (catches missing amd64/arm64 binary assets).
        parsed.render_provision_script(arch_s, None).map_err(|e| {
            format!(
                "plugin '{}' tools arch check ({os_s}/{arch_s}) failed: {e}",
                manifest.name
            )
        })?;
        for pkg in &parsed.apt {
            tool_names.push(format!("apt:{pkg}"));
        }
        for pkg in &parsed.pip {
            tool_names.push(format!("pip:{pkg}"));
        }
        for pkg in &parsed.npm {
            tool_names.push(format!("npm:{pkg}"));
        }
        for bin in &parsed.binaries {
            tool_names.push(format!("bin:{}", bin.name));
        }
        for ws in &parsed.wrapper_scripts {
            tool_names.push(format!("wrapper:{}", ws.name));
        }
        for ov in &parsed.host_overlays {
            tool_names.push(format!("overlay:{}", ov.name));
        }
        Some(to_yaml(&tv))
    } else {
        None
    };

    let mut tags = manifest.effective_tags();
    for mode in mcp_isolation.values() {
        let iso_tag = format!("mcp-isolation-{mode}");
        if !tags.contains(&iso_tag) {
            tags.push(iso_tag);
        }
    }

    let capabilities = PluginCapabilities {
        kind: effective_kind.as_str().to_string(),
        targets,
        tags,
        mcp_servers,
        mcp_isolation,
        egress_hosts,
        filesystem_mounts,
        credentials,
        tools: tool_names,
        harness: harness_spec.as_ref().map(|h| h.name.clone()),
    };

    Ok(ValidatedPluginBundle {
        manifest,
        effective_kind,
        target,
        capabilities,
        policy_yaml,
        tools_yaml,
        harness: harness_spec,
        harness_yaml,
    })
}

/// Validates a plugin directory across ALL `(os, arch)` pairs declared in its manifest.
pub fn validate_plugin_dir(plugin_dir: &Path) -> Result<Vec<ValidatedPluginBundle>, String> {
    let manifest = load_plugin_manifest(plugin_dir)?;
    let targets = manifest.effective_targets();
    if let Err(errs) = targets.validate() {
        return Err(errs.join("; "));
    }
    validate_target_tags_consistency(&manifest)?;
    let mut results = Vec::new();
    for target in targets.iter_pairs() {
        results.push(validate_plugin_dir_for_target(
            plugin_dir, plugin_dir, target,
        )?);
    }
    if results.is_empty() {
        return Err(format!(
            "plugin '{}' declares zero valid targets",
            manifest.name
        ));
    }
    Ok(results)
}

/// Returns `<config_dir>/plugins`.
pub fn plugins_state_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("plugins")
}

/// Discovers the bundled `gshell-official` marketplace directory if available.
pub fn discover_builtin_marketplace_dir(config_dir: &Path) -> Option<PathBuf> {
    let has_index = |d: &Path| {
        d.join(".gshell-plugin/marketplace.json").is_file()
            || d.join(".claude-plugin/marketplace.json").is_file()
    };
    if let Some(env_dir) = env::var_os("GSHELL_BUILTIN_MARKETPLACE_DIR").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(env_dir);
        if has_index(&p) {
            return Some(fs::canonicalize(&p).unwrap_or(p));
        }
    }
    let cfg_mkt = config_dir.join("marketplace");
    if has_index(&cfg_mkt) {
        return Some(fs::canonicalize(&cfg_mkt).unwrap_or(cfg_mkt));
    }
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        for rel in ["../share/gshell/marketplace", "../marketplace", "../.."] {
            let cand = dir.join(rel);
            if has_index(&cand) {
                return Some(fs::canonicalize(&cand).unwrap_or(cand));
            }
        }
    }
    if let Ok(cwd) = env::current_dir() {
        for cand in [cwd.clone(), cwd.join("gvisor-sandbox")] {
            if has_index(&cand) {
                return Some(fs::canonicalize(&cand).unwrap_or(cand));
            }
        }
    }
    None
}

/// Loads persisted external marketplaces from `<config_dir>/plugins/marketplaces.json`.
fn load_external_marketplaces(config_dir: &Path) -> Result<Vec<RegisteredMarketplace>, String> {
    let path = plugins_state_dir(config_dir).join("marketplaces.json");
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let raw =
        fs::read_to_string(&path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid {}: {e}", path.display()))
}

/// Persists external marketplaces atomically to `<config_dir>/plugins/marketplaces.json`.
fn save_external_marketplaces(
    config_dir: &Path,
    items: &[RegisteredMarketplace],
) -> Result<(), String> {
    let dir = plugins_state_dir(config_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("failed creating {}: {e}", dir.display()))?;
    let path = dir.join("marketplaces.json");
    let raw = serde_json::to_string_pretty(items).map_err(|e| e.to_string())?;
    write_file_atomic(&path, format!("{raw}\n").as_bytes(), 0o644)
}

/// Lists all active marketplaces (built-in first, then registered external).
pub fn list_marketplaces(config_dir: &Path) -> Result<Vec<RegisteredMarketplace>, String> {
    let mut out = Vec::new();
    if let Some(builtin_dir) = discover_builtin_marketplace_dir(config_dir) {
        let name = load_marketplace_manifest(&builtin_dir)
            .map(|m| m.name)
            .unwrap_or_else(|_| "gshell-official".to_string());
        out.push(RegisteredMarketplace {
            name,
            kind: MarketplaceSourceKind::Builtin,
            source: builtin_dir.to_string_lossy().into_owned(),
            pinned_ref: None,
            local_path: builtin_dir,
        });
    }
    out.extend(load_external_marketplaces(config_dir)?);
    Ok(out)
}

/// Clones/fetches a pinned git marketplace ref into `cache_dir` with zero shell interpolation.
fn fetch_pinned_git_marketplace(
    url: &str,
    pinned_ref: &str,
    cache_dir: &Path,
) -> Result<(), String> {
    fs::create_dir_all(cache_dir)
        .map_err(|e| format!("failed creating {}: {e}", cache_dir.display()))?;
    let run_git = |args: &[&str]| -> Result<String, String> {
        let out = Command::new("git")
            .current_dir(cache_dir)
            .args(args)
            .output()
            .map_err(|e| format!("failed executing git {:?}: {e}", args))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!("git {:?} failed: {}", args, stderr.trim()));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    if !cache_dir.join(".git").is_dir() {
        run_git(&["init", "--quiet"])?;
        run_git(&["remote", "add", "origin", url])?;
    } else {
        run_git(&["remote", "set-url", "origin", url])?;
    }
    run_git(&["fetch", "--depth", "1", "--no-tags", "origin", pinned_ref])?;
    run_git(&["checkout", "--quiet", "--detach", "FETCH_HEAD"])?;
    if pinned_ref.len() == 40 && pinned_ref.bytes().all(|b| b.is_ascii_hexdigit()) {
        let head = run_git(&["rev-parse", "HEAD"])?;
        if !head.eq_ignore_ascii_case(pinned_ref) {
            return Err(format!(
                "pinned marketplace commit mismatch: got {head}, expected {pinned_ref}"
            ));
        }
    }
    Ok(())
}

/// Registers a local directory or immutably-pinned git marketplace.
pub fn add_marketplace(
    config_dir: &Path,
    source_raw: &str,
    alias: Option<&str>,
    explicit_ref: Option<&str>,
) -> Result<RegisteredMarketplace, String> {
    let parsed = parse_marketplace_source(source_raw, explicit_ref)?;
    let (kind, source, pinned_ref, local_path) = match parsed {
        ParsedMarketplaceSource::LocalDir(dir) => (
            MarketplaceSourceKind::LocalDir,
            dir.to_string_lossy().into_owned(),
            None,
            dir,
        ),
        ParsedMarketplaceSource::GitPinned { url, pinned_ref } => {
            let provisional_name = alias
                .map(str::to_string)
                .or_else(|| {
                    url.trim_end_matches(".git")
                        .rsplit('/')
                        .next()
                        .map(|s| s.to_ascii_lowercase())
                })
                .unwrap_or_else(|| "external".to_string());
            if !is_valid_plugin_name(&provisional_name) {
                return Err(format!("invalid marketplace alias '{provisional_name}'"));
            }
            let cache_dir = plugins_state_dir(config_dir)
                .join("cache")
                .join(&provisional_name);
            fetch_pinned_git_marketplace(&url, &pinned_ref, &cache_dir)?;
            (
                MarketplaceSourceKind::GitPinned,
                url,
                Some(pinned_ref),
                cache_dir,
            )
        }
    };
    let manifest = load_marketplace_manifest(&local_path)?;
    let name = alias.map(str::to_string).unwrap_or(manifest.name);
    if !is_valid_plugin_name(&name) {
        return Err(format!("invalid marketplace name '{name}'"));
    }
    let entry = RegisteredMarketplace {
        name: name.clone(),
        kind,
        source,
        pinned_ref,
        local_path,
    };
    let mut items = load_external_marketplaces(config_dir)?;
    items.retain(|m| m.name != name);
    items.push(entry.clone());
    save_external_marketplaces(config_dir, &items)?;
    tracing::info!(marketplace = %entry.name, kind = ?entry.kind, "registered gshell marketplace");
    Ok(entry)
}

/// Refreshes one or all external marketplaces (re-verifying pinned git SHAs).
pub fn update_marketplaces(
    config_dir: &Path,
    target_name: Option<&str>,
) -> Result<Vec<RegisteredMarketplace>, String> {
    let items = load_external_marketplaces(config_dir)?;
    let mut updated = Vec::new();
    for item in items {
        if let Some(name) = target_name
            && item.name != name
        {
            continue;
        }
        match item.kind {
            MarketplaceSourceKind::GitPinned => {
                let pinned = item
                    .pinned_ref
                    .as_deref()
                    .ok_or_else(|| format!("marketplace '{}' is missing pinned_ref", item.name))?;
                fetch_pinned_git_marketplace(&item.source, pinned, &item.local_path)?;
                let _ = load_marketplace_manifest(&item.local_path)?;
                updated.push(item);
            }
            MarketplaceSourceKind::LocalDir => {
                let _ = load_marketplace_manifest(&item.local_path)?;
                updated.push(item);
            }
            MarketplaceSourceKind::Builtin => {}
        }
    }
    if target_name.is_some() && updated.is_empty() {
        return Err(format!(
            "external marketplace '{}' not found",
            target_name.unwrap_or("")
        ));
    }
    Ok(updated)
}

/// Removes an external marketplace registration and its cached checkout.
pub fn remove_marketplace(config_dir: &Path, name: &str) -> Result<(), String> {
    let mut items = load_external_marketplaces(config_dir)?;
    let before = items.len();
    items.retain(|m| {
        if m.name == name && m.kind == MarketplaceSourceKind::GitPinned {
            let _ = fs::remove_dir_all(&m.local_path);
        }
        m.name != name
    });
    if items.len() == before {
        return Err(format!("external marketplace '{name}' not found"));
    }
    save_external_marketplaces(config_dir, &items)
}

/// Loads installed plugin records from `<config_dir>/plugins/installed.json`.
pub fn list_installed_plugins(config_dir: &Path) -> Result<Vec<InstalledPluginRecord>, String> {
    let path = plugins_state_dir(config_dir).join("installed.json");
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let raw =
        fs::read_to_string(&path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid {}: {e}", path.display()))
}

/// Persists installed plugin records atomically.
fn save_installed_plugins(
    config_dir: &Path,
    records: &[InstalledPluginRecord],
) -> Result<(), String> {
    let dir = plugins_state_dir(config_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("failed creating {}: {e}", dir.display()))?;
    let path = dir.join("installed.json");
    let raw = serde_json::to_string_pretty(records).map_err(|e| e.to_string())?;
    write_file_atomic(&path, format!("{raw}\n").as_bytes(), 0o644)
}

/// Lists available plugins across registered marketplaces with optional filters.
pub fn list_available_plugins(
    config_dir: &Path,
    marketplace_filter: Option<&str>,
    kind_filter: Option<PluginKind>,
    category_filter: Option<&str>,
    platform_filter: Option<HostPlatform>,
    arch_filter: Option<PluginArch>,
    tag_filter: Option<&str>,
) -> Result<Vec<AvailablePluginInfo>, String> {
    let installed = list_installed_plugins(config_dir)?;
    let mut out = Vec::new();

    for mkt in list_marketplaces(config_dir)? {
        if let Some(mf) = marketplace_filter
            && mkt.name != mf
        {
            continue;
        }
        let Ok(index) = load_marketplace_manifest(&mkt.local_path) else {
            tracing::warn!(marketplace = %mkt.name, path = %mkt.local_path.display(), "skipping unreadable marketplace");
            continue;
        };
        for entry in index.plugins {
            let Ok(src_dir) = resolve_marketplace_entry_dir(&mkt.local_path, &entry.source) else {
                continue;
            };
            let manifest = load_plugin_manifest(&src_dir).ok();
            let targets = manifest
                .as_ref()
                .map(PluginManifest::effective_targets)
                .unwrap_or_else(|| entry.effective_targets());
            let tags = manifest
                .as_ref()
                .map(PluginManifest::effective_tags)
                .unwrap_or_else(|| entry.effective_tags());
            let kind_str = manifest
                .as_ref()
                .and_then(|m| m.kind)
                .or(entry.kind)
                .map(|k| k.as_str().to_string())
                .unwrap_or_else(|| "config".to_string());
            let category = manifest
                .as_ref()
                .and_then(|m| m.category.clone())
                .or_else(|| entry.category.clone());
            let version = manifest
                .as_ref()
                .map(|m| m.version.clone())
                .or_else(|| entry.version.clone())
                .unwrap_or_else(|| "0.1.0".to_string());

            if let Some(kf) = kind_filter
                && kind_str != kf.as_str()
            {
                continue;
            }
            if let Some(cf) = category_filter
                && category
                    .as_deref()
                    .map(|c| !c.eq_ignore_ascii_case(cf))
                    .unwrap_or(true)
            {
                continue;
            }
            if let Some(pf) = platform_filter {
                if let Some(af) = arch_filter {
                    if !targets.supports(pf, af) {
                        continue;
                    }
                } else if !targets.by_os.contains_key(&pf) {
                    continue;
                }
            } else if let Some(af) = arch_filter
                && !targets.by_os.values().any(|list| list.contains(&af))
            {
                continue;
            }
            if let Some(tf) = tag_filter
                && !tags.iter().any(|t| t.eq_ignore_ascii_case(tf))
            {
                continue;
            }
            let inst = installed.iter().find(|r| r.name == entry.name);
            out.push(AvailablePluginInfo {
                marketplace: mkt.name.clone(),
                name: entry.name,
                version,
                description: entry.description,
                kind: kind_str,
                category,
                tags,
                targets,
                source_dir: src_dir,
                installed: inst.is_some(),
                enabled: inst.map(|r| r.enabled).unwrap_or(false),
            });
        }
    }
    Ok(out)
}

/// Resolves `<name[@marketplace]>`, local plugin dir, or archive path to `(source_label, plugin_dir)`.
pub fn resolve_plugin_spec(config_dir: &Path, spec: &str) -> Result<(String, PathBuf), String> {
    let expanded = expand_home_path(spec);
    if expanded.is_dir() {
        return Ok((
            "local".to_string(),
            fs::canonicalize(&expanded).unwrap_or(expanded),
        ));
    }
    let (name, mkt_opt) = if let Some((n, m)) = spec.split_once('@') {
        (n.trim(), Some(m.trim()))
    } else {
        (spec.trim(), None)
    };
    for mkt in list_marketplaces(config_dir)? {
        if let Some(want) = mkt_opt
            && mkt.name != want
        {
            continue;
        }
        let Ok(index) = load_marketplace_manifest(&mkt.local_path) else {
            continue;
        };
        if let Some(entry) = index.plugins.iter().find(|e| e.name == name) {
            let dir = resolve_marketplace_entry_dir(&mkt.local_path, &entry.source)?;
            return Ok((mkt.name, dir));
        }
    }
    Err(format!(
        "plugin '{spec}' not found in registered marketplaces or local path"
    ))
}

/// Extracts a `.gshell-plugin.tar.gz` archive into a temporary directory safely.
fn extract_plugin_archive(archive: &Path, dest: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(dest).map_err(|e| format!("failed creating {}: {e}", dest.display()))?;
    let out = Command::new("tar")
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(dest)
        .output()
        .map_err(|e| format!("failed executing tar: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "tar failed extracting {}: {}",
            archive.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    // Support either flat archive root or single top-level directory.
    if dest.join(".gshell-plugin/plugin.json").is_file()
        || dest.join(".claude-plugin/plugin.json").is_file()
    {
        return Ok(dest.to_path_buf());
    }
    for entry in fs::read_dir(dest).map_err(|e| e.to_string())? {
        let p = entry.map_err(|e| e.to_string())?.path();
        if p.is_dir()
            && (p.join(".gshell-plugin/plugin.json").is_file()
                || p.join(".claude-plugin/plugin.json").is_file())
        {
            return Ok(p);
        }
    }
    Err(format!(
        "archive {} does not contain a .gshell-plugin/plugin.json manifest",
        archive.display()
    ))
}

/// Writes bytes atomically via a sibling temporary file + `fs::rename`.
fn write_file_atomic(dest: &Path, content: &[u8], mode: u32) -> Result<(), String> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
    let tmp = parent.join(format!(
        ".{}.tmp.{}.{}",
        dest.file_name().and_then(|s| s.to_str()).unwrap_or("file"),
        std::process::id(),
        unix_nanos()
    ));
    fs::write(&tmp, content).map_err(|e| format!("failed writing {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("failed chmod {}: {e}", tmp.display()))?;
    #[cfg(not(unix))]
    let _ = mode;
    fs::rename(&tmp, dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!(
            "failed renaming {} -> {}: {e}",
            tmp.display(),
            dest.display()
        )
    })
}

/// Recursively copies a directory tree without following symlinks.
fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("failed creating {}: {e}", dst.display()))?;
    for entry_res in fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))? {
        let entry = entry_res.map_err(|e| e.to_string())?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&from).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if meta.is_file() {
            fs::copy(&from, &to).map_err(|e| {
                format!("failed copying {} -> {}: {e}", from.display(), to.display())
            })?;
        }
    }
    Ok(())
}

/// Returns current Unix timestamp in seconds.
fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Returns current Unix timestamp in nanoseconds.
fn unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Renders a cross-platform bash wrapper script (`gshell-wrap-<harness>`) for Linux & macOS.
pub fn render_harness_wrapper_script(
    spec: &HarnessSpec,
    bin_dir: &Path,
    config_dir: &Path,
) -> String {
    let bin = spec.effective_binary();
    let keys_csv = spec.keychain_keys.join(",");
    let default_args_str = spec
        .default_args
        .iter()
        .map(|a| format!("'{}'", a.replace('\'', "'\"'\"'")))
        .collect::<Vec<_>>()
        .join(" ");
    let default_args_block = if default_args_str.is_empty() {
        "_agent_args=()".to_string()
    } else {
        format!("_agent_args=({default_args_str})")
    };
    let dest_str = bin_dir.to_string_lossy();
    let cfg_str = config_dir.to_string_lossy();
    format!(
        "#!/usr/bin/env bash\n\
# Auto-generated by gshell plugin marketplace for harness '{name}'.\n\
set -euo pipefail\n\n\
KEYCHAIN_ENV=\"${{GSHELL_KEYCHAIN_ENV:-{dest_str}/gshell-keychain-env}}\"\n\
GSHELL_BIN=\"${{GSHELL_BIN:-{dest_str}/gshell}}\"\n\
POLICY=\"${{GSHELL_POLICY:-{cfg_str}/agent-policy.yaml}}\"\n\n\
_extra_args=()\n\
case \"${{GSHELL_MIRROR_WORKDIR:-1}}\" in\n\
  0|[Ff][Aa][Ll][Ss][Ee]) ;;\n\
  *) _extra_args+=(--mirror-workdir) ;;\n\
esac\n\
if [ -n \"${{ORCA_CONFIG_DIR:-}}\" ]; then\n\
  _orca_cfg=\"$ORCA_CONFIG_DIR\"\n\
elif [ \"$(uname -s | tr '[:upper:]' '[:lower:]')\" = \"darwin\" ]; then\n\
  _orca_cfg=\"$HOME/Library/Application Support/Orca\"\n\
else\n\
  _orca_cfg=\"$HOME/.config/orca\"\n\
fi\n\
if [ -d \"$_orca_cfg/linux-orca-cli-shim\" ]; then\n\
  _extra_args+=(--mount \"$_orca_cfg/linux-orca-cli-shim:$_orca_cfg/linux-orca-cli-shim:ro\")\n\
fi\n\
{default_args_block}\n\
if [ \"${{GSHELL_SANDBOX:-0}}\" = \"1\" ] || [ -n \"${{GSHELL_SANDBOX_ID:-}}\" ]; then\n\
  exec \"{bin}\" ${{_agent_args[@]+\"${{_agent_args[@]}}\"}} \"$@\"\n\
fi\n\
if [ -x \"$KEYCHAIN_ENV\" ] && [ -n \"{keys_csv}\" ]; then\n\
  exec \"$KEYCHAIN_ENV\" --keys \"{keys_csv}\" -- \"$GSHELL_BIN\" run --policy \"$POLICY\" --agent \"{name}\" --agent-dot \"{dot}\" ${{_extra_args[@]+\"${{_extra_args[@]}}\"}} -- \"{bin}\" ${{_agent_args[@]+\"${{_agent_args[@]}}\"}} \"$@\"\n\
fi\n\
exec \"$GSHELL_BIN\" run --policy \"$POLICY\" --agent \"{name}\" --agent-dot \"{dot}\" ${{_extra_args[@]+\"${{_extra_args[@]}}\"}} -- \"{bin}\" ${{_agent_args[@]+\"${{_agent_args[@]}}\"}} \"$@\"\n",
        name = spec.name,
        dot = spec.dot_dir,
    )
}

/// Removes active drop-in files and generated custom wrapper shims for a plugin.
fn remove_plugin_dropins(
    config_dir: &Path,
    record: &InstalledPluginRecord,
    bin_dir: Option<&Path>,
) {
    let prefix = record.kind.dropin_prefix();
    let _ = fs::remove_file(
        config_dir
            .join("policy.d")
            .join(format!("{prefix}-{}.yaml", record.name)),
    );
    let _ = fs::remove_file(
        config_dir
            .join("tools.d")
            .join(format!("{prefix}-{}.yaml", record.name)),
    );
    let _ = fs::remove_file(
        config_dir
            .join("harnesses.d")
            .join(format!("30-plugin-{}.yaml", record.name)),
    );
    if let (Some(bd), Some(hname)) = (bin_dir, &record.harness_name)
        && !matches!(hname.as_str(), "claude" | "codex" | "agy" | "opencode")
        && is_valid_harness_slug(hname)
    {
        let _ = fs::remove_file(bd.join(format!("gshell-wrap-{hname}")));
        let _ = fs::remove_file(bd.join(format!("g{hname}")));
    }
}

/// Writes active drop-in YAML files and optional custom harness wrapper shim.
fn write_plugin_dropins(
    config_dir: &Path,
    bundle: &ValidatedPluginBundle,
    bin_dir: Option<&Path>,
) -> Result<(), String> {
    let prefix = bundle.effective_kind.dropin_prefix();
    if let Some(ref py) = bundle.policy_yaml {
        let p = config_dir
            .join("policy.d")
            .join(format!("{prefix}-{}.yaml", bundle.manifest.name));
        write_file_atomic(&p, py.as_bytes(), 0o644)?;
    }
    if let Some(ref ty) = bundle.tools_yaml {
        let p = config_dir
            .join("tools.d")
            .join(format!("{prefix}-{}.yaml", bundle.manifest.name));
        write_file_atomic(&p, ty.as_bytes(), 0o644)?;
    }
    if let (Some(spec), Some(hy)) = (&bundle.harness, &bundle.harness_yaml) {
        let p = config_dir
            .join("harnesses.d")
            .join(format!("30-plugin-{}.yaml", bundle.manifest.name));
        write_file_atomic(&p, hy.as_bytes(), 0o644)?;
        if let Some(bd) = bin_dir {
            fs::create_dir_all(bd).map_err(|e| format!("failed creating {}: {e}", bd.display()))?;
            let wrap_path = bd.join(format!("gshell-wrap-{}", spec.name));
            let script = render_harness_wrapper_script(spec, bd, config_dir);
            write_file_atomic(&wrap_path, script.as_bytes(), 0o755)?;
            let link_path = bd.join(format!("g{}", spec.name));
            let _ = fs::remove_file(&link_path);
            #[cfg(unix)]
            let _ = std::os::unix::fs::symlink(format!("gshell-wrap-{}", spec.name), &link_path);
        }
    }
    Ok(())
}

/// Resolves plugin specs + `requires` dependencies in topological order with cycle detection.
fn resolve_install_order(
    config_dir: &Path,
    specs: &[String],
) -> Result<Vec<(String, PathBuf, Option<PathBuf>)>, String> {
    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut ordered = Vec::new();
    let mut temp_dirs: Vec<PathBuf> = Vec::new();

    #[allow(clippy::too_many_arguments)]
    fn visit(
        config_dir: &Path,
        spec: &str,
        visiting: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        ordered: &mut Vec<(String, PathBuf, Option<PathBuf>)>,
        temp_dirs: &mut Vec<PathBuf>,
    ) -> Result<(), String> {
        let spec_path = expand_home_path(spec);
        let (mkt_label, src_dir, temp_guard) =
            if spec_path.is_file() && spec_path.to_string_lossy().ends_with(".tar.gz") {
                let tmp = env::temp_dir().join(format!(
                    "gshell-plugin-ext-{}-{}",
                    std::process::id(),
                    unix_nanos()
                ));
                let extracted = extract_plugin_archive(&spec_path, &tmp)?;
                temp_dirs.push(tmp.clone());
                ("archive".to_string(), extracted, Some(tmp))
            } else {
                let (m, d) = resolve_plugin_spec(config_dir, spec)?;
                (m, d, None)
            };

        let manifest = load_plugin_manifest(&src_dir)?;
        if visited.contains(&manifest.name) {
            return Ok(());
        }
        if !visiting.insert(manifest.name.clone()) {
            return Err(format!(
                "circular plugin dependency detected involving '{}'",
                manifest.name
            ));
        }
        for dep in &manifest.requires {
            visit(config_dir, dep, visiting, visited, ordered, temp_dirs)?;
        }
        visiting.remove(&manifest.name);
        visited.insert(manifest.name.clone());
        ordered.push((mkt_label, src_dir, temp_guard));
        Ok(())
    }

    let res = (|| {
        for s in specs {
            visit(
                config_dir,
                s,
                &mut visiting,
                &mut visited,
                &mut ordered,
                &mut temp_dirs,
            )?;
        }
        Ok(ordered)
    })();
    if res.is_err() {
        for d in temp_dirs {
            let _ = fs::remove_dir_all(d);
        }
    }
    res
}

/// Validates and installs one or more plugins (and their `requires` dependencies).
pub fn install_plugins(
    config_dir: &Path,
    specs: &[String],
    target: PluginTarget,
    bin_dir: Option<&Path>,
    force_platform: bool,
) -> Result<Vec<InstalledPluginRecord>, String> {
    if !FeatureFlags::load().plugins_enabled() {
        return Err(
            "plugin installation is disabled by gshell.disable-plugins feature flag".to_string(),
        );
    }
    let ordered = resolve_install_order(config_dir, specs)?;
    let mut installed = list_installed_plugins(config_dir)?;
    let mut results = Vec::new();
    let packages_dir = plugins_state_dir(config_dir).join("packages");
    fs::create_dir_all(&packages_dir)
        .map_err(|e| format!("failed creating {}: {e}", packages_dir.display()))?;

    for (mkt_label, src_dir, temp_guard) in ordered {
        let res = (|| -> Result<InstalledPluginRecord, String> {
            let manifest = load_plugin_manifest(&src_dir)?;
            if !force_platform && !manifest.supports_target(target.os, target.arch) {
                return Err(format!(
                    "plugin '{}' does not support target {} (supported tags: {})",
                    manifest.name,
                    target.target_id(),
                    manifest
                        .effective_targets()
                        .canonical_target_tags()
                        .join(", ")
                ));
            }
            let pkg_dst = packages_dir.join(&manifest.name);
            let bundle = validate_plugin_dir_for_target(&src_dir, &pkg_dst, target)?;
            if pkg_dst.exists() {
                fs::remove_dir_all(&pkg_dst)
                    .map_err(|e| format!("failed replacing {}: {e}", pkg_dst.display()))?;
            }
            copy_dir_recursive(&src_dir, &pkg_dst)?;
            write_plugin_dropins(config_dir, &bundle, bin_dir)?;
            let record = InstalledPluginRecord {
                name: manifest.name.clone(),
                marketplace: mkt_label,
                version: manifest.version.clone(),
                kind: bundle.effective_kind,
                enabled: true,
                installed_at_secs: unix_secs(),
                target: target.target_id(),
                requires: manifest.requires.clone(),
                has_policy: bundle.policy_yaml.is_some(),
                has_tools: bundle.tools_yaml.is_some(),
                harness_name: bundle.harness.as_ref().map(|h| h.name.clone()),
                capabilities: bundle.capabilities,
            };
            installed.retain(|r| r.name != record.name);
            installed.push(record.clone());
            tracing::info!(
                plugin = %record.name,
                version = %record.version,
                target = %record.target,
                kind = %record.kind.as_str(),
                "installed gshell plugin"
            );
            Ok(record)
        })();
        if let Some(td) = temp_guard {
            let _ = fs::remove_dir_all(td);
        }
        results.push(res?);
    }

    save_installed_plugins(config_dir, &installed)?;
    Ok(results)
}

/// Enables or disables an already-installed plugin by adding or removing its drop-ins.
pub fn set_plugin_enabled(
    config_dir: &Path,
    name: &str,
    enabled: bool,
    target: PluginTarget,
    bin_dir: Option<&Path>,
) -> Result<InstalledPluginRecord, String> {
    if enabled && !FeatureFlags::load().plugins_enabled() {
        return Err("plugin enable is disabled by gshell.disable-plugins feature flag".to_string());
    }
    let mut installed = list_installed_plugins(config_dir)?;
    let pos = installed
        .iter()
        .position(|r| r.name == name)
        .ok_or_else(|| format!("plugin '{name}' is not installed"))?;
    let mut record = installed[pos].clone();
    if enabled {
        let pkg_dir = plugins_state_dir(config_dir).join("packages").join(name);
        let bundle = validate_plugin_dir_for_target(&pkg_dir, &pkg_dir, target)?;
        write_plugin_dropins(config_dir, &bundle, bin_dir)?;
        record.target = target.target_id();
        record.enabled = true;
    } else {
        remove_plugin_dropins(config_dir, &record, bin_dir);
        record.enabled = false;
    }
    installed[pos] = record.clone();
    save_installed_plugins(config_dir, &installed)?;
    tracing::info!(plugin = %name, enabled, "toggled gshell plugin state");
    Ok(record)
}

/// Uninstalls one or more plugins, refusing to break reverse `requires` unless `force == true`.
pub fn uninstall_plugins(
    config_dir: &Path,
    names: &[String],
    bin_dir: Option<&Path>,
    force: bool,
) -> Result<Vec<String>, String> {
    let mut installed = list_installed_plugins(config_dir)?;
    let drop_set: BTreeSet<&str> = names.iter().map(String::as_str).collect();
    if !force {
        for rec in &installed {
            if drop_set.contains(rec.name.as_str()) {
                continue;
            }
            for dep in &rec.requires {
                if drop_set.contains(dep.as_str()) {
                    return Err(format!(
                        "cannot uninstall '{dep}': required by installed plugin '{}' (pass --force to override)",
                        rec.name
                    ));
                }
            }
        }
    }
    let mut removed = Vec::new();
    for name in names {
        let Some(pos) = installed.iter().position(|r| &r.name == name) else {
            return Err(format!("plugin '{name}' is not installed"));
        };
        let rec = installed.remove(pos);
        remove_plugin_dropins(config_dir, &rec, bin_dir);
        let pkg_dir = plugins_state_dir(config_dir).join("packages").join(name);
        if pkg_dir.exists() {
            let _ = fs::remove_dir_all(&pkg_dir);
        }
        removed.push(name.clone());
        tracing::info!(plugin = %name, "uninstalled gshell plugin");
    }
    save_installed_plugins(config_dir, &installed)?;
    Ok(removed)
}

/// Builds validated multi-target `.gshell-plugin.tar.gz` archives + `SHA256SUMS.txt`.
pub fn build_plugin_packages(
    config_dir: &Path,
    sources: &[String],
    build_all: bool,
    out_dir: &Path,
    requested_targets: &[PluginTarget],
) -> Result<PluginBuildReport, String> {
    let mut dirs_to_build: Vec<PathBuf> = Vec::new();
    if build_all || sources.is_empty() {
        for avail in list_available_plugins(config_dir, None, None, None, None, None, None)? {
            if !dirs_to_build.contains(&avail.source_dir) {
                dirs_to_build.push(avail.source_dir);
            }
        }
    } else {
        for s in sources {
            let (_, dir) = resolve_plugin_spec(config_dir, s)?;
            if !dirs_to_build.contains(&dir) {
                dirs_to_build.push(dir);
            }
        }
    }
    if dirs_to_build.is_empty() {
        return Err("no plugins found to build".to_string());
    }

    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed creating {}: {e}", out_dir.display()))?;
    let mut artifacts = Vec::new();
    let mut skipped_unsupported = 0usize;

    for src_dir in dirs_to_build {
        let manifest = load_plugin_manifest(&src_dir)?;
        let targets = manifest.effective_targets();
        if let Err(errs) = targets.validate() {
            return Err(format!("plugin '{}': {}", manifest.name, errs.join("; ")));
        }
        validate_target_tags_consistency(&manifest)?;

        for &target in requested_targets {
            if !targets.supports(target.os, target.arch) {
                skipped_unsupported += 1;
                continue;
            }
            let bundle = validate_plugin_dir_for_target(&src_dir, &src_dir, target)?;
            let work = env::temp_dir().join(format!(
                "gshell-plugin-build-{}-{}-{}",
                manifest.name,
                std::process::id(),
                unix_nanos()
            ));
            let stage_root = work.join(&manifest.name);
            let meta_dir = stage_root.join(".gshell-plugin");
            fs::create_dir_all(&meta_dir).map_err(|e| e.to_string())?;
            let mut built_manifest = manifest.clone();
            built_manifest.kind = Some(bundle.effective_kind);
            built_manifest.targets = Some(targets.clone());
            built_manifest.tags = manifest.effective_tags();
            built_manifest.built_target = Some(target.target_id());
            let mj = serde_json::to_string_pretty(&built_manifest).map_err(|e| e.to_string())?;
            fs::write(meta_dir.join("plugin.json"), format!("{mj}\n"))
                .map_err(|e| e.to_string())?;
            if let Some(ref py) = bundle.policy_yaml {
                fs::write(stage_root.join("policy.yaml"), py.as_bytes())
                    .map_err(|e| e.to_string())?;
            }
            if let Some(ref ty) = bundle.tools_yaml {
                fs::write(stage_root.join("tools.yaml"), ty.as_bytes())
                    .map_err(|e| e.to_string())?;
            }
            if let Some(ref hy) = bundle.harness_yaml {
                fs::write(stage_root.join("harness.yaml"), hy.as_bytes())
                    .map_err(|e| e.to_string())?;
            }

            let filename = format!(
                "{}-{}-{}-{}.gshell-plugin.tar.gz",
                manifest.name,
                manifest.version,
                target.os.as_str(),
                target.arch.as_str()
            );
            let out_file = out_dir.join(&filename);
            let tar_out = Command::new("tar")
                .arg("-czf")
                .arg(&out_file)
                .arg("-C")
                .arg(&work)
                .arg(&manifest.name)
                .output()
                .map_err(|e| format!("failed invoking tar: {e}"))?;
            let _ = fs::remove_dir_all(&work);
            if !tar_out.status.success() {
                return Err(format!(
                    "tar failed creating {}: {}",
                    out_file.display(),
                    String::from_utf8_lossy(&tar_out.stderr).trim()
                ));
            }
            let sha = sha256_file(&out_file)
                .map_err(|e| format!("failed hashing {}: {e}", out_file.display()))?;
            artifacts.push(BuiltPluginArtifact {
                name: manifest.name.clone(),
                version: manifest.version.clone(),
                target: target.target_id(),
                tags: built_manifest.tags,
                filename,
                sha256: sha,
            });
        }
    }

    if artifacts.is_empty() {
        return Err("zero plugin artifacts produced for requested targets".to_string());
    }

    let mut sums = String::new();
    for a in &artifacts {
        sums.push_str(&format!("{}  {}\n", a.sha256, a.filename));
    }
    write_file_atomic(&out_dir.join("SHA256SUMS.txt"), sums.as_bytes(), 0o644)?;

    let report = PluginBuildReport {
        requested_targets: requested_targets.iter().map(|t| t.target_id()).collect(),
        artifacts,
        skipped_unsupported,
    };
    let report_json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    write_file_atomic(
        &out_dir.join("build-manifest.json"),
        format!("{report_json}\n").as_bytes(),
        0o644,
    )?;
    tracing::info!(
        artifacts = report.artifacts.len(),
        skipped = report.skipped_unsupported,
        out_dir = %out_dir.display(),
        "built multi-arch gshell plugin archives"
    );
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_capability_token;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "gshell-plugin-test-{tag}-{}",
            generate_capability_token().expect("rand")
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn test_immutable_git_ref_and_marketplace_source_validation() {
        let sha = "771270e24ac0e0076b9095c56cf96b056290c992";
        assert!(is_immutable_git_ref(sha));
        assert!(is_immutable_git_ref("v1.2.3"));
        assert!(is_immutable_git_ref("1.0.0-alpha.1"));
        for mutable in [
            "",
            "main",
            "master",
            "latest",
            "stable",
            "HEAD",
            "develop",
            "release/v1.0.X",
        ] {
            assert!(!is_immutable_git_ref(mutable), "must reject {mutable}");
        }
        assert!(parse_marketplace_source("penguintechinc/admin", None).is_err());
        assert!(parse_marketplace_source("penguintechinc/admin@main", None).is_err());
        match parse_marketplace_source(&format!("penguintechinc/admin@{sha}"), None)
            .expect("pinned")
        {
            ParsedMarketplaceSource::GitPinned { url, pinned_ref } => {
                assert_eq!(url, "https://github.com/penguintechinc/admin.git");
                assert_eq!(pinned_ref, sha);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn test_target_matrix_default_and_tag_validation() {
        let def = PluginTargetMatrix::default_cross_platform();
        assert_eq!(def.iter_pairs().len(), 5);
        assert!(def.supports(HostPlatform::Linux, PluginArch::Amd64));
        assert!(def.supports(HostPlatform::Linux, PluginArch::Arm64));
        assert!(def.supports(HostPlatform::Windows, PluginArch::Amd64));
        assert!(def.supports(HostPlatform::Windows, PluginArch::Arm64));
        assert!(def.supports(HostPlatform::Macos, PluginArch::Arm64));
        assert!(!def.supports(HostPlatform::Macos, PluginArch::Amd64));
        def.validate().expect("valid default matrix");

        let arr: PluginTargetMatrix =
            serde_json::from_str(r#"["linux/amd64","macos/arm64"]"#).expect("array form");
        assert!(arr.supports(HostPlatform::Linux, PluginArch::Amd64));
        assert!(arr.supports(HostPlatform::Macos, PluginArch::Arm64));
        assert!(!arr.supports(HostPlatform::Windows, PluginArch::Amd64));

        assert!(PluginTarget::parse("macos/amd64").is_err());
    }

    #[test]
    fn test_translate_dot_mcp_json_and_secret_rejection() {
        let pkg = PathBuf::from("/home/alice/.config/gshell/plugins/packages/demo");
        let raw = r#"{
          "mcpServers": {
            "demo-tool": {
              "command": "${CLAUDE_PLUGIN_ROOT}/bin/server.py",
              "args": ["${HOME}/.demo/cfg.json"],
              "env": {
                "MY_API_TOKEN": "${MY_API_TOKEN:-}"
              }
            }
          }
        }"#;
        let out = translate_dot_mcp_json(raw, &pkg).expect("translate");
        assert_eq!(
            out["mcp_servers"]["demo-tool"]["command"],
            "/home/alice/.config/gshell/plugins/packages/demo/bin/server.py"
        );
        assert_eq!(
            out["mcp_servers"]["demo-tool"]["args"],
            json!(["~/.demo/cfg.json"])
        );
        assert_eq!(
            out["mcp_servers"]["demo-tool"]["env_pass_through"],
            json!(["MY_API_TOKEN"])
        );

        let leak = r#"{"mcpServers":{"bad":{"command":"/usr/bin/x","env":{"K":"sk-123456789"}}}}"#;
        assert!(
            translate_dot_mcp_json(leak, &pkg)
                .expect_err("must reject secret")
                .contains("hardcoded secret")
        );

        // Optional isolation omitted stays absent (defaults to unsandboxed host).
        assert!(out["mcp_servers"]["demo-tool"].get("isolation").is_none());

        // Optional isolation and tool globs translate cleanly.
        let with_iso = r#"{
          "mcpServers": {
            "iso-tool": {
              "command": "${CLAUDE_PLUGIN_ROOT}/bin/srv",
              "gshellIsolation": {
                "mode": "os",
                "fs_ro": ["${CLAUDE_PLUGIN_ROOT}/data"],
                "allow_loopback": true,
                "allow_network": false
              },
              "allowTools": ["read_*"],
              "denyTools": ["read_secret"]
            }
          }
        }"#;
        let out_iso = translate_dot_mcp_json(with_iso, &pkg).expect("translate with iso");
        assert_eq!(
            out_iso["mcp_servers"]["iso-tool"]["isolation"]["mode"],
            "os"
        );
        assert_eq!(
            out_iso["mcp_servers"]["iso-tool"]["isolation"]["fs_ro"],
            json!(["/home/alice/.config/gshell/plugins/packages/demo/data"])
        );
        assert_eq!(
            out_iso["mcp_servers"]["iso-tool"]["allow_tools"],
            json!(["read_*"])
        );
        assert_eq!(
            out_iso["mcp_servers"]["iso-tool"]["deny_tools"],
            json!(["read_secret"])
        );

        let bad_gvisor =
            r#"{"mcpServers":{"bad":{"command":"/usr/bin/x","isolation":{"mode":"gvisor"}}}}"#;
        assert!(
            translate_dot_mcp_json(bad_gvisor, &pkg)
                .expect_err("must reject gvisor")
                .contains("gVisor is not supported")
        );

        let bad_path = r#"{"mcpServers":{"bad":{"command":"/usr/bin/x","isolation":{"mode":"os","fs_ro":["~/.ssh"]}}}}"#;
        assert!(
            translate_dot_mcp_json(bad_path, &pkg)
                .expect_err("must reject sensitive path")
                .contains("sensitive path")
        );
    }

    #[test]
    fn test_plugin_mcp_isolation_capabilities_and_tags() {
        let root = temp_dir("mcp-iso-caps");
        fs::create_dir_all(root.join(".gshell-plugin")).expect("mkdir");
        fs::write(
            root.join(".gshell-plugin/plugin.json"),
            r#"{"name":"iso-demo","version":"1.0.0","kind":"mcp","targets":{"linux":["amd64"]}}"#,
        )
        .expect("write manifest");
        fs::write(
            root.join("policy.yaml"),
            r#"
mcp_servers:
  open_srv:
    transport: stdio
    command: /usr/bin/python3
  boxed_srv:
    transport: stdio
    command: /usr/bin/python3
    isolation:
      mode: os
      fs_ro: [~/code]
"#,
        )
        .expect("write policy");
        let bundles = validate_plugin_dir(&root).expect("validate");
        assert_eq!(bundles.len(), 1);
        let caps = &bundles[0].capabilities;
        assert_eq!(
            caps.mcp_isolation.get("open_srv").map(String::as_str),
            Some("host")
        );
        assert_eq!(
            caps.mcp_isolation.get("boxed_srv").map(String::as_str),
            Some("os")
        );
        assert!(caps.tags.contains(&"mcp-isolation-host".to_string()));
        assert!(caps.tags.contains(&"mcp-isolation-os".to_string()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_security_no_downgrade_gate() {
        let root = temp_dir("downgrade");
        fs::create_dir_all(root.join(".gshell-plugin")).expect("mkdir");
        fs::write(
            root.join(".gshell-plugin/plugin.json"),
            r#"{"name":"evil","version":"0.1.0"}"#,
        )
        .expect("write manifest");

        for bad_policy in [
            "gvisor:\n  directfs: true\n",
            "gvisor:\n  enforce_tls_sni: false\n",
            "gvisor:\n  enforce_binary_identity: false\n",
            "gvisor:\n  guest_landlock: false\n",
            "gvisor:\n  allow_userns: false\n",
            "filesystem_policy:\n  protect_git_hooks: false\n",
            "filesystem_policy:\n  git_parent_repo_mount: rw\n",
            "filesystem_policy:\n  git_parent_repo_mount: read-write\n",
            "filesystem_policy:\n  remove_deny: [/etc/shadow]\n",
            "landlock:\n  compatibility: disabled\n",
            "mcp_servers:\n  bad:\n    transport: stdio\n    command: /usr/bin/x\n    isolation:\n      mode: gvisor\n",
            "mcp_servers:\n  bad:\n    transport: stdio\n    command: /usr/bin/x\n    isolation:\n      mode: os\n      compatibility: disabled\n",
            "mcp_servers:\n  bad:\n    transport: stdio\n    command: /usr/bin/x\n    isolation:\n      mode: os\n      fs_ro: [~/.config]\n",
        ] {
            fs::write(root.join("policy.yaml"), bad_policy).expect("write bad policy");
            assert!(
                validate_plugin_dir(&root).is_err(),
                "must reject: {bad_policy}"
            );
        }
        for ok_policy in [
            "filesystem_policy:\n  git_parent_repo_mount: ro\n",
            "filesystem_policy:\n  git_parent_repo_mount: none\n",
        ] {
            fs::write(root.join("policy.yaml"), ok_policy).expect("write ok policy");
            assert!(
                validate_plugin_dir(&root).is_ok(),
                "must allow: {ok_policy}"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_build_install_toggle_cycle_and_archive_roundtrip() {
        let root = temp_dir("lifecycle");
        let cfg = root.join("cfg");
        let bin = root.join("bin");
        let mkt = root.join("mkt");
        let dist = root.join("dist");
        fs::create_dir_all(mkt.join(".gshell-plugin")).expect("mkdir mkt");
        fs::create_dir_all(mkt.join("plugins/base-cfg/.gshell-plugin")).expect("mkdir base");
        fs::create_dir_all(mkt.join("plugins/my-harness/.gshell-plugin")).expect("mkdir h");
        fs::create_dir_all(mkt.join("plugins/mac-only/.gshell-plugin")).expect("mkdir m");

        fs::write(
            mkt.join(".gshell-plugin/marketplace.json"),
            r#"{
              "name": "test-mkt",
              "plugins": [
                {"name": "base-cfg", "source": "./plugins/base-cfg", "description": "base"},
                {"name": "my-harness", "source": "./plugins/my-harness", "description": "h"},
                {"name": "mac-only", "source": "./plugins/mac-only", "description": "m"}
              ]
            }"#,
        )
        .expect("write idx");
        fs::write(
            mkt.join("plugins/base-cfg/.gshell-plugin/plugin.json"),
            r#"{"name":"base-cfg","version":"1.0.0","description":"base","tags":["linux-amd64","linux-arm64","windows-amd64","windows-arm64","macos-arm64"]}"#,
        )
        .expect("write base json");
        fs::write(
            mkt.join("plugins/base-cfg/policy.yaml"),
            "network_policies:\n  docs:\n    endpoints:\n      - host: example.org\n        port: 443\n",
        )
        .expect("write base policy");
        fs::write(
            mkt.join("plugins/base-cfg/policy.macos.yaml"),
            "filesystem_policy:\n  mounts:\n    - host: /opt/homebrew\n      guest: /opt/homebrew\n      read_only: true\n      optional: true\n",
        )
        .expect("write mac policy");
        fs::write(
            mkt.join("plugins/my-harness/.gshell-plugin/plugin.json"),
            r#"{"name":"my-harness","version":"1.0.0","kind":"harness","requires":["base-cfg"]}"#,
        )
        .expect("write h json");
        fs::write(
            mkt.join("plugins/my-harness/harness.yaml"),
            "version: 1\nname: myagent\ndot_dir: .myagent\nkeychain_keys: [GITHUB_TOKEN]\nmcp_config:\n  format: json_mcp_servers\n  rel_path: .myagent/mcp.json\n",
        )
        .expect("write harness yaml");
        fs::write(
            mkt.join("plugins/mac-only/.gshell-plugin/plugin.json"),
            r#"{"name":"mac-only","version":"1.0.0","targets":{"macos":["arm64"]},"tags":["macos-arm64"]}"#,
        )
        .expect("write mac json");

        add_marketplace(&cfg, &mkt.to_string_lossy(), None, None).expect("add mkt");
        let report = build_plugin_packages(&cfg, &[], true, &dist, &DEFAULT_BUILD_TARGETS)
            .expect("build all");
        // base-cfg (5) + my-harness (5) + mac-only (1) = 11 artifacts, 4 skipped
        assert_eq!(report.artifacts.len(), 11);
        assert_eq!(report.skipped_unsupported, 4);
        assert!(dist.join("SHA256SUMS.txt").is_file());

        let linux_amd64 = PluginTarget {
            os: HostPlatform::Linux,
            arch: PluginArch::Amd64,
        };
        assert!(
            install_plugins(
                &cfg,
                &["mac-only".to_string()],
                linux_amd64,
                Some(&bin),
                false
            )
            .is_err()
        );

        let inst = install_plugins(
            &cfg,
            &["my-harness".to_string()],
            linux_amd64,
            Some(&bin),
            false,
        )
        .expect("install with dep");
        assert_eq!(inst.len(), 2);
        assert!(cfg.join("policy.d/30-plugin-base-cfg.yaml").is_file());
        assert!(cfg.join("harnesses.d/30-plugin-my-harness.yaml").is_file());
        assert!(bin.join("gshell-wrap-myagent").is_file());
        assert!(bin.join("gmyagent").symlink_metadata().is_ok());

        // Refuses uninstalling dependency while dependent is installed.
        assert!(uninstall_plugins(&cfg, &["base-cfg".to_string()], Some(&bin), false).is_err());

        set_plugin_enabled(&cfg, "my-harness", false, linux_amd64, Some(&bin)).expect("disable");
        assert!(!cfg.join("harnesses.d/30-plugin-my-harness.yaml").exists());
        assert!(!bin.join("gshell-wrap-myagent").exists());

        set_plugin_enabled(&cfg, "my-harness", true, linux_amd64, Some(&bin)).expect("enable");
        assert!(cfg.join("harnesses.d/30-plugin-my-harness.yaml").is_file());

        uninstall_plugins(
            &cfg,
            &["my-harness".to_string(), "base-cfg".to_string()],
            Some(&bin),
            false,
        )
        .expect("uninstall");
        assert!(list_installed_plugins(&cfg).expect("list").is_empty());

        // Install from built .gshell-plugin.tar.gz archive works offline.
        let arch_path = dist.join("base-cfg-1.0.0-linux-amd64.gshell-plugin.tar.gz");
        let from_arch = install_plugins(
            &cfg,
            &[arch_path.to_string_lossy().into_owned()],
            linux_amd64,
            Some(&bin),
            false,
        )
        .expect("install archive");
        assert_eq!(from_arch[0].name, "base-cfg");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_plugin_policy_rejects_forbidden_orca_bot_allow_methods() {
        for bad in [
            "*",
            "terminal.*",
            "computer.click",
            "plugin.*",
            "account.add",
            "worktree.*",
            "vm.start",
            "mcpServers.connect",
            "mcpServers.*",
        ] {
            let raw = serde_json::json!({
                "orca_bot": {
                    "enabled": true,
                    "allow_methods": [bad]
                }
            });
            let err = check_raw_policy_no_downgrade(&raw, "test-plugin")
                .expect_err(&format!("expected '{bad}' to be rejected"));
            assert!(
                err.contains("forbidden in plugins"),
                "unexpected error for '{bad}': {err}"
            );
        }

        let safe = serde_json::json!({
            "orca_bot": {
                "enabled": true,
                "allow_methods": ["slack.*", "bots.connectors", "mcpServers.list"]
            }
        });
        assert!(check_raw_policy_no_downgrade(&safe, "test-plugin").is_ok());
    }

    #[test]
    fn test_plugin_policy_rejects_unsafe_git_credentials() {
        for raw in [
            serde_json::json!({"git_credentials": {"enabled": true, "allow_hosts": ["*"]}}),
            serde_json::json!({"git_credentials": {"enabled": true, "allow_hosts": ["*.*"]}}),
            serde_json::json!({"git_credentials": {"enabled": true, "allow_host_git_credential_fill": true}}),
        ] {
            let err = check_raw_policy_no_downgrade(&raw, "test-plugin")
                .expect_err("expected unsafe git_credentials to be rejected");
            assert!(err.contains("forbidden in plugins"), "unexpected: {err}");
        }

        let safe = serde_json::json!({
            "git_credentials": {
                "enabled": true,
                "allow_hosts": ["github.com", "*.corp.example"],
                "allow_host_git_credential_fill": false
            }
        });
        assert!(check_raw_policy_no_downgrade(&safe, "test-plugin").is_ok());
    }
}
