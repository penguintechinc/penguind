//! Declarative rootfs tool catalog validation, provisioning scripts, and overlays.
//!
//! Parses `tools.yaml` manifests specifying pinned OCI base images, OS/language
//! packages, SHA-256 verified binary downloads, wrapper scripts, and host ELF overlays.

use crate::agent::{AgentKind, GUEST_AGENT_MOUNT_DIR};
use crate::yaml::parse_yaml;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Declarative tool catalog defining base rootfs image and provisioned tooling.
///
/// Replaces ad-hoc image builds with digest-pinned packages, binaries, wrappers,
/// and cross-verified host ELF overlays.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolsManifest {
    /// Catalog schema version (must be `1`).
    pub version: u32,
    /// Digest-pinned OCI base image used to populate the initial rootfs.
    pub base_image: BaseImageSpec,
    /// Debian/Ubuntu `apt` packages installed inside the rootfs.
    #[serde(default)]
    pub apt: Vec<String>,
    /// Python `pip` packages installed with `--break-system-packages`.
    #[serde(default)]
    pub pip: Vec<String>,
    /// Global Node.js `npm` packages installed via `npm install -g`.
    #[serde(default)]
    pub npm: Vec<String>,
    /// Architecture-pinned binary downloads verified by SHA-256.
    #[serde(default)]
    pub binaries: Vec<PinnedBinaryTool>,
    /// Inline wrapper scripts written to the guest rootfs with explicit modes.
    #[serde(default)]
    pub wrapper_scripts: Vec<WrapperScriptSpec>,
    /// Host binaries eligible to be staged into the guest when ELF arch matches.
    #[serde(default)]
    pub host_overlays: Vec<HostOverlayTool>,
    /// Per-agent isolated tooling specs mounted read-only at `/opt/gshell-agent`.
    #[serde(default)]
    pub agents: BTreeMap<String, AgentToolSpec>,
}

/// Per-agent packages, binaries, and host overlays staged outside the shared rootfs.
///
/// Only the active agent's staged directory is bind-mounted into a sandbox run.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentToolSpec {
    /// Global `npm` packages installed with `--prefix /opt/gshell-agent`.
    #[serde(default)]
    pub npm: Vec<String>,
    /// Architecture-pinned binary downloads staged beneath `/opt/gshell-agent`.
    #[serde(default)]
    pub binaries: Vec<PinnedBinaryTool>,
    /// Host ELF overlays copied into the per-agent staging directory.
    #[serde(default)]
    pub host_overlays: Vec<HostOverlayTool>,
}

/// Digest-pinned OCI base image reference.
///
/// Requires an explicit `sha256:...` manifest digest for reproducible pulls.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaseImageSpec {
    /// OCI registry host (for example `"nvcr.io"` or `"ghcr.io"`).
    pub registry: String,
    /// Repository path on the registry (for example `"nvidia/openshell-community/sandboxes/base"`).
    pub repository: String,
    /// Human-readable tag retained for metadata and logging.
    pub tag: String,
    /// Immutable `sha256:<64-hex>` manifest digest verified during pull.
    pub digest: String,
}

/// External binary tool pinned by version, archive format, and per-arch SHA-256.
///
/// Installed to `install_path` after cryptographic digest verification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinnedBinaryTool {
    /// Logical tool identifier (used by `--only-tool` selective provisioning).
    pub name: String,
    /// Pinned upstream release version string.
    pub version: String,
    /// Target absolute installation path inside the guest rootfs.
    pub install_path: String,
    /// Archive packaging type (`"raw"`, `"tar.gz"`, or `"tar.bz2"`).
    pub archive: String,
    /// Relative path inside an archive to extract when `archive != "raw"`.
    #[serde(default)]
    pub binary_subpath: Option<String>,
    /// Per-architecture download URLs and SHA-256 checksums (`amd64`, `arm64`, etc.).
    #[serde(alias = "platforms")]
    pub targets: BTreeMap<String, ArchAsset>,
}

/// Architecture-specific HTTPS artifact URL and expected SHA-256 digest.
///
/// Both fields are mandatory and validated before provisioning.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArchAsset {
    /// HTTPS download URL for the binary or archive.
    pub url: String,
    /// Expected 64-character hexadecimal SHA-256 digest of the downloaded file.
    pub sha256: String,
}

/// Inline helper script materialized into the guest rootfs.
///
/// Defaults to file mode `"0755"` when `mode` is omitted in YAML.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WrapperScriptSpec {
    /// Logical script name (addressable via `only_tool`).
    pub name: String,
    /// Target absolute path inside the guest rootfs.
    pub install_path: String,
    /// Octal permission mode string (default `"0755"`).
    #[serde(default = "default_script_mode")]
    pub mode: String,
    /// Full script body written verbatim to `install_path`.
    pub content: String,
}

/// Host binary eligible to be copied into the guest rootfs if ELF arch matches.
///
/// Required overlays fail loudly when absent or incompatible (e.g. Mach-O on macOS).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostOverlayTool {
    /// Binary filename searched across host `search_dirs`.
    pub name: String,
    /// Destination absolute path inside the guest rootfs.
    #[serde(alias = "target_path")]
    pub install_path: String,
    /// Whether missing or wrong-architecture binaries abort staging.
    #[serde(default)]
    pub required: bool,
}

/// Returns the default octal permission mode (`"0755"`) for wrapper scripts.
fn default_script_mode() -> String {
    "0755".to_string()
}

/// Checks whether `s` is exactly 64 hexadecimal ASCII characters.
fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Normalizes a host/guest CPU architecture alias into `"amd64"` or `"arm64"`.
pub fn normalize_guest_arch(arch: &str) -> Result<&'static str, String> {
    match arch.trim().to_ascii_lowercase().as_str() {
        "amd64" | "x86_64" => Ok("amd64"),
        "arm64" | "aarch64" => Ok("arm64"),
        other => Err(format!(
            "unsupported guest architecture '{other}' (expected amd64/x86_64 or arm64/aarch64)"
        )),
    }
}

/// Validates an absolute normalized path without `..` traversal.
fn is_clean_abs_path(path: &str) -> bool {
    !path.is_empty()
        && path.starts_with('/')
        && !path.contains("//")
        && path.split('/').all(|s| s != ".." && s != ".")
}

/// Escapes a string using POSIX single-quote rules for safe bash interpolation.
fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Looks up the asset matching `norm_arch` (accepting `x86_64`/`aarch64` aliases).
fn find_arch_asset<'a>(
    targets: &'a BTreeMap<String, ArchAsset>,
    norm_arch: &str,
) -> Option<&'a ArchAsset> {
    if let Some(a) = targets.get(norm_arch) {
        return Some(a);
    }
    let alt = if norm_arch == "amd64" {
        "x86_64"
    } else {
        "aarch64"
    };
    targets.get(alt)
}

/// Appends shell statements to download, SHA-256 verify, and install one binary.
fn append_binary_install_script(
    script: &mut String,
    bin: &PinnedBinaryTool,
    norm_arch: &str,
) -> Result<(), String> {
    let asset = find_arch_asset(&bin.targets, norm_arch).ok_or_else(|| {
        format!(
            "tool '{}' has no target defined for architecture '{norm_arch}'",
            bin.name
        )
    })?;
    let parent = Path::new(&bin.install_path)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "/".to_string());
    let q_label = shell_quote(&format!("{} ({})", bin.name, bin.version));
    let q_install = shell_quote(&bin.install_path);
    let q_parent = shell_quote(&parent);
    let q_url = shell_quote(&asset.url);
    let q_sha = shell_quote(&asset.sha256.to_ascii_lowercase());

    script.push_str(&format!("# Tool: {} ({})\n", bin.name, bin.version));
    script.push_str(&format!(
        "printf '[gshell] Installing %s...\\n' {q_label}\n"
    ));
    script.push_str(&format!("mkdir -p {q_parent}\n"));
    script.push_str("tmp_dl=\"$(mktemp)\"\n");
    script.push_str(&format!("curl -fsSL {q_url} -o \"$tmp_dl\"\n"));
    script.push_str(&format!(
        "if ! printf '%s  %s\\n' {q_sha} \"$tmp_dl\" | sha256sum -c -; then\n"
    ));
    script.push_str("  actual_sha=\"$(sha256sum \"$tmp_dl\" | awk '{print $1}')\"\n");
    script.push_str(&format!(
        "  printf '[gshell] ERROR: sha256 mismatch for %s (%s): expected %s, got %s\\n' {q_label} {q_url} {q_sha} \"$actual_sha\" >&2\n"
    ));
    script.push_str("  rm -f \"$tmp_dl\"\n");
    script.push_str("  exit 1\n");
    script.push_str("fi\n");

    match bin.archive.as_str() {
        "raw" => {
            script.push_str(&format!("install -m 0755 \"$tmp_dl\" {q_install}\n"));
            script.push_str("rm -f \"$tmp_dl\"\n");
        }
        "tar.gz" | "tar.bz2" => {
            let tar_flag = if bin.archive == "tar.gz" {
                "-xzf"
            } else {
                "-xjf"
            };
            let subpath = bin
                .binary_subpath
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&bin.name);
            let q_sub = shell_quote(subpath.trim_start_matches("./"));
            script.push_str("tmp_ext=\"$(mktemp -d)\"\n");
            script.push_str(&format!("tar {tar_flag} \"$tmp_dl\" -C \"$tmp_ext\"\n"));
            script.push_str(&format!(
                "install -m 0755 \"$tmp_ext/\"{q_sub} {q_install}\n"
            ));
            script.push_str("rm -rf \"$tmp_dl\" \"$tmp_ext\"\n");
        }
        other => {
            return Err(format!(
                "tool '{}' has unsupported archive format '{other}'",
                bin.name
            ));
        }
    }
    Ok(())
}

/// Appends shell statements to write and chmod one wrapper script cleanly.
fn append_wrapper_script(script: &mut String, ws: &WrapperScriptSpec) {
    let parent = Path::new(&ws.install_path)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "/".to_string());
    let mut eof_marker = "__GSHELL_WRAPPER_EOF__".to_string();
    while ws.content.contains(&eof_marker) {
        eof_marker.push_str("_X");
    }
    script.push_str(&format!("# Wrapper script: {}\n", ws.name));
    script.push_str(&format!("mkdir -p {}\n", shell_quote(&parent)));
    script.push_str(&format!(
        "cat <<'{eof_marker}' > {}\n",
        shell_quote(&ws.install_path)
    ));
    script.push_str(&ws.content);
    if !ws.content.ends_with('\n') {
        script.push('\n');
    }
    script.push_str(&format!("{eof_marker}\n"));
    script.push_str(&format!(
        "chmod {} {}\n",
        shell_quote(&ws.mode),
        shell_quote(&ws.install_path)
    ));
}

impl ToolsManifest {
    /// Parses a [`ToolsManifest`] from a YAML string.
    ///
    /// Uses the workspace YAML parser and maps schema errors to descriptive strings.
    pub fn from_yaml_str(raw: &str) -> Result<Self, String> {
        let val = parse_yaml(raw).map_err(|e| format!("failed to parse tools YAML: {e}"))?;
        serde_json::from_value(val).map_err(|e| format!("invalid tools manifest schema: {e}"))
    }

    /// Reads and parses a [`ToolsManifest`] from disk without extra overlays.
    ///
    /// Resolves any `extends:` chains declared inside `path` and fails loudly on
    /// I/O errors or malformed YAML/schema definitions.
    pub fn from_yaml_file(path: &Path) -> Result<Self, String> {
        Self::load_with_overlays(path, &[])
    }

    /// Reads `path` and merges `overlays` in order using [`crate::layering::merge_tools_values`].
    ///
    /// Each file may declare `extends:` parent chains.
    pub fn load_with_overlays(path: &Path, overlays: &[PathBuf]) -> Result<Self, String> {
        let val = crate::layering::load_layered_yaml(
            path,
            overlays,
            crate::layering::merge_tools_values,
        )?;
        serde_json::from_value(val).map_err(|e| format!("invalid tools manifest schema: {e}"))
    }

    /// Validates manifest schema, digest formats, HTTPS URLs, paths, and file modes.
    ///
    /// Returns `Ok(())` when every check passes or `Err(errors)` enumerating issues.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();

        if self.version != 1 {
            errors.push(format!(
                "unsupported tools manifest version {} (expected 1)",
                self.version
            ));
        }

        if self.base_image.registry.trim().is_empty() {
            errors.push("base_image.registry must not be empty".to_string());
        }
        if self.base_image.repository.trim().is_empty() {
            errors.push("base_image.repository must not be empty".to_string());
        }
        if self.base_image.tag.trim().is_empty() {
            errors.push("base_image.tag must not be empty".to_string());
        }
        match self.base_image.digest.strip_prefix("sha256:") {
            Some(hex) if is_hex64(hex) => {}
            _ => errors.push(format!(
                "base_image.digest '{}' must be 'sha256:<64 hex chars>'",
                self.base_image.digest
            )),
        }

        for (idx, bin) in self.binaries.iter().enumerate() {
            validate_binary_tool(&format!("binaries[{idx}]"), bin, &mut errors);
        }

        for (idx, ws) in self.wrapper_scripts.iter().enumerate() {
            if ws.name.trim().is_empty() {
                errors.push(format!("wrapper_scripts[{idx}].name must not be empty"));
            }
            if !is_clean_abs_path(&ws.install_path) {
                errors.push(format!(
                    "wrapper_scripts[{idx}].install_path '{}' must be a normalized absolute path",
                    ws.install_path
                ));
            }
            let valid_mode = (3..=4).contains(&ws.mode.len())
                && ws.mode.chars().all(|c| ('0'..='7').contains(&c));
            if !valid_mode {
                errors.push(format!(
                    "wrapper_scripts[{idx}].mode '{}' must be a 3-4 digit octal mode",
                    ws.mode
                ));
            }
        }

        validate_overlay_list("host_overlays", &self.host_overlays, &mut errors);

        for (agent_name, spec) in &self.agents {
            if AgentKind::parse(agent_name).is_err() {
                errors.push(format!(
                    "agents.{agent_name}: unknown agent name (expected built-in or installed harness)"
                ));
            }
            for (idx, pkg) in spec.npm.iter().enumerate() {
                if pkg.trim().is_empty() {
                    errors.push(format!("agents.{agent_name}.npm[{idx}] must not be empty"));
                }
            }
            for (idx, bin) in spec.binaries.iter().enumerate() {
                validate_binary_tool(
                    &format!("agents.{agent_name}.binaries[{idx}]"),
                    bin,
                    &mut errors,
                );
            }
            validate_overlay_list(
                &format!("agents.{agent_name}.host_overlays"),
                &spec.host_overlays,
                &mut errors,
            );
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Renders a provisioning script installing only `agent`'s npm/binary tools into `/opt/gshell-agent`.
    ///
    /// Returns `Ok(None)` when `agent` has no entry or declares no `npm`/`binaries` items.
    pub fn render_agent_provision_script(
        &self,
        agent: &AgentKind,
        guest_arch: &str,
    ) -> Result<Option<String>, String> {
        let norm_arch = normalize_guest_arch(guest_arch)?;
        let Some(spec) = self.agents.get(agent.as_str()) else {
            return Ok(None);
        };
        if spec.npm.is_empty() && spec.binaries.is_empty() {
            return Ok(None);
        }

        let q_prefix = shell_quote(GUEST_AGENT_MOUNT_DIR);
        let mut script = format!(
            "#!/usr/bin/env bash\nset -euo pipefail\n\nmkdir -p {}/bin\n\n",
            GUEST_AGENT_MOUNT_DIR
        );

        if !spec.npm.is_empty() {
            let pkgs: Vec<String> = spec.npm.iter().map(|p| shell_quote(p)).collect();
            script.push_str("export NPM_CONFIG_CACHE=/tmp/npm-cache\n");
            script.push_str(&format!(
                "npm install -g --prefix {q_prefix} {}\n\n",
                pkgs.join(" ")
            ));
        }

        for bin in &spec.binaries {
            let mut staged = bin.clone();
            if !staged.install_path.starts_with(GUEST_AGENT_MOUNT_DIR) {
                staged.install_path = format!(
                    "{}/{}",
                    GUEST_AGENT_MOUNT_DIR,
                    staged.install_path.trim_start_matches('/')
                );
            }
            append_binary_install_script(&mut script, &staged, norm_arch)?;
            script.push('\n');
        }

        Ok(Some(script))
    }

    /// Generates a deterministic `set -euo pipefail` provisioning bash script.
    ///
    /// When `only_tool` is `Some(name)`, renders only that binary or wrapper
    /// script and fails loudly if `name` is not declared in the manifest.
    pub fn render_provision_script(
        &self,
        guest_arch: &str,
        only_tool: Option<&str>,
    ) -> Result<String, String> {
        let norm_arch = normalize_guest_arch(guest_arch)?;
        let mut script = String::from("#!/usr/bin/env bash\nset -euo pipefail\n\n");

        if let Some(target_name) = only_tool {
            if let Some(bin) = self.binaries.iter().find(|b| b.name == target_name) {
                append_binary_install_script(&mut script, bin, norm_arch)?;
                return Ok(script);
            }
            if let Some(ws) = self.wrapper_scripts.iter().find(|w| w.name == target_name) {
                append_wrapper_script(&mut script, ws);
                return Ok(script);
            }
            return Err(format!(
                "tool '{target_name}' not found in tools manifest binaries or wrapper_scripts"
            ));
        }

        // Pre-create standard mountpoints so read_only_root sandboxes never hit EROFS.
        script.push_str("mkdir -p /workspace /sandbox /mnt /run/gshell /opt/gshell-agent\n\n");

        if !self.apt.is_empty() {
            let pkgs: Vec<String> = self.apt.iter().map(|p| shell_quote(p)).collect();
            script.push_str("export DEBIAN_FRONTEND=noninteractive\n");
            script.push_str("apt-get update\n");
            script.push_str(&format!(
                "apt-get install -y --no-install-recommends {}\n\n",
                pkgs.join(" ")
            ));
        }

        if !self.pip.is_empty() {
            let pkgs: Vec<String> = self.pip.iter().map(|p| shell_quote(p)).collect();
            script.push_str(&format!(
                "python3 -m pip install --no-cache-dir --break-system-packages {}\n\n",
                pkgs.join(" ")
            ));
        }

        if !self.npm.is_empty() {
            let pkgs: Vec<String> = self.npm.iter().map(|p| shell_quote(p)).collect();
            script.push_str("export NPM_CONFIG_CACHE=/tmp/npm-cache\n");
            script.push_str(&format!(
                "npm install -g --no-audit --no-fund {}\n\n",
                pkgs.join(" ")
            ));
        }

        for bin in &self.binaries {
            append_binary_install_script(&mut script, bin, norm_arch)?;
            script.push('\n');
        }

        for ws in &self.wrapper_scripts {
            append_wrapper_script(&mut script, ws);
            script.push('\n');
        }

        Ok(script)
    }
}

/// Inspects the first 20 bytes of `binary_path` to verify a Linux ELF header for `expected_arch`.
///
/// Returns `Ok(false)` for Mach-O executables, shell scripts, truncated files,
/// or ELF binaries targeting a different CPU architecture.
pub fn verify_linux_elf_arch(binary_path: &Path, expected_arch: &str) -> Result<bool, String> {
    let norm = normalize_guest_arch(expected_arch)?;
    let expected_machine: u16 = match norm {
        "amd64" => 0x003E,
        "arm64" => 0x00B7,
        _ => unreachable!(),
    };

    let mut file = File::open(binary_path)
        .map_err(|e| format!("failed to open {}: {e}", binary_path.display()))?;
    let mut header = [0u8; 20];
    let mut read_total = 0usize;
    while read_total < header.len() {
        let n = file
            .read(&mut header[read_total..])
            .map_err(|e| format!("failed to read {}: {e}", binary_path.display()))?;
        if n == 0 {
            return Ok(false);
        }
        read_total += n;
    }

    if &header[0..4] != b"\x7fELF" {
        return Ok(false);
    }
    // EI_CLASS: 1 = ELFCLASS32, 2 = ELFCLASS64.
    if header[4] != 1 && header[4] != 2 {
        return Ok(false);
    }
    // EI_DATA: 1 = little-endian, 2 = big-endian.
    let e_machine = match header[5] {
        1 => u16::from_le_bytes([header[18], header[19]]),
        2 => u16::from_be_bytes([header[18], header[19]]),
        _ => return Ok(false),
    };

    Ok(e_machine == expected_machine)
}

/// Validates one pinned binary download tool entry.
fn validate_binary_tool(prefix: &str, bin: &PinnedBinaryTool, errors: &mut Vec<String>) {
    if bin.name.trim().is_empty() {
        errors.push(format!("{prefix}.name must not be empty"));
    }
    if bin.version.trim().is_empty() {
        errors.push(format!("{prefix}.version must not be empty"));
    }
    if !is_clean_abs_path(&bin.install_path) {
        errors.push(format!(
            "{prefix}.install_path '{}' must be a normalized absolute path",
            bin.install_path
        ));
    }
    if !matches!(bin.archive.as_str(), "raw" | "tar.gz" | "tar.bz2") {
        errors.push(format!(
            "{prefix}.archive '{}' must be one of raw, tar.gz, tar.bz2",
            bin.archive
        ));
    }
    if bin.targets.is_empty() {
        errors.push(format!("{prefix}.targets must not be empty"));
    }
    for (arch, asset) in &bin.targets {
        if normalize_guest_arch(arch).is_err() {
            errors.push(format!(
                "{prefix}.targets['{arch}']: unsupported architecture"
            ));
        }
        if !asset.url.starts_with("https://") {
            errors.push(format!(
                "{prefix}.targets['{arch}'].url '{}' must use https://",
                asset.url
            ));
        }
        if !is_hex64(&asset.sha256) {
            errors.push(format!(
                "{prefix}.targets['{arch}'].sha256 '{}' must be 64 hex chars",
                asset.sha256
            ));
        }
    }
}

/// Validates a slice of host overlay entries.
fn validate_overlay_list(prefix: &str, overlays: &[HostOverlayTool], errors: &mut Vec<String>) {
    for (idx, ov) in overlays.iter().enumerate() {
        if ov.name.trim().is_empty() {
            errors.push(format!("{prefix}[{idx}].name must not be empty"));
        }
        if !is_clean_abs_path(&ov.install_path) {
            errors.push(format!(
                "{prefix}[{idx}].install_path '{}' must be a normalized absolute path",
                ov.install_path
            ));
        }
    }
}

/// Copies matching Linux ELF host binaries from `overlays` into `dest_root`.
fn stage_overlay_list(
    overlays: &[HostOverlayTool],
    dest_root: &Path,
    norm_arch: &str,
    search_dirs: &[PathBuf],
) -> Result<Vec<String>, String> {
    let mut summary = Vec::new();

    for overlay in overlays {
        let mut staged_from: Option<PathBuf> = None;

        for dir in search_dirs {
            let candidate = dir.join(&overlay.name);
            if !candidate.is_file() {
                continue;
            }
            if verify_linux_elf_arch(&candidate, norm_arch)? {
                staged_from = Some(candidate);
                break;
            }
        }

        if let Some(src) = staged_from {
            let rel_dest = overlay.install_path.trim_start_matches('/');
            if rel_dest.is_empty() {
                return Err(format!(
                    "invalid host overlay install_path '{}' for '{}'",
                    overlay.install_path, overlay.name
                ));
            }
            let dest = dest_root.join(rel_dest);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "failed to create overlay parent dir {}: {e}",
                        parent.display()
                    )
                })?;
            }
            fs::copy(&src, &dest).map_err(|e| {
                format!(
                    "failed to copy host overlay {} -> {}: {e}",
                    src.display(),
                    dest.display()
                )
            })?;
            #[cfg(unix)]
            fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("failed to set mode 0755 on {}: {e}", dest.display()))?;
            let msg = format!(
                "staged {} ({norm_arch}) from {} -> {}",
                overlay.name,
                src.display(),
                dest.display()
            );
            tracing::info!(tool = %overlay.name, arch = %norm_arch, dest = %dest.display(), "staged host overlay");
            summary.push(msg);
        } else if overlay.required {
            return Err(format!(
                "required host overlay '{}' for guest arch '{norm_arch}' not found in search dirs",
                overlay.name
            ));
        } else {
            let msg = format!(
                "skipped optional host overlay {} (no matching {norm_arch} ELF binary found)",
                overlay.name
            );
            tracing::info!(tool = %overlay.name, arch = %norm_arch, "skipped missing optional host overlay");
            summary.push(msg);
        }
    }

    Ok(summary)
}

/// Copies matching Linux ELF host binaries into `rootfs_dir` under their target paths.
///
/// Fails loudly if a `required: true` overlay cannot be found with a matching
/// ELF architecture in `search_dirs`.
pub fn stage_host_overlays(
    manifest: &ToolsManifest,
    rootfs_dir: &Path,
    guest_arch: &str,
    search_dirs: &[PathBuf],
) -> Result<Vec<String>, String> {
    let norm_arch = normalize_guest_arch(guest_arch)?;
    stage_overlay_list(&manifest.host_overlays, rootfs_dir, norm_arch, search_dirs)
}

/// Copies matching Linux ELF host overlays declared for `agent` into `agent_stage_dir`.
///
/// Returns an empty list when `agent` has no entry or no `host_overlays`.
pub fn stage_agent_host_overlays(
    manifest: &ToolsManifest,
    agent: &AgentKind,
    agent_stage_dir: &Path,
    guest_arch: &str,
    search_dirs: &[PathBuf],
) -> Result<Vec<String>, String> {
    let norm_arch = normalize_guest_arch(guest_arch)?;
    let Some(spec) = manifest.agents.get(agent.as_str()) else {
        return Ok(Vec::new());
    };
    if spec.host_overlays.is_empty() {
        return Ok(Vec::new());
    }
    stage_overlay_list(&spec.host_overlays, agent_stage_dir, norm_arch, search_dirs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_capability_token;

    fn sample_tools_yaml() -> &'static str {
        r#"
version: 1
base_image:
  registry: nvcr.io
  repository: nvidia/openshell-community/sandboxes/base
  tag: v0.1.0
  digest: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
apt:
  - curl
  - git
pip:
  - httpx
npm:
  - "@anthropic-ai/claude-code"
binaries:
  - name: ripgrep
    version: 14.1.0
    install_path: /usr/local/bin/rg
    archive: tar.gz
    binary_subpath: ripgrep-14.1.0-x86_64-unknown-linux-musl/rg
    targets:
      amd64:
        url: https://example.com/rg-amd64.tar.gz
        sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      arm64:
        url: https://example.com/rg-arm64.tar.gz
        sha256: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
wrapper_scripts:
  - name: agent-env
    install_path: /usr/local/bin/agent-env
    mode: "0755"
    content: |
      #!/usr/bin/env sh
      exec env "$@"
host_overlays:
  - name: gshell-guest
    install_path: /usr/local/bin/gshell-guest
    required: true
  - name: optional-helper
    install_path: /usr/local/bin/optional-helper
    required: false
"#
    }

    fn make_elf_header(class: u8, endian: u8, machine: u16) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = class;
        buf[5] = endian;
        buf[6] = 1;
        let m_bytes = if endian == 2 {
            machine.to_be_bytes()
        } else {
            machine.to_le_bytes()
        };
        buf[18] = m_bytes[0];
        buf[19] = m_bytes[1];
        buf
    }

    #[test]
    fn test_tools_manifest_validate_and_render_script() {
        let manifest = ToolsManifest::from_yaml_str(sample_tools_yaml()).expect("parse tools");
        manifest.validate().expect("validate tools");

        let full = manifest
            .render_provision_script("x86_64", None)
            .expect("render full");
        assert!(full.contains("set -euo pipefail"));
        assert!(full.contains("mkdir -p /workspace /sandbox /mnt /run/gshell /opt/gshell-agent"));
        assert!(full.contains("apt-get install -y --no-install-recommends 'curl' 'git'"));
        assert!(full.contains("--break-system-packages 'httpx'"));
        assert!(full.contains("export NPM_CONFIG_CACHE=/tmp/npm-cache"));
        assert!(full.contains("npm install -g --no-audit --no-fund '@anthropic-ai/claude-code'"));
        assert!(full.contains("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        assert!(full.contains("[gshell] Installing %s...\\n' 'ripgrep (14.1.0)'"));
        assert!(full.contains("sha256 mismatch for %s"));
        assert!(full.contains("exit 1"));
        assert!(full.contains("chmod '0755' '/usr/local/bin/agent-env'"));

        let only = manifest
            .render_provision_script("aarch64", Some("ripgrep"))
            .expect("render only ripgrep");
        assert!(!only.contains("apt-get"));
        assert!(only.contains("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));

        let unknown = manifest.render_provision_script("amd64", Some("missing-tool"));
        assert!(unknown.is_err());
    }

    #[test]
    fn test_verify_elf_arch_and_stage_host_overlays() {
        let dir = std::env::temp_dir().join(format!(
            "gshell-tools-test-{}",
            generate_capability_token().expect("rand")
        ));
        let host_bin_macho = dir.join("host_macho");
        let host_bin_elf = dir.join("host_elf");
        let rootfs = dir.join("rootfs");
        fs::create_dir_all(&host_bin_macho).expect("mkdir macho");
        fs::create_dir_all(&host_bin_elf).expect("mkdir elf");
        fs::create_dir_all(&rootfs).expect("mkdir rootfs");

        // Mach-O 64-bit magic (0xFEEDFACF little endian) should return Ok(false).
        let macho_guest = host_bin_macho.join("gshell-guest");
        fs::write(
            &macho_guest,
            [
                0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        )
        .expect("write macho");
        assert!(!verify_linux_elf_arch(&macho_guest, "amd64").expect("check macho"));

        // Linux amd64 ELF (e_machine = 0x3E) and arm64 ELF (e_machine = 0xB7).
        let elf_amd64 = host_bin_elf.join("gshell-guest");
        fs::write(&elf_amd64, make_elf_header(2, 1, 0x003E)).expect("write elf amd64");
        assert!(verify_linux_elf_arch(&elf_amd64, "x86_64").expect("amd64 match"));
        assert!(!verify_linux_elf_arch(&elf_amd64, "arm64").expect("arm64 mismatch"));

        let elf_arm64 = host_bin_elf.join("arm64-guest");
        fs::write(&elf_arm64, make_elf_header(2, 1, 0x00B7)).expect("write elf arm64");
        assert!(verify_linux_elf_arch(&elf_arm64, "aarch64").expect("arm64 match"));

        let manifest = ToolsManifest::from_yaml_str(sample_tools_yaml()).expect("parse");
        let summary = stage_host_overlays(
            &manifest,
            &rootfs,
            "amd64",
            &[host_bin_macho.clone(), host_bin_elf.clone()],
        )
        .expect("stage overlays");
        assert_eq!(summary.len(), 2);
        assert!(rootfs.join("usr/local/bin/gshell-guest").is_file());

        // Missing required overlay must fail loudly.
        let err = stage_host_overlays(&manifest, &rootfs, "arm64", &[host_bin_macho])
            .expect_err("missing required overlay should fail");
        assert!(err.contains("required host overlay 'gshell-guest'"));

        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn test_tools_validation_errors() {
        let bad = r#"
version: 9
base_image:
  registry: ""
  repository: foo/bar
  tag: ""
  digest: sha256:short
binaries:
  - name: tool
    version: "1.0"
    install_path: relative/bin
    archive: zip
    targets:
      amd64:
        url: http://insecure.example.com/a
        sha256: nothex
wrapper_scripts:
  - name: ws
    install_path: /usr/../etc/ws
    mode: "999"
    content: echo hi
"#;
        let m = ToolsManifest::from_yaml_str(bad).expect("parse");
        let errs = m.validate().expect_err("should fail");
        assert!(errs.iter().any(|e| e.contains("version 9")));
        assert!(errs.iter().any(|e| e.contains("base_image.registry")));
        assert!(errs.iter().any(|e| e.contains("base_image.digest")));
        assert!(errs.iter().any(|e| e.contains("install_path")));
        assert!(errs.iter().any(|e| e.contains("archive 'zip'")));
        assert!(errs.iter().any(|e| e.contains("https://")));
        assert!(errs.iter().any(|e| e.contains("64 hex chars")));
        assert!(errs.iter().any(|e| e.contains("octal mode")));
    }

    #[test]
    fn test_parse_and_validate_repo_config_tools_yaml() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/config/gshell/tools.yaml");
        let manifest = ToolsManifest::from_yaml_file(&path).expect("parse minimal tools.yaml");
        manifest.validate().expect("validate minimal tools.yaml");
        assert!(manifest.pip.is_empty());
        assert_eq!(
            manifest.npm,
            vec![
                "@anthropic-ai/claude-code".to_string(),
                "@openai/codex".to_string()
            ]
        );
        assert!(manifest.binaries.is_empty());
        assert!(manifest.wrapper_scripts.is_empty());
        assert!(
            manifest
                .host_overlays
                .iter()
                .any(|o| o.name == "gshell-guest" && o.required)
        );
        assert!(
            manifest
                .host_overlays
                .iter()
                .any(|o| o.name == "gshell-safe-fetch-mcp" && !o.required)
        );
        assert!(
            manifest
                .host_overlays
                .iter()
                .any(|o| o.name == "agy" && !o.required)
        );
        assert!(
            manifest
                .host_overlays
                .iter()
                .any(|o| o.name == "opencode" && !o.required)
        );
        assert!(manifest.agents.is_empty());
        let base_script = manifest
            .render_provision_script("amd64", None)
            .expect("render base script");
        assert!(base_script.contains("export NPM_CONFIG_CACHE=/tmp/npm-cache"));
        assert!(base_script.contains(
            "npm install -g --no-audit --no-fund '@anthropic-ai/claude-code' '@openai/codex'"
        ));
        assert!(
            manifest
                .render_agent_provision_script(&AgentKind::Agy, "amd64")
                .expect("render agy")
                .is_none()
        );

        let profile_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/config/gshell/profiles/penguintech/tools.yaml");
        let layered =
            ToolsManifest::load_with_overlays(&path, &[profile_path]).expect("parse layered");
        layered.validate().expect("validate layered tools.yaml");
        let script = layered
            .render_provision_script("amd64", None)
            .expect("render layered script");
        assert!(script.contains("/usr/local/bin/hadolint"));
        assert!(script.contains("/usr/local/bin/trivy"));
        assert!(layered.pip.contains(&"checkov".to_string()));
        assert!(layered.wrapper_scripts.iter().any(|w| w.name == "docker"));
        assert!(layered.wrapper_scripts.iter().any(|w| w.name == "buildctl"));
        assert!(layered.host_overlays.iter().any(|o| o.name == "aia"));
        assert!(layered.host_overlays.iter().any(|o| o.name == "penguin"));
    }

    #[test]
    fn test_agents_validation_and_stage_agent_host_overlays() {
        let bad = r#"
version: 1
base_image:
  registry: nvcr.io
  repository: nvidia/base/ubuntu
  tag: "24.04"
  digest: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
agents:
  bogus:
    npm: [""]
    host_overlays:
      - name: ""
        target_path: relative/bin
"#;
        let m = ToolsManifest::from_yaml_str(bad).expect("parse bad agents");
        let errs = m.validate().expect_err("must reject bad agents");
        assert!(errs.iter().any(|e| e.contains("unknown agent name")));
        assert!(errs.iter().any(|e| e.contains("npm[0]")));
        assert!(errs.iter().any(|e| e.contains("host_overlays[0].name")));
        assert!(errs.iter().any(|e| e.contains("install_path")));

        let ok_yaml = r#"
version: 1
base_image:
  registry: nvcr.io
  repository: nvidia/base/ubuntu
  tag: "24.04"
  digest: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
agents:
  agy:
    host_overlays:
      - name: agy
        target_path: /bin/agy
        required: false
"#;
        let ok = ToolsManifest::from_yaml_str(ok_yaml).expect("parse ok agents");
        ok.validate().expect("valid ok agents");

        let dir = std::env::temp_dir().join(format!(
            "gshell-agent-overlay-{}",
            generate_capability_token().expect("rand")
        ));
        let host_bin = dir.join("host");
        let stage = dir.join("stage-agy");
        fs::create_dir_all(&host_bin).expect("mkdir host");
        fs::create_dir_all(&stage).expect("mkdir stage");
        fs::write(host_bin.join("agy"), make_elf_header(2, 1, 0x003E)).expect("write agy");

        let summary = stage_agent_host_overlays(&ok, &AgentKind::Agy, &stage, "amd64", &[host_bin])
            .expect("stage agy");
        assert_eq!(summary.len(), 1);
        assert!(stage.join("bin/agy").is_file());

        fs::remove_dir_all(&dir).expect("cleanup");
    }
}
