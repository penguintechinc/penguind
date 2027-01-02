//! Multi-arch resolver for Windows-installed apps executed inside WSL gVisor.
//!
//! Supports three execution strategies without installing target apps into WSL:
//! - `PortableBundle` (1): Windows `.cmd`/`.bat` shims or `.js`/`.py` bundles run
//!   via sandbox `node`/`python3` from a read-only DrvFS mount.
//! - `ManagedAgentElf` (2): Known coding agents (`claude`, `codex`, `agy`,
//!   `opencode`) paired with the user's Windows state directories.
//! - `WinePe64` (3): Native Windows PE32/PE32+ executables (`x86`, `x86_64`,
//!   `arm64`/`arm64ec`) launched inside `runsc` via `wine`/`wine64`/`box64`.

use crate::winpath::{
    WinPath, check_wsl_or_drvfs_mount_path, drvfs_to_win_path, is_bare_orca_guarded_win_path,
    is_sensitive_windows_path, normalize_posix_guest_path, parse_wsl_unc_path,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Guest mount point for Windows application directories in `WinePe64` mode.
pub const GUEST_WINAPP_MOUNT: &str = "/run/gwshell/winapp";

/// Windows host CPU architecture (`x86_64`/`AMD64` or `arm64`/`ARM64`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostArch {
    X86_64 = 1,
    Arm64 = 2,
}

impl HostArch {
    /// Returns the canonical architecture label used by CLI output and scripts.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Arm64 => "arm64",
        }
    }

    /// Parses a host architecture string (`amd64`, `x86_64`, `arm64`, `aarch64`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "amd64" | "x86_64" | "x64" => Ok(Self::X86_64),
            "arm64" | "aarch64" => Ok(Self::Arm64),
            other => Err(format!(
                "unsupported Windows host architecture '{other}' (expected x86_64 or arm64)"
            )),
        }
    }
}

/// Detects the native Windows host architecture, preferring `PROCESSOR_ARCHITEW6432`.
///
/// Checking `PROCESSOR_ARCHITEW6432` first avoids misidentifying a Windows 11
/// ARM64 machine as `x86_64` when launched from an x64-emulated parent process.
pub fn detect_windows_host_arch(
    processor_arch: Option<&str>,
    arch_w6432: Option<&str>,
    fallback: &str,
) -> Result<HostArch, String> {
    if let Some(w64) = arch_w6432.map(str::trim).filter(|s| !s.is_empty()) {
        return HostArch::parse(w64);
    }
    if let Some(pa) = processor_arch.map(str::trim).filter(|s| !s.is_empty()) {
        return HostArch::parse(pa);
    }
    HostArch::parse(fallback)
}

/// Portable Executable (PE) CPU architecture read from COFF headers.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeArch {
    X86 = 1,
    X86_64 = 2,
    Arm64 = 3,
}

impl PeArch {
    /// Returns the human-readable PE architecture string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::Arm64 => "arm64",
        }
    }
}

/// Runner strategy for `x86_64` Windows PE binaries on an `arm64` WSL host.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Arm64X64Runner {
    #[default]
    Box64 = 1,
    WineWoW64 = 2,
}

/// Sandbox execution strategy selected for a resolved Windows or WSL application.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionKind {
    PortableBundle = 1,
    ManagedAgentElf = 2,
    WinePe64 = 3,
    WslNative = 4,
}

/// Preferred target environment when resolving commands.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TargetEnv {
    #[default]
    Auto = 1,
    Windows = 2,
    Wsl = 3,
}

impl TargetEnv {
    /// Parses a target environment flag (`auto`, `windows`, `wsl`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "windows" | "win" | "win11" => Ok(Self::Windows),
            "wsl" | "wsl2" | "wsl3" | "linux" => Ok(Self::Wsl),
            other => Err(format!(
                "invalid --target-env '{other}' (expected auto, windows, or wsl)"
            )),
        }
    }
}

/// Bind-mount access mode passed to `gshell run --mount`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MountMode {
    ReadOnly = 1,
    ReadWrite = 2,
}

impl MountMode {
    /// Returns the `gshell --mount` mode suffix (`"ro"` or `"rw"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "ro",
            Self::ReadWrite => "rw",
        }
    }
}

/// Host-to-guest bind mount emitted for `gshell run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountSpec {
    /// WSL source path (typically `/mnt/<drive>/...`).
    pub source_wsl: String,
    /// Guest path inside `runsc`.
    pub guest_path: String,
    /// Read-only or read-write access flag.
    pub mode: MountMode,
}

impl MountSpec {
    /// Formats this mount as `<src>:<guest>:<mode>` for `gshell --mount`.
    pub fn to_cli_spec(&self) -> String {
        format!(
            "{}:{}:{}",
            self.source_wsl,
            self.guest_path,
            self.mode.as_str()
        )
    }
}

/// Script target extracted from a Windows `.cmd` / `.bat` shim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CmdShimTarget {
    /// Runtime executed inside gVisor (`"node"` or `"python3"`).
    pub runtime: String,
    /// Resolved Windows script entrypoint path.
    pub script_path: WinPath,
    /// Read-only Windows directory mounted into the sandbox.
    pub mount_dir: WinPath,
}

/// Input parameters for [`resolve_windows_app`].
#[derive(Debug, Clone)]
pub struct ResolveRequest {
    /// Command name (`claude`, `codex`, `agy`, `opencode`) or explicit Windows path.
    pub command: String,
    /// Optional explicit agent override (`--agent`).
    pub agent_hint: Option<String>,
    /// Windows host architecture (`x86_64` or `arm64`).
    pub host_arch: HostArch,
    /// WSL DrvFS mount root (normally `"/mnt"`).
    pub wsl_mount_root: String,
    /// Optional Windows filesystem root mapping for Linux tests (maps `C:\foo` -> `<root>/c/foo`).
    pub win_fs_root: Option<PathBuf>,
    /// `%USERPROFILE%` path on Windows.
    pub user_profile: Option<WinPath>,
    /// `%APPDATA%` path on Windows.
    pub appdata: Option<WinPath>,
    /// `%LOCALAPPDATA%` path on Windows.
    pub local_appdata: Option<WinPath>,
    /// `%ProgramFiles%` path on Windows.
    pub program_files: Option<WinPath>,
    /// `%ProgramFiles(x86)%` path on Windows.
    pub program_files_x86: Option<WinPath>,
    /// Windows `PATH` entries used when resolving bare command names.
    pub path_entries: Vec<String>,
    /// Whether the Wine PE runner feature flag is enabled.
    pub wine_enabled: bool,
    /// Whether the user explicitly opted into experimental Wine PE execution.
    pub experimental_wine: bool,
    /// Target WSL distribution name used to reject cross-distro UNC paths.
    pub target_distro: Option<String>,
    /// Runner used for `x86_64` PE binaries on an `arm64` WSL host.
    pub arm64_x64_runner: Arm64X64Runner,
    /// Preferred target environment (`auto`, `windows`, or `wsl`).
    pub target_env: TargetEnv,
}

fn validate_windows_mount_dir(dir: &WinPath, req: &ResolveRequest) -> Result<(), String> {
    if let Some(reason) = is_sensitive_windows_path(
        dir,
        req.user_profile.as_ref(),
        req.appdata.as_ref(),
        req.local_appdata.as_ref(),
    ) {
        return Err(format!(
            "refusing to mount sensitive Windows directory {dir}: {reason}"
        ));
    }
    if is_bare_orca_guarded_win_path(dir, req.appdata.as_ref()) {
        return Err(format!(
            "refusing to mount bare Orca directory {dir}: bare_orca_root_denied"
        ));
    }
    Ok(())
}

/// Fully resolved sandbox launch plan for one Windows-installed application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedWinApp {
    /// Selected execution strategy.
    pub kind: ExecutionKind,
    /// Canonical agent name when matched (`claude`, `codex`, `agy`, `opencode`).
    pub agent: Option<String>,
    /// Resolved Windows source path (shim or executable), if located on disk.
    pub source_win_path: Option<String>,
    /// Detected PE architecture for `WinePe64` executables.
    pub pe_arch: Option<PeArch>,
    /// Deduplicated bind mounts required inside `runsc`.
    pub mounts: Vec<MountSpec>,
    /// Environment variables set inside the guest (never secret values).
    pub guest_env: BTreeMap<String, String>,
    /// Guest argv executed by `gshell run ... -- <guest_cmd...>`.
    pub guest_cmd: Vec<String>,
}

/// Parses a Windows `.cmd` / `.bat` shim to extract its JS/Python script entrypoint.
pub fn parse_cmd_shim(contents: &str, shim_dir_win: &str) -> Option<CmdShimTarget> {
    let base_dir = WinPath::parse(shim_dir_win).ok()?;
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('@') && line.to_ascii_lowercase().starts_with("@echo")
        {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let runtime = if lower.contains("python") {
            "python3"
        } else {
            "node"
        };
        for token in split_cmd_tokens(line) {
            let unquoted = token.trim_matches('"').trim_matches('\'');
            let rel_opt = unquoted
                .strip_prefix("%~dp0")
                .or_else(|| unquoted.strip_prefix("%dp0%"))
                .or_else(|| unquoted.strip_prefix("%~dp0\\"))
                .or_else(|| unquoted.strip_prefix("%dp0%\\"));
            let candidate_path = if let Some(rel) = rel_opt {
                base_dir.join_rel(rel).ok()
            } else {
                WinPath::parse(unquoted).ok()
            };
            let Some(script_path) = candidate_path else {
                continue;
            };
            let Some(ext) = script_path.extension_lower() else {
                continue;
            };
            if matches!(ext.as_str(), "js" | "mjs" | "cjs" | "py") {
                let mount_dir = derive_bundle_mount_dir(&script_path, &base_dir);
                return Some(CmdShimTarget {
                    runtime: runtime.to_string(),
                    script_path,
                    mount_dir,
                });
            }
        }
    }
    None
}

fn split_cmd_tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    for ch in line.chars() {
        match ch {
            '"' => {
                in_quote = !in_quote;
                cur.push(ch);
            }
            c if c.is_ascii_whitespace() && !in_quote => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn derive_bundle_mount_dir(script_path: &WinPath, shim_dir: &WinPath) -> WinPath {
    if script_path.starts_with_ci(shim_dir)
        && script_path.segments().len() > shim_dir.segments().len()
    {
        return shim_dir.clone();
    }
    script_path.parent().unwrap_or_else(|| shim_dir.clone())
}

/// Validates a Windows PE header (`MZ`, `e_lfanew`, `PE\0\0`) and returns its architecture.
pub fn inspect_pe_header(bytes: &[u8]) -> Result<PeArch, String> {
    if bytes.len() < 0x40 {
        return Err("file too small to contain a valid DOS/PE header".to_string());
    }
    if bytes[0] != b'M' || bytes[1] != b'Z' {
        return Err("missing DOS 'MZ' signature".to_string());
    }
    let e_lfanew =
        u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    let pe_end = e_lfanew
        .checked_add(6)
        .ok_or_else(|| "PE header offset overflow".to_string())?;
    if pe_end > bytes.len() {
        return Err("truncated PE signature or COFF machine field".to_string());
    }
    if &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err("missing 'PE\\0\\0' signature".to_string());
    }
    let machine = u16::from_le_bytes([bytes[e_lfanew + 4], bytes[e_lfanew + 5]]);
    match machine {
        0x014c => Ok(PeArch::X86),
        0x8664 => Ok(PeArch::X86_64),
        0xaa64 | 0xa641 => Ok(PeArch::Arm64),
        other => Err(format!("unsupported PE machine type: 0x{other:04x}")),
    }
}

/// Returns `true` when `raw` is a valid custom harness slug (`[a-z][a-z0-9_-]{1,31}`).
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

/// Maps a canonical or aliased agent binary name to (`claude`, `codex`, `agy`, `opencode`).
pub fn canonical_agent_name(raw: &str) -> Option<&'static str> {
    let base = raw
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(raw)
        .to_ascii_lowercase();
    let stem = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".cmd"))
        .or_else(|| base.strip_suffix(".bat"))
        .or_else(|| base.strip_suffix(".com"))
        .unwrap_or(&base);
    match stem {
        "claude" | "gclaude" => Some("claude"),
        "codex" | "gcodex" => Some("codex"),
        "agy" | "antigravity" | "gagy" => Some("agy"),
        "opencode" | "opencode2" | "gopencode" => Some("opencode"),
        "hermes" | "hermes-agent" | "ghermes" | "ghermes-agent" => Some("hermes"),
        _ => None,
    }
}

/// Returns the canonical built-in agent name or a validated custom harness slug.
pub fn canonical_agent_name_or_custom(raw: &str) -> Option<String> {
    if let Some(builtin) = canonical_agent_name(raw) {
        return Some(builtin.to_string());
    }
    let trimmed = raw.trim().to_ascii_lowercase();
    if is_valid_harness_slug(&trimmed) {
        Some(trimmed)
    } else {
        None
    }
}

fn map_to_host_fs(win_path: &WinPath, win_fs_root: Option<&Path>) -> PathBuf {
    if let Some(root) = win_fs_root {
        let mut pb = root.join(win_path.drive().to_string());
        for seg in win_path.segments() {
            pb.push(seg);
        }
        pb
    } else {
        PathBuf::from(win_path.to_windows_string())
    }
}

fn host_file_exists(win_path: &WinPath, win_fs_root: Option<&Path>) -> bool {
    map_to_host_fs(win_path, win_fs_root).is_file()
}

fn host_dir_exists(win_path: &WinPath, win_fs_root: Option<&Path>) -> bool {
    map_to_host_fs(win_path, win_fs_root).is_dir()
}

fn build_search_dirs(req: &ResolveRequest) -> Vec<WinPath> {
    let mut dirs = Vec::new();
    for entry in &req.path_entries {
        if let Ok(p) = WinPath::parse(entry) {
            dirs.push(p);
        }
    }
    if let Some(ref ad) = req.appdata
        && let Ok(npm) = ad.join_rel("npm")
    {
        dirs.push(npm.clone());
        // Multi-arch Codex vendor package locations on Windows npm installs.
        if let Ok(x64) = npm
            .join_rel(r"node_modules\@openai\codex-win32-x64\vendor\x86_64-pc-windows-msvc\codex")
        {
            dirs.push(x64);
        }
        if let Ok(arm64) = npm.join_rel(
            r"node_modules\@openai\codex-win32-arm64\vendor\aarch64-pc-windows-msvc\codex",
        ) {
            dirs.push(arm64);
        }
    }
    if let Some(ref lad) = req.local_appdata {
        if let Ok(p) = lad.join_rel("Programs") {
            dirs.push(p);
        }
        if let Ok(p) = lad.join_rel(r"Microsoft\WinGet\Links") {
            dirs.push(p);
        }
    }
    if let Some(ref up) = req.user_profile {
        if let Ok(p) = up.join_rel(r"scoop\shims") {
            dirs.push(p);
        }
        if let Ok(p) = up.join_rel(r".volta\bin") {
            dirs.push(p);
        }
    }
    if let Some(ref pf) = req.program_files {
        dirs.push(pf.clone());
    }
    if let Some(ref pf86) = req.program_files_x86 {
        dirs.push(pf86.clone());
    }
    dirs
}

fn locate_windows_command(req: &ResolveRequest) -> Option<WinPath> {
    if let Ok(explicit) = WinPath::parse(&req.command) {
        return Some(explicit);
    }
    let has_ext = req.command.contains('.');
    let exts: &[&str] = if has_ext {
        &[""]
    } else {
        &[".cmd", ".bat", ".exe", ".com"]
    };
    for dir in build_search_dirs(req) {
        for ext in exts {
            let fname = format!("{}{}", req.command, ext);
            if let Ok(cand) = dir.join_rel(&fname)
                && host_file_exists(&cand, req.win_fs_root.as_deref())
            {
                return Some(cand);
            }
        }
    }
    None
}

fn push_unique_mount(mounts: &mut Vec<MountSpec>, spec: MountSpec) {
    if !mounts
        .iter()
        .any(|m| m.source_wsl == spec.source_wsl && m.guest_path == spec.guest_path)
    {
        mounts.push(spec);
    }
}

fn append_agent_state_mounts(
    agent: &str,
    req: &ResolveRequest,
    mounts: &mut Vec<MountSpec>,
) -> Result<(), String> {
    if let Some(ref profile) = req.user_profile {
        let dot_rel = match agent {
            "claude" => Some(".claude".to_string()),
            "codex" => Some(".codex".to_string()),
            "agy" => Some(".gemini".to_string()),
            "opencode" => None,
            custom if is_valid_harness_slug(custom) => {
                let direct = format!(".{custom}");
                if let Ok(d) = profile.join_rel(&direct) {
                    if host_dir_exists(&d, req.win_fs_root.as_deref()) {
                        Some(direct)
                    } else {
                        let cfg = format!(".config/{custom}");
                        if let Ok(cd) = profile.join_rel(&cfg) {
                            if host_dir_exists(&cd, req.win_fs_root.as_deref()) {
                                Some(cfg)
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(rel) = dot_rel {
            let win_dir = profile.join_rel(&rel)?;
            if host_dir_exists(&win_dir, req.win_fs_root.as_deref()) {
                let src = win_dir.to_wsl_drvfs(&req.wsl_mount_root)?;
                push_unique_mount(
                    mounts,
                    MountSpec {
                        source_wsl: src,
                        guest_path: format!("/sandbox/{rel}"),
                        mode: MountMode::ReadWrite,
                    },
                );
            }
        }
    }
    if let Some(ref ad) = req.appdata {
        if agent == "opencode" {
            let win_dir = ad.join_rel("opencode")?;
            if host_dir_exists(&win_dir, req.win_fs_root.as_deref()) {
                let src = win_dir.to_wsl_drvfs(&req.wsl_mount_root)?;
                push_unique_mount(
                    mounts,
                    MountSpec {
                        source_wsl: src,
                        guest_path: "/sandbox/.config/opencode".to_string(),
                        mode: MountMode::ReadWrite,
                    },
                );
            }
        }
        if agent == "agy" {
            let win_dir = ad.join_rel(r"Orca\agy-sessions")?;
            if host_dir_exists(&win_dir, req.win_fs_root.as_deref()) {
                let src = win_dir.to_wsl_drvfs(&req.wsl_mount_root)?;
                push_unique_mount(
                    mounts,
                    MountSpec {
                        source_wsl: src.clone(),
                        guest_path: src,
                        mode: MountMode::ReadWrite,
                    },
                );
            }
        }
    }
    Ok(())
}

fn select_wine_command(
    host_arch: HostArch,
    pe_arch: PeArch,
    guest_exe: String,
    arm64_x64_runner: Arm64X64Runner,
) -> Result<Vec<String>, String> {
    match (host_arch, pe_arch) {
        (HostArch::X86_64, PeArch::X86_64) => Ok(vec!["wine64".to_string(), guest_exe]),
        (HostArch::X86_64, PeArch::X86) => Ok(vec!["wine".to_string(), guest_exe]),
        (HostArch::Arm64, PeArch::Arm64) => Ok(vec!["wine64".to_string(), guest_exe]),
        (HostArch::Arm64, PeArch::X86_64) => match arm64_x64_runner {
            Arm64X64Runner::Box64 => Ok(vec!["box64".to_string(), "wine64".to_string(), guest_exe]),
            Arm64X64Runner::WineWoW64 => Ok(vec!["wine64".to_string(), guest_exe]),
        },
        (HostArch::Arm64, PeArch::X86) => Ok(vec!["wine".to_string(), guest_exe]),
        (HostArch::X86_64, PeArch::Arm64) => {
            Err("cannot run ARM64 Windows PE binary on x86_64 WSL gVisor host".to_string())
        }
    }
}

fn resolve_wsl_native_path(
    posix_path: &str,
    agent_opt: Option<String>,
    req: &ResolveRequest,
) -> Result<ResolvedWinApp, String> {
    let norm = normalize_posix_guest_path(posix_path)?;
    if let Some(reason) = check_wsl_or_drvfs_mount_path(
        &norm,
        &req.wsl_mount_root,
        req.user_profile.as_ref(),
        req.appdata.as_ref(),
        req.local_appdata.as_ref(),
    ) {
        return Err(format!(
            "refusing to execute sensitive POSIX path {norm}: {reason}"
        ));
    }
    let mut mounts = Vec::new();
    if let Some(ref agent) = agent_opt {
        append_agent_state_mounts(agent, req, &mut mounts)?;
    }
    Ok(ResolvedWinApp {
        kind: ExecutionKind::WslNative,
        agent: agent_opt,
        source_win_path: None,
        pe_arch: None,
        mounts,
        guest_env: BTreeMap::new(),
        guest_cmd: vec![norm],
    })
}

/// Resolves a Windows 11-installed or WSL2/WSL3-installed application into mounts, env vars, and guest argv.
pub fn resolve_windows_app(req: &ResolveRequest) -> Result<ResolvedWinApp, String> {
    let agent_opt = req
        .agent_hint
        .as_deref()
        .and_then(canonical_agent_name_or_custom)
        .or_else(|| canonical_agent_name(&req.command).map(str::to_string));

    // 1. WSL UNC path (\\wsl.localhost\<Distro>\... or \\wsl$\<Distro>\...).
    if let Some(unc) = parse_wsl_unc_path(&req.command)? {
        if let Some(ref exp) = req.target_distro
            && !unc.distro.eq_ignore_ascii_case(exp)
        {
            return Err(format!(
                "WSL UNC path distro '{}' does not match target WSL distro '{exp}'",
                unc.distro
            ));
        }
        if let Some(win_path) = drvfs_to_win_path(&unc.posix_path, &req.wsl_mount_root) {
            let ext = win_path.extension_lower().unwrap_or_default();
            if matches!(
                ext.as_str(),
                "cmd" | "bat" | "js" | "mjs" | "cjs" | "py" | "exe" | "com"
            ) {
                let mut mapped = req.clone();
                mapped.command = win_path.to_windows_string();
                return resolve_windows_app(&mapped);
            }
        }
        return resolve_wsl_native_path(&unc.posix_path, agent_opt, req);
    }

    // 2. POSIX path (/...): reverse-map DrvFS Windows executables, else treat as WSL-native.
    if req.command.trim().starts_with('/') {
        let norm = normalize_posix_guest_path(&req.command)?;
        if let Some(win_path) = drvfs_to_win_path(&norm, &req.wsl_mount_root) {
            let ext = win_path.extension_lower().unwrap_or_default();
            if matches!(
                ext.as_str(),
                "cmd" | "bat" | "js" | "mjs" | "cjs" | "py" | "exe" | "com"
            ) {
                let mut mapped = req.clone();
                mapped.command = win_path.to_windows_string();
                return resolve_windows_app(&mapped);
            }
        }
        return resolve_wsl_native_path(&norm, agent_opt, req);
    }

    // 3. Explicit --target-env wsl skips Windows search paths for bare commands.
    if req.target_env == TargetEnv::Wsl && WinPath::parse(&req.command).is_err() {
        let mut mounts = Vec::new();
        if let Some(ref agent) = agent_opt {
            append_agent_state_mounts(agent, req, &mut mounts)?;
        }
        return Ok(ResolvedWinApp {
            kind: ExecutionKind::WslNative,
            agent: agent_opt,
            source_win_path: None,
            pe_arch: None,
            mounts,
            guest_env: BTreeMap::new(),
            guest_cmd: vec![req.command.trim().to_string()],
        });
    }

    let located = locate_windows_command(req);
    let mut mounts = Vec::new();
    let mut guest_env = BTreeMap::new();

    if let Some(ref win_path) = located {
        if let Some(reason) = is_sensitive_windows_path(
            win_path,
            req.user_profile.as_ref(),
            req.appdata.as_ref(),
            req.local_appdata.as_ref(),
        ) {
            return Err(format!(
                "refusing to mount sensitive Windows path {}: {reason}",
                win_path
            ));
        }

        let ext = win_path.extension_lower().unwrap_or_default();
        if matches!(ext.as_str(), "cmd" | "bat") {
            let host_file = map_to_host_fs(win_path, req.win_fs_root.as_deref());
            if let Ok(contents) = fs::read_to_string(&host_file) {
                let shim_dir = win_path
                    .parent()
                    .ok_or_else(|| format!("shim path has no parent: {win_path}"))?;
                if let Some(target) = parse_cmd_shim(&contents, &shim_dir.to_windows_string()) {
                    validate_windows_mount_dir(&target.mount_dir, req)?;
                    let mount_wsl = target.mount_dir.to_wsl_drvfs(&req.wsl_mount_root)?;
                    let script_wsl = target.script_path.to_wsl_drvfs(&req.wsl_mount_root)?;
                    push_unique_mount(
                        &mut mounts,
                        MountSpec {
                            source_wsl: mount_wsl.clone(),
                            guest_path: mount_wsl,
                            mode: MountMode::ReadOnly,
                        },
                    );
                    if let Some(ref agent) = agent_opt {
                        append_agent_state_mounts(agent, req, &mut mounts)?;
                    }
                    return Ok(ResolvedWinApp {
                        kind: ExecutionKind::PortableBundle,
                        agent: agent_opt,
                        source_win_path: Some(win_path.to_windows_string()),
                        pe_arch: None,
                        mounts,
                        guest_env,
                        guest_cmd: vec![target.runtime, script_wsl],
                    });
                }
            }
        }

        if matches!(ext.as_str(), "js" | "mjs" | "cjs" | "py") {
            let mount_dir = win_path
                .parent()
                .ok_or_else(|| format!("script path has no parent: {win_path}"))?;
            validate_windows_mount_dir(&mount_dir, req)?;
            let mount_wsl = mount_dir.to_wsl_drvfs(&req.wsl_mount_root)?;
            let script_wsl = win_path.to_wsl_drvfs(&req.wsl_mount_root)?;
            let runtime = if ext == "py" { "python3" } else { "node" };
            push_unique_mount(
                &mut mounts,
                MountSpec {
                    source_wsl: mount_wsl.clone(),
                    guest_path: mount_wsl,
                    mode: MountMode::ReadOnly,
                },
            );
            if let Some(ref agent) = agent_opt {
                append_agent_state_mounts(agent, req, &mut mounts)?;
            }
            return Ok(ResolvedWinApp {
                kind: ExecutionKind::PortableBundle,
                agent: agent_opt,
                source_win_path: Some(win_path.to_windows_string()),
                pe_arch: None,
                mounts,
                guest_env,
                guest_cmd: vec![runtime.to_string(), script_wsl],
            });
        }

        // Known managed agents on Windows pair Windows state dirs with Linux ELF binaries inside runsc.
        if let Some(ref agent) = agent_opt {
            append_agent_state_mounts(agent, req, &mut mounts)?;
            return Ok(ResolvedWinApp {
                kind: ExecutionKind::ManagedAgentElf,
                agent: Some(agent.clone()),
                source_win_path: Some(win_path.to_windows_string()),
                pe_arch: None,
                mounts,
                guest_env,
                guest_cmd: vec![agent.clone()],
            });
        }

        // Arbitrary Windows PE (.exe/.com) binaries run under Wine inside gVisor (experimental).
        if matches!(ext.as_str(), "exe" | "com") {
            if !req.experimental_wine {
                return Err(
                    "arbitrary Windows PE (.exe/.com) execution under Wine inside gVisor is experimental; pass --experimental-wine (or set GWSHELL_EXPERIMENTAL_WINE=1) to enable"
                        .to_string(),
                );
            }
            if !req.wine_enabled {
                return Err(
                    "Wine PE execution is disabled by gwshell.disable-wine-pe-runner".to_string(),
                );
            }
            let app_dir = win_path
                .parent()
                .ok_or_else(|| format!("PE path has no parent directory: {win_path}"))?;
            validate_windows_mount_dir(&app_dir, req)?;
            let host_file = map_to_host_fs(win_path, req.win_fs_root.as_deref());
            let bytes = fs::read(&host_file).map_err(|e| {
                format!(
                    "failed to inspect Windows PE binary {}: {e}",
                    host_file.display()
                )
            })?;
            let pe_arch = inspect_pe_header(&bytes)?;
            let exe_name = win_path
                .file_name()
                .ok_or_else(|| format!("PE path has no filename: {win_path}"))?;
            let app_dir_wsl = app_dir.to_wsl_drvfs(&req.wsl_mount_root)?;
            let guest_exe = format!("{GUEST_WINAPP_MOUNT}/{exe_name}");
            let guest_cmd =
                select_wine_command(req.host_arch, pe_arch, guest_exe, req.arm64_x64_runner)?;
            push_unique_mount(
                &mut mounts,
                MountSpec {
                    source_wsl: app_dir_wsl,
                    guest_path: GUEST_WINAPP_MOUNT.to_string(),
                    mode: MountMode::ReadOnly,
                },
            );
            guest_env.insert("WINEPREFIX".to_string(), "/tmp/gwshell-wine".to_string());
            guest_env.insert("WINEDEBUG".to_string(), "-all".to_string());
            guest_env.insert("GWSHELL_PE_ARCH".to_string(), pe_arch.as_str().to_string());
            guest_env.insert(
                "GWSHELL_HOST_ARCH".to_string(),
                req.host_arch.as_str().to_string(),
            );
            return Ok(ResolvedWinApp {
                kind: ExecutionKind::WinePe64,
                agent: None,
                source_win_path: Some(win_path.to_windows_string()),
                pe_arch: Some(pe_arch),
                mounts,
                guest_env,
                guest_cmd,
            });
        }
    }

    if let Some(ref agent) = agent_opt {
        append_agent_state_mounts(agent, req, &mut mounts)?;
        return Ok(ResolvedWinApp {
            kind: ExecutionKind::ManagedAgentElf,
            agent: Some(agent.clone()),
            source_win_path: None,
            pe_arch: None,
            mounts,
            guest_env,
            guest_cmd: vec![agent.clone()],
        });
    }

    if req.target_env == TargetEnv::Auto && WinPath::parse(&req.command).is_err() {
        let lower = req.command.trim().to_ascii_lowercase();
        let has_win_ext = lower.ends_with(".exe")
            || lower.ends_with(".cmd")
            || lower.ends_with(".bat")
            || lower.ends_with(".com");
        if !has_win_ext {
            return Ok(ResolvedWinApp {
                kind: ExecutionKind::WslNative,
                agent: None,
                source_win_path: None,
                pe_arch: None,
                mounts,
                guest_env,
                guest_cmd: vec![req.command.trim().to_string()],
            });
        }
    }

    Err(format!(
        "could not resolve Windows-installed app '{}'",
        req.command
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_pe(machine: u16) -> Vec<u8> {
        let mut buf = vec![0u8; 0x88];
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        buf
    }

    fn temp_win_root(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "gwshell-resolver-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("mkdir temp win root");
        dir
    }

    fn base_req(win_root: &Path, host_arch: HostArch) -> ResolveRequest {
        ResolveRequest {
            command: String::new(),
            agent_hint: None,
            host_arch,
            wsl_mount_root: "/mnt".to_string(),
            win_fs_root: Some(win_root.to_path_buf()),
            user_profile: Some(WinPath::parse(r"C:\Users\Alice").expect("profile")),
            appdata: Some(WinPath::parse(r"C:\Users\Alice\AppData\Roaming").expect("appdata")),
            local_appdata: Some(WinPath::parse(r"C:\Users\Alice\AppData\Local").expect("local")),
            program_files: Some(WinPath::parse(r"C:\Program Files").expect("pf")),
            program_files_x86: Some(WinPath::parse(r"C:\Program Files (x86)").expect("pf86")),
            path_entries: Vec::new(),
            wine_enabled: true,
            experimental_wine: true,
            target_distro: Some("Ubuntu".to_string()),
            arm64_x64_runner: Arm64X64Runner::Box64,
            target_env: TargetEnv::Auto,
        }
    }

    #[test]
    fn detects_host_arch_preferring_w6432_for_arm64_wow64() {
        assert_eq!(
            detect_windows_host_arch(Some("AMD64"), Some("ARM64"), "x86_64").expect("w6432"),
            HostArch::Arm64
        );
        assert_eq!(
            detect_windows_host_arch(Some("AMD64"), None, "aarch64").expect("proc arch"),
            HostArch::X86_64
        );
        assert_eq!(
            detect_windows_host_arch(None, None, "aarch64").expect("fallback"),
            HostArch::Arm64
        );
        assert!(HostArch::parse("mips64").is_err());
    }

    #[test]
    fn inspects_pe_headers_for_x86_x64_arm64_and_arm64ec() {
        assert_eq!(
            inspect_pe_header(&make_pe(0x014c)).expect("x86"),
            PeArch::X86
        );
        assert_eq!(
            inspect_pe_header(&make_pe(0x8664)).expect("x64"),
            PeArch::X86_64
        );
        assert_eq!(
            inspect_pe_header(&make_pe(0xaa64)).expect("arm64"),
            PeArch::Arm64
        );
        assert_eq!(
            inspect_pe_header(&make_pe(0xa641)).expect("arm64ec"),
            PeArch::Arm64
        );
        assert!(inspect_pe_header(b"not a pe").is_err());
        assert!(inspect_pe_header(&make_pe(0x0200)).is_err());
    }

    #[test]
    fn resolves_npm_cmd_shim_and_managed_agent_and_multi_arch_pe() {
        let root = temp_win_root("all");
        let npm_dir = root.join("c/Users/Alice/AppData/Roaming/npm");
        let pkg_dir = npm_dir.join("node_modules/@anthropic-ai/claude-code");
        let claude_state = root.join("c/Users/Alice/.claude");
        let agy_dir = root.join("c/Users/Alice/AppData/Local/Programs");
        let agy_sessions = root.join("c/Users/Alice/AppData/Roaming/Orca/agy-sessions");
        let tool_x64 = root.join("c/Program Files/ToolX64");
        let tool_x86 = root.join("c/Program Files (x86)/ToolX86");
        let tool_arm64 = root.join("c/Program Files/ToolArm64");
        for d in [
            &pkg_dir,
            &claude_state,
            &agy_dir,
            &agy_sessions,
            &tool_x64,
            &tool_x86,
            &tool_arm64,
        ] {
            fs::create_dir_all(d).expect("mkdir fixture");
        }

        fs::write(
            npm_dir.join("claude.cmd"),
            "@ECHO off\r\n\"node\" \"%~dp0\\node_modules\\@anthropic-ai\\claude-code\\cli.js\" %*\r\n",
        )
        .expect("write claude.cmd");
        fs::write(pkg_dir.join("cli.js"), "console.log('hi');\n").expect("write cli.js");
        fs::write(agy_dir.join("agy.exe"), make_pe(0x8664)).expect("write agy.exe");
        fs::write(tool_x64.join("mytool.exe"), make_pe(0x8664)).expect("write x64 pe");
        fs::write(tool_x86.join("oldtool.exe"), make_pe(0x014c)).expect("write x86 pe");
        fs::write(tool_arm64.join("armtool.exe"), make_pe(0xaa64)).expect("write arm64 pe");

        // 1. PortableBundle (.cmd shim -> node on /mnt/c)
        let mut r_bundle = base_req(&root, HostArch::X86_64);
        r_bundle.command = "claude".to_string();
        let out_bundle = resolve_windows_app(&r_bundle).expect("resolve claude.cmd");
        assert_eq!(out_bundle.kind, ExecutionKind::PortableBundle);
        assert_eq!(out_bundle.agent.as_deref(), Some("claude"));
        assert_eq!(
            out_bundle.guest_cmd,
            vec![
                "node",
                "/mnt/c/Users/Alice/AppData/Roaming/npm/node_modules/@anthropic-ai/claude-code/cli.js"
            ]
        );
        assert!(
            out_bundle
                .mounts
                .iter()
                .any(|m| m.guest_path == "/sandbox/.claude" && m.mode == MountMode::ReadWrite)
        );

        // 2. ManagedAgentElf (agy.exe on arm64 host)
        let mut r_agy = base_req(&root, HostArch::Arm64);
        r_agy.command = "agy".to_string();
        let out_agy = resolve_windows_app(&r_agy).expect("resolve agy.exe");
        assert_eq!(out_agy.kind, ExecutionKind::ManagedAgentElf);
        assert_eq!(out_agy.guest_cmd, vec!["agy"]);
        assert!(
            out_agy
                .mounts
                .iter()
                .any(|m| m.guest_path.ends_with("/Orca/agy-sessions"))
        );

        // 3. WinePe64 x64 on x86_64 -> wine64
        let mut r_x64 = base_req(&root, HostArch::X86_64);
        r_x64.command = r"C:\Program Files\ToolX64\mytool.exe".to_string();
        let out_x64 = resolve_windows_app(&r_x64).expect("resolve x64 pe");
        assert_eq!(out_x64.kind, ExecutionKind::WinePe64);
        assert_eq!(out_x64.pe_arch, Some(PeArch::X86_64));
        assert_eq!(
            out_x64.guest_cmd,
            vec!["wine64", "/run/gwshell/winapp/mytool.exe"]
        );

        // 4. WinePe64 x86 on x86_64 -> wine
        let mut r_x86 = base_req(&root, HostArch::X86_64);
        r_x86.command = r"C:\Program Files (x86)\ToolX86\oldtool.exe".to_string();
        let out_x86 = resolve_windows_app(&r_x86).expect("resolve x86 pe");
        assert_eq!(out_x86.pe_arch, Some(PeArch::X86));
        assert_eq!(
            out_x86.guest_cmd,
            vec!["wine", "/run/gwshell/winapp/oldtool.exe"]
        );

        // 5. WinePe64 x64 on arm64 -> box64 wine64 (default) or wine64 (WoW64)
        let mut r_cross = base_req(&root, HostArch::Arm64);
        r_cross.command = r"C:\Program Files\ToolX64\mytool.exe".to_string();
        let out_cross = resolve_windows_app(&r_cross).expect("resolve x64 on arm64");
        assert_eq!(
            out_cross.guest_cmd,
            vec!["box64", "wine64", "/run/gwshell/winapp/mytool.exe"]
        );
        r_cross.arm64_x64_runner = Arm64X64Runner::WineWoW64;
        let out_wow = resolve_windows_app(&r_cross).expect("resolve x64 wow64 on arm64");
        assert_eq!(
            out_wow.guest_cmd,
            vec!["wine64", "/run/gwshell/winapp/mytool.exe"]
        );

        // 6. WinePe64 arm64 on arm64 -> wine64; arm64 on x86_64 -> explicit error
        let mut r_arm = base_req(&root, HostArch::Arm64);
        r_arm.command = r"C:\Program Files\ToolArm64\armtool.exe".to_string();
        let out_arm = resolve_windows_app(&r_arm).expect("resolve arm64 on arm64");
        assert_eq!(out_arm.pe_arch, Some(PeArch::Arm64));
        assert_eq!(
            out_arm.guest_cmd,
            vec!["wine64", "/run/gwshell/winapp/armtool.exe"]
        );
        r_arm.host_arch = HostArch::X86_64;
        assert!(resolve_windows_app(&r_arm).is_err());

        // 7. WSL UNC and POSIX native apps (WSL2/WSL3)
        let mut r_unc = base_req(&root, HostArch::X86_64);
        r_unc.command = r"\\wsl.localhost\Ubuntu\usr\local\bin\my-wsl-tool".to_string();
        let out_unc = resolve_windows_app(&r_unc).expect("resolve wsl unc");
        assert_eq!(out_unc.kind, ExecutionKind::WslNative);
        assert_eq!(out_unc.guest_cmd, vec!["/usr/local/bin/my-wsl-tool"]);

        let mut r_posix = base_req(&root, HostArch::X86_64);
        r_posix.command = "/usr/local/bin/tool".to_string();
        let out_posix = resolve_windows_app(&r_posix).expect("resolve posix");
        assert_eq!(out_posix.kind, ExecutionKind::WslNative);
        assert_eq!(out_posix.guest_cmd, vec!["/usr/local/bin/tool"]);

        // 8. Windows PE invoked via DrvFS /mnt/c/... from inside WSL2/WSL3 -> WinePe64
        let mut r_drvfs = base_req(&root, HostArch::X86_64);
        r_drvfs.command = "/mnt/c/Program Files/ToolX64/mytool.exe".to_string();
        let out_drvfs = resolve_windows_app(&r_drvfs).expect("resolve drvfs pe");
        assert_eq!(out_drvfs.kind, ExecutionKind::WinePe64);
        assert_eq!(
            out_drvfs.guest_cmd,
            vec!["wine64", "/run/gwshell/winapp/mytool.exe"]
        );

        // 9. Bare command in TargetEnv::Wsl vs TargetEnv::Windows
        let mut r_wsl_bare = base_req(&root, HostArch::X86_64);
        r_wsl_bare.command = "rg".to_string();
        r_wsl_bare.target_env = TargetEnv::Wsl;
        assert_eq!(
            resolve_windows_app(&r_wsl_bare).expect("wsl bare").kind,
            ExecutionKind::WslNative
        );
        r_wsl_bare.target_env = TargetEnv::Windows;
        assert!(resolve_windows_app(&r_wsl_bare).is_err());

        // 10. Regression tests: root/sensitive parent dir mounts, mismatched distro UNC, and --experimental-wine gate.
        fs::write(root.join("c/root_tool.exe"), make_pe(0x8664)).expect("write root exe");
        fs::write(root.join("c/root_script.js"), "console.log('x');\n").expect("write root js");
        let sys32 = root.join("c/Windows/System32");
        fs::create_dir_all(&sys32).expect("mkdir sys32");
        fs::write(sys32.join("sys_tool.exe"), make_pe(0x8664)).expect("write sys32 exe");

        let mut r_root_exe = base_req(&root, HostArch::X86_64);
        r_root_exe.command = r"C:\root_tool.exe".to_string();
        assert!(resolve_windows_app(&r_root_exe).is_err());

        let mut r_root_js = base_req(&root, HostArch::X86_64);
        r_root_js.command = r"C:\root_script.js".to_string();
        assert!(resolve_windows_app(&r_root_js).is_err());

        let mut r_sys32_exe = base_req(&root, HostArch::X86_64);
        r_sys32_exe.command = r"C:\Windows\System32\sys_tool.exe".to_string();
        assert!(resolve_windows_app(&r_sys32_exe).is_err());

        let mut r_mismatch = base_req(&root, HostArch::X86_64);
        r_mismatch.command = r"\\wsl.localhost\Debian\usr\local\bin\tool".to_string();
        assert!(resolve_windows_app(&r_mismatch).is_err());

        let mut r_no_exp = base_req(&root, HostArch::X86_64);
        r_no_exp.experimental_wine = false;
        r_no_exp.command = r"C:\Program Files\ToolX64\mytool.exe".to_string();
        assert!(
            resolve_windows_app(&r_no_exp)
                .expect_err("must require experimental_wine")
                .contains("experimental")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolves_hermes_aliases_and_windows_dot_dir() {
        assert_eq!(
            canonical_agent_name_or_custom("hermes").as_deref(),
            Some("hermes")
        );
        assert_eq!(
            canonical_agent_name_or_custom("hermes-agent").as_deref(),
            Some("hermes")
        );
        assert_eq!(
            canonical_agent_name_or_custom("ghermes").as_deref(),
            Some("hermes")
        );
        assert_eq!(
            canonical_agent_name_or_custom("ghermes-agent.cmd").as_deref(),
            Some("hermes")
        );

        let root = temp_win_root("hermes");
        let _ = fs::remove_dir_all(&root);
        let hermes_dir = root.join("c/Users/Alice/.hermes");
        fs::create_dir_all(&hermes_dir).expect("mkdir .hermes");
        let mut req = base_req(&root, HostArch::X86_64);
        req.target_env = TargetEnv::Wsl;
        req.command = "hermes-agent".to_string();
        let resolved = resolve_windows_app(&req).expect("resolve hermes-agent");
        assert_eq!(resolved.agent.as_deref(), Some("hermes"));
        assert!(
            resolved
                .mounts
                .iter()
                .any(|m| m.guest_path == "/sandbox/.hermes" && m.mode == MountMode::ReadWrite)
        );
        let _ = fs::remove_dir_all(&root);
    }
}
