//! Host-proxied, zero-overlay Linux rootfs planner and skeleton materializer.
//!
//! Resolves `gvisor.rootfs_mode` (`auto`, `host`, or `image`), plans minimal
//! read-only Gofer bind mounts for host `/usr`, linker/loader paths, curated
//! non-secret `/etc` entries, and safe user tool directories, isolates
//! unselected agents, collects canonical host binary aliases for strict `/proc`
//! egress attribution, and materializes an ephemeral skeleton rootfs with
//! synthetic `/etc/{passwd,group,hosts,resolv.conf}` for `--overlay2=none`.

use crate::agent::{AgentKind, GUEST_AGENT_BIN_DIR};
use crate::compiler::HostBindMount;
use crate::flags::FeatureFlags;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Resolved runtime root filesystem posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveRootfsMode {
    /// Zero-overlay Linux mode backed by read-only Gofer-proxied host resources.
    Host,
    /// Unpacked Linux ELF rootfs image mode (`--rootfs` / OCI build).
    Image,
}

impl EffectiveRootfsMode {
    /// Returns the lowercase CLI/JSON identifier (`"host"` or `"image"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Image => "image",
        }
    }
}

/// Relative or absolute symlink recreated directly inside the ephemeral skeleton rootfs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkeletonSymlink {
    /// Normalized absolute guest path (for example `"/bin"`).
    pub guest_path: String,
    /// Raw symlink target preserved from the host.
    pub target: PathBuf,
}

/// Compiled host-proxied zero-overlay rootfs plan for one sandbox launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRootfsPlan {
    /// Read-only host bind mounts exposing system binaries and safe tool trees.
    pub binds: Vec<HostBindMount>,
    /// Symlinks recreated inside the skeleton rootfs (such as usr-merge `/bin -> usr/bin`).
    pub symlinks: Vec<SkeletonSymlink>,
    /// Deduplicated guest `PATH` entries covering allowed host tool directories.
    pub guest_path_dirs: Vec<String>,
    /// Unselected agent binary/target paths appended to `extra_deny_paths`.
    pub extra_deny_paths: Vec<String>,
    /// Canonical host binary paths keyed by basename for strict egress attribution.
    pub binary_aliases: BTreeMap<String, Vec<String>>,
    /// Guest path of the read-only bound `~/.rustup`, exported as `RUSTUP_HOME` when present.
    pub rustup_home: Option<String>,
}

/// Curated non-secret host `/etc` directories safe to bind read-only into the guest.
const CURATED_ETC_DIRS: &[&str] = &[
    "/etc/ssl/certs",
    "/etc/ca-certificates",
    "/etc/pki",
    "/etc/alternatives",
    "/etc/ld.so.conf.d",
    "/etc/terminfo",
    "/etc/profile.d",
    "/etc/fonts",
];

/// Curated non-secret host `/etc` files safe to bind read-only into the guest.
const CURATED_ETC_FILES: &[&str] = &[
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/nsswitch.conf",
    "/etc/protocols",
    "/etc/services",
    "/etc/rpc",
    "/etc/localtime",
    "/etc/timezone",
    "/etc/os-release",
    "/etc/debian_version",
    "/etc/lsb-release",
    "/etc/ca-certificates.conf",
    "/etc/gitconfig",
    "/etc/bash.bashrc",
    "/etc/profile",
    "/etc/inputrc",
    "/etc/ssl/openssl.cnf",
    "/etc/ssl/cert.pem",
];

/// System-level safe read-only tool roots outside `/usr`.
const SAFE_SYSTEM_TOOL_DIRS: &[&str] = &["/home/linuxbrew/.linuxbrew", "/nix/store"];

/// User-home-relative safe tool subdirectories (never raw `$HOME` or `~/.cargo` root).
const SAFE_HOME_TOOL_DIRS: &[&str] = &[
    ".local/bin",
    ".local/lib",
    ".local/share/claude",
    ".local/share/codex",
    ".local/share/pnpm",
    ".local/share/uv",
    ".local/share/mise",
    ".local/share/asdf",
    ".cargo/bin",
    ".rustup",
    ".nvm",
    ".fnm",
    ".volta",
    ".npm-global",
    ".bun/bin",
    ".opencode/bin",
    ".pyenv/versions",
    ".pyenv/shims",
];

/// Extra host binary directories searched for agents alongside host `PATH`.
const SAFE_HOST_BIN_DIRS: &[&str] = &[
    ".local/bin",
    ".opencode/bin",
    ".cargo/bin",
    "/home/linuxbrew/.linuxbrew/bin",
    "/usr/local/bin",
    "/usr/bin",
];

/// Host `/etc` paths that must never be proxied into a sandbox.
const FORBIDDEN_ETC_PATHS: &[&str] = &[
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ssh",
    "/etc/ssl/private",
    "/etc/NetworkManager",
    "/etc/wireguard",
    "/etc/gshell",
    "/etc/openshell",
    "/etc/systemd",
    "/etc/kubernetes",
    "/etc/docker",
];

/// User-home-relative secret paths that must never be proxied as tool roots.
const FORBIDDEN_HOME_PATHS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".config",
    ".local/share/keyrings",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    ".claude",
    ".codex",
    ".gemini",
    ".hermes",
];

/// Guest writable or pseudo-filesystem prefixes excluded from binary alias expansion.
const WRITABLE_OR_PSEUDO_PREFIXES: &[&str] = &[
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

/// Guest tmpfs mount roots created by `compile_linux_runsc` (never stub children beneath them).
const TMPFS_MOUNT_ROOTS: &[&str] = &[
    "/proc", "/dev", "/tmp", "/run", "/var/tmp", "/sandbox", "/root",
];

/// Shared interpreter basenames that must never be masked when isolating unselected agents.
const SHARED_INTERPRETERS: &[&str] = &[
    "node", "nodejs", "python", "python3", "sh", "bash", "env", "bun", "deno",
];

/// Returns `true` when `path` equals `prefix` or lies beneath it on a segment boundary.
fn path_is_same_or_child(path: &Path, prefix: &Path) -> bool {
    path == prefix || path.starts_with(prefix)
}

/// Returns `true` when `guest_path` equals `prefix` or lies strictly beneath it.
fn str_is_child_of(guest_path: &str, prefix: &str) -> bool {
    guest_path
        .strip_prefix(prefix)
        .map(|rest| rest.starts_with('/'))
        .unwrap_or(false)
}

/// Returns `true` when `guest_path` equals `prefix` or lies beneath it.
fn str_is_same_or_child(guest_path: &str, prefix: &str) -> bool {
    guest_path == prefix || str_is_child_of(guest_path, prefix)
}

/// Resolves the effective rootfs mode from policy, CLI flags, feature flags, and OS.
///
/// Rejects `"host"` on macOS (where `sentrydarwin` requires a Linux ELF rootfs)
/// and honors the `gshell.disable-host-rootfs` kill-switch on Linux.
pub fn resolve_rootfs_mode(
    policy_mode: &str,
    cli_override: Option<&str>,
    rootfs_explicit: bool,
    flags: &FeatureFlags,
    target_os: &str,
) -> Result<EffectiveRootfsMode, String> {
    let requested = cli_override.unwrap_or(policy_mode).trim();
    if !matches!(requested, "auto" | "host" | "image") {
        return Err(format!(
            "invalid rootfs_mode '{requested}' (expected auto, host, or image)"
        ));
    }

    if target_os == "macos" {
        return match requested {
            "host" => Err(
                "rootfs_mode 'host' is only supported on Linux; macOS sentrydarwin requires a Linux ELF rootfs image"
                    .to_string(),
            ),
            "auto" | "image" => Ok(EffectiveRootfsMode::Image),
            _ => unreachable!(),
        };
    }

    if target_os == "linux" {
        return match requested {
            "image" => Ok(EffectiveRootfsMode::Image),
            "host" => {
                if !flags.host_rootfs_enabled() {
                    tracing::warn!(
                        "Linux host-proxied rootfs disabled via gshell.disable-host-rootfs; falling back to image mode"
                    );
                    Ok(EffectiveRootfsMode::Image)
                } else {
                    Ok(EffectiveRootfsMode::Host)
                }
            }
            "auto" => {
                if !flags.host_rootfs_enabled() || rootfs_explicit {
                    Ok(EffectiveRootfsMode::Image)
                } else {
                    Ok(EffectiveRootfsMode::Host)
                }
            }
            _ => unreachable!(),
        };
    }

    Ok(EffectiveRootfsMode::Image)
}

/// Returns `true` when `path` targets a forbidden host secret file or directory.
///
/// Checks `/etc/*` credential/config trees and sensitive subdirectories under `home_dir`.
pub fn is_forbidden_host_secret_path(path: &Path, home_dir: Option<&Path>) -> bool {
    for forbidden in FORBIDDEN_ETC_PATHS {
        if path_is_same_or_child(path, Path::new(forbidden)) {
            return true;
        }
    }
    if let Some(home) = home_dir {
        for rel in FORBIDDEN_HOME_PATHS {
            if path_is_same_or_child(path, &home.join(rel)) {
                return true;
            }
        }
    }
    false
}

/// Checks whether a host path is under a writable/pseudo prefix excluded from binary aliases.
fn is_writable_or_pseudo_path(path: &Path) -> bool {
    WRITABLE_OR_PSEUDO_PREFIXES
        .iter()
        .any(|prefix| path_is_same_or_child(path, Path::new(prefix)))
}

/// Resolves a symlink target relative to the symlink's parent directory.
fn resolve_symlink_abs(guest_link: &str, target: &Path) -> PathBuf {
    if target.is_absolute() {
        target.to_path_buf()
    } else {
        Path::new(guest_link)
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(target)
    }
}

/// Normalizes lexical `.` and `..` segments in an absolute path without disk access.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::RootDir => out.push("/"),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::Normal(part) => out.push(part),
            std::path::Component::Prefix(p) => out.push(p.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

/// Returns `true` when `path` is covered by an existing read-only bind or skeleton symlink into one.
fn is_covered_by_binds(path: &Path, binds: &[HostBindMount], symlinks: &[SkeletonSymlink]) -> bool {
    let path_str = path.to_string_lossy();
    if binds
        .iter()
        .any(|b| str_is_same_or_child(&path_str, &b.guest_path))
    {
        return true;
    }
    for link in symlinks {
        if str_is_same_or_child(&path_str, &link.guest_path) {
            let suffix = path_str
                .strip_prefix(&link.guest_path)
                .unwrap_or("")
                .trim_start_matches('/');
            let base_target =
                normalize_lexical(&resolve_symlink_abs(&link.guest_path, &link.target));
            let resolved = if suffix.is_empty() {
                base_target
            } else {
                base_target.join(suffix)
            };
            let resolved_str = resolved.to_string_lossy();
            if binds
                .iter()
                .any(|b| str_is_same_or_child(&resolved_str, &b.guest_path))
            {
                return true;
            }
        }
    }
    false
}

/// Maps a canonical host path onto its guest path via the longest matching bind mount.
fn map_host_path_to_guest_path(host_path: &Path, binds: &[HostBindMount]) -> Option<PathBuf> {
    let mut best: Option<(&HostBindMount, usize)> = None;
    for bind in binds {
        if host_path == bind.host_path || host_path.starts_with(&bind.host_path) {
            let depth = bind.host_path.components().count();
            if best.map(|(_, d)| depth > d).unwrap_or(true) {
                best = Some((bind, depth));
            }
        }
    }
    let (bind, _) = best?;
    let rel = host_path.strip_prefix(&bind.host_path).ok()?;
    if rel.as_os_str().is_empty() {
        Some(PathBuf::from(&bind.guest_path))
    } else {
        Some(Path::new(&bind.guest_path).join(rel))
    }
}

/// Inserts a read-only bind mount if no identical `guest_path` is already present.
fn push_ro_bind(
    binds: &mut Vec<HostBindMount>,
    seen_guests: &mut BTreeSet<String>,
    host_path: PathBuf,
    guest_path: String,
) {
    if seen_guests.insert(guest_path.clone()) {
        binds.push(HostBindMount {
            host_path,
            guest_path,
            read_only: true,
        });
    }
}

/// Builds the ordered list of host bin directories searched when discovering agents.
///
/// Order: caller `PATH`, agent-specific user bin dirs (e.g. `~/.gemini/bin`),
/// then fallback safe system/user bin directories.
fn agent_search_dirs(
    host_path_env: Option<&OsStr>,
    home_dir: Option<&Path>,
    extra_user_dirs: &[PathBuf],
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push_unique = |dir: PathBuf| {
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    };
    if let Some(raw_path) = host_path_env {
        for dir in std::env::split_paths(raw_path) {
            if !dir.as_os_str().is_empty() {
                push_unique(dir);
            }
        }
    }
    for dir in extra_user_dirs {
        push_unique(dir.clone());
    }
    for entry in SAFE_HOST_BIN_DIRS {
        if entry.starts_with('/') {
            push_unique(PathBuf::from(entry));
        } else if let Some(home) = home_dir {
            push_unique(home.join(entry));
        }
    }
    dirs
}

/// Returns `true` when `path` exists as a regular executable file (following symlinks).
fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// Locates the enclosing `@openai/codex` package root for a resolved Codex binary/script path.
fn find_codex_package_root(canon: &Path) -> Option<PathBuf> {
    if let (Some(fname), Some(parent)) = (canon.file_name().and_then(OsStr::to_str), canon.parent())
        && (fname == "codex.js" || fname == "codex")
        && parent.file_name().and_then(OsStr::to_str) == Some("bin")
        && let Some(pkg) = parent.parent()
        && pkg.file_name().and_then(OsStr::to_str) == Some("codex")
    {
        return Some(pkg.to_path_buf());
    }
    let mut cur = canon;
    while let Some(parent) = cur.parent() {
        if cur.file_name().and_then(OsStr::to_str) == Some("codex")
            && parent.file_name().and_then(OsStr::to_str) == Some("@openai")
        {
            return Some(cur.to_path_buf());
        }
        cur = parent;
    }
    None
}

/// Locates the enclosing `node_modules/@openai` scope directory for a resolved Codex path.
fn find_enclosing_openai_scope_dir(canon: &Path) -> Option<PathBuf> {
    let mut cur = canon;
    while let Some(parent) = cur.parent() {
        if cur.file_name().and_then(OsStr::to_str) == Some("@openai")
            && parent.file_name().and_then(OsStr::to_str) == Some("node_modules")
        {
            return Some(cur.to_path_buf());
        }
        cur = parent;
    }
    None
}

/// Discovers native vendor executables shipped under an `@openai/codex` npm installation.
///
/// Performs bounded directory lookups only (never recursive tree walks) across
/// `<pkg>/vendor`, `<pkg>/node_modules/@openai/codex-*/vendor`, and hoisted
/// sibling `<pkg>/../codex-*/vendor`.
pub(crate) fn discover_codex_vendor_binaries(canon: &Path) -> Vec<PathBuf> {
    let Some(pkg_root) = find_codex_package_root(canon) else {
        return Vec::new();
    };
    let mut vendor_roots: Vec<PathBuf> = Vec::new();
    let direct_vendor = pkg_root.join("vendor");
    if direct_vendor.is_dir() {
        vendor_roots.push(direct_vendor);
    }
    let nested_scope = pkg_root.join("node_modules").join("@openai");
    if let Ok(entries) = fs::read_dir(&nested_scope) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("codex-") {
                let v = entry.path().join("vendor");
                if v.is_dir() {
                    vendor_roots.push(v);
                }
            }
        }
    }
    if let Some(hoisted_scope) = pkg_root.parent()
        && hoisted_scope.file_name().and_then(OsStr::to_str) == Some("@openai")
        && let Ok(entries) = fs::read_dir(hoisted_scope)
    {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("codex-") {
                let v = entry.path().join("vendor");
                if v.is_dir() {
                    vendor_roots.push(v);
                }
            }
        }
    }

    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    for vendor_dir in vendor_roots {
        let Ok(triples) = fs::read_dir(&vendor_dir) else {
            continue;
        };
        for triple_entry in triples.flatten() {
            let triple_path = triple_entry.path();
            if !triple_path.is_dir() {
                continue;
            }
            for rel in ["bin/codex", "codex/codex", "bin/codex-code-mode-host"] {
                let cand = triple_path.join(rel);
                if is_executable_file(&cand) {
                    let resolved = fs::canonicalize(&cand).unwrap_or(cand);
                    if seen.insert(resolved.clone()) {
                        found.push(resolved);
                    }
                }
            }
        }
    }
    found
}

/// Returns extra agent-specific host binary directories outside `PATH`.
fn agent_extra_search_dirs(agent: &AgentKind, home_dir: Option<&Path>) -> Vec<PathBuf> {
    let Some(home) = home_dir else {
        return Vec::new();
    };
    let spec = agent.resolve_spec();
    spec.host_search_dirs
        .into_iter()
        .filter(|rel| rel != ".codex/packages/standalone/releases")
        .map(|rel| home.join(rel))
        .collect()
}

/// Discovers executable `python3*` binaries managed by `uv` or `pyenv` under `home_dir`.
fn collect_managed_python_aliases(home_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    for managed_root in [".local/share/uv/python", ".pyenv/versions"] {
        let root = home_dir.join(managed_root);
        let Ok(versions) = fs::read_dir(&root) else {
            continue;
        };
        for ver_entry in versions.flatten() {
            let bin_dir = ver_entry.path().join("bin");
            let Ok(bins) = fs::read_dir(&bin_dir) else {
                continue;
            };
            for bin_entry in bins.flatten() {
                let fname = bin_entry.file_name();
                let fname_str = fname.to_string_lossy();
                if !fname_str.starts_with("python3") {
                    continue;
                }
                let cand = bin_entry.path();
                if !is_executable_file(&cand) {
                    continue;
                }
                if seen.insert(cand.clone()) {
                    found.push(cand.clone());
                }
                if let Ok(canon) = fs::canonicalize(&cand)
                    && seen.insert(canon.clone())
                {
                    found.push(canon);
                }
            }
        }
    }
    found
}

/// Returns `true` when `canon` is a regular file strictly inside an agent's
/// safe binary-only subdirectory under a protected home dotdir.
fn is_allowed_agent_home_bin_with_spec(
    spec: &crate::agent::HarnessSpec,
    canon: &Path,
    home_dir: Option<&Path>,
) -> bool {
    let Some(home) = home_dir else {
        return false;
    };
    if !canon.is_file() {
        return false;
    }
    for rel in &spec.host_search_dirs {
        let raw_dir = home.join(rel);
        let canon_dir = fs::canonicalize(&raw_dir).unwrap_or(raw_dir);
        if canon != canon_dir && canon.starts_with(&canon_dir) {
            return true;
        }
    }
    false
}

/// Returns `true` when `canon` is a regular file strictly inside an agent's
/// safe binary-only subdirectory under a protected home dotdir.
fn is_allowed_agent_home_bin(agent: &AgentKind, canon: &Path, home_dir: Option<&Path>) -> bool {
    let spec = agent.resolve_spec();
    is_allowed_agent_home_bin_with_spec(&spec, canon, home_dir)
}

/// Discovers coding agents installed on the host across `PATH` and safe user bin directories.
///
/// Used by `gshell doctor` in host-proxied zero-overlay mode.
pub fn discover_host_agents(
    host_path_env: Option<&OsStr>,
    home_dir: Option<&Path>,
) -> Vec<AgentKind> {
    let mut found = Vec::new();
    for agent in AgentKind::all_registered() {
        let name = agent.binary_name();
        let extra_dirs = agent_extra_search_dirs(&agent, home_dir);
        let dirs = agent_search_dirs(host_path_env, home_dir, &extra_dirs);
        if dirs.iter().any(|d| is_executable_file(&d.join(&name))) {
            found.push(agent);
        }
    }
    found
}

/// Plans read-only host mounts, symlinks, guest `PATH`, agent deny masks, and binary aliases.
///
/// Never exposes host `/etc/shadow`, `/etc/sudoers`, `/etc/ssh`, raw `$HOME`, or
/// `~/.cargo` root credentials. Fails loudly when an explicitly requested
/// `active_agent` cannot be located on the host.
pub fn plan_host_rootfs(
    host_path_env: Option<&OsStr>,
    home_dir: Option<&Path>,
    active_agent: Option<AgentKind>,
    policy_binary_names: &BTreeSet<String>,
) -> Result<HostRootfsPlan, String> {
    let mut binds: Vec<HostBindMount> = Vec::new();
    let mut seen_guests: BTreeSet<String> = BTreeSet::new();
    let mut symlinks: Vec<SkeletonSymlink> = Vec::new();

    // 1. Always bind host /usr read-only.
    let usr_path = Path::new("/usr");
    if usr_path.is_dir() {
        push_ro_bind(
            &mut binds,
            &mut seen_guests,
            usr_path.to_path_buf(),
            "/usr".to_string(),
        );
    }

    // 2. Top-level usr-merge symlinks or real directories.
    for name in ["bin", "sbin", "lib", "lib64", "lib32", "libx32"] {
        let guest_path = format!("/{name}");
        let host_path = Path::new(&guest_path);
        let Ok(meta) = fs::symlink_metadata(host_path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(host_path) {
                symlinks.push(SkeletonSymlink { guest_path, target });
            }
        } else if meta.is_dir() {
            push_ro_bind(
                &mut binds,
                &mut seen_guests,
                host_path.to_path_buf(),
                guest_path,
            );
        }
    }

    // 3. Curated non-secret /etc directories and files.
    for dir_str in CURATED_ETC_DIRS {
        let host_path = Path::new(dir_str);
        if is_forbidden_host_secret_path(host_path, home_dir) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(host_path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(host_path) {
                symlinks.push(SkeletonSymlink {
                    guest_path: (*dir_str).to_string(),
                    target,
                });
            }
        } else if meta.is_dir() {
            push_ro_bind(
                &mut binds,
                &mut seen_guests,
                host_path.to_path_buf(),
                (*dir_str).to_string(),
            );
        }
    }
    for file_str in CURATED_ETC_FILES {
        let host_path = Path::new(file_str);
        if is_forbidden_host_secret_path(host_path, home_dir) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(host_path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(host_path) {
                symlinks.push(SkeletonSymlink {
                    guest_path: (*file_str).to_string(),
                    target,
                });
            }
        } else if meta.is_file() {
            push_ro_bind(
                &mut binds,
                &mut seen_guests,
                host_path.to_path_buf(),
                (*file_str).to_string(),
            );
        }
    }

    // 4. Safe system and user-home tool directories (canonicalized host source -> guest path).
    for sys_dir in SAFE_SYSTEM_TOOL_DIRS {
        let p = Path::new(sys_dir);
        if p.is_dir() && !is_forbidden_host_secret_path(p, home_dir) {
            let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
            if !is_forbidden_host_secret_path(&canon, home_dir) {
                push_ro_bind(&mut binds, &mut seen_guests, canon, (*sys_dir).to_string());
            }
        }
    }
    if let Some(home) = home_dir {
        for rel in SAFE_HOME_TOOL_DIRS {
            let p = home.join(rel);
            if p.is_dir() && !is_forbidden_host_secret_path(&p, home_dir) {
                let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                if !is_forbidden_host_secret_path(&canon, home_dir) {
                    push_ro_bind(
                        &mut binds,
                        &mut seen_guests,
                        canon,
                        p.to_string_lossy().into_owned(),
                    );
                }
            }
        }
    }

    // 5. Active agent resolution (fail loud when absent).
    let mut active_agent_bin_dir: Option<String> = None;
    let mut active_agent_found: Option<PathBuf> = None;
    let mut active_agent_canon: Option<PathBuf> = None;
    let mut active_agent_guest_exec: Option<PathBuf> = None;
    if let Some(ref agent) = active_agent {
        let extra_dirs = agent_extra_search_dirs(agent, home_dir);
        let search_dirs = agent_search_dirs(host_path_env, home_dir, &extra_dirs);
        let found = search_dirs
            .iter()
            .map(|d| d.join(agent.binary_name()))
            .find(|p| is_executable_file(p))
            .ok_or_else(|| {
                format!(
                    "agent '{}' not found on host PATH or user bin directories; install it on the host or use '--rootfs-mode image'",
                    agent.as_str()
                )
            })?;

        let canon = fs::canonicalize(&found).unwrap_or_else(|_| found.clone());
        if is_forbidden_host_secret_path(&canon, home_dir) {
            if is_allowed_agent_home_bin(agent, &canon, home_dir) {
                let guest_exec = format!("{GUEST_AGENT_BIN_DIR}/{}", agent.binary_name());
                push_ro_bind(
                    &mut binds,
                    &mut seen_guests,
                    canon.clone(),
                    guest_exec.clone(),
                );
                active_agent_bin_dir = Some(GUEST_AGENT_BIN_DIR.to_string());
                active_agent_guest_exec = Some(PathBuf::from(guest_exec));
            } else {
                return Err(format!(
                    "refusing to proxy agent '{}' from protected host path {}",
                    agent.as_str(),
                    canon.display()
                ));
            }
        } else {
            if !is_covered_by_binds(&canon, &binds, &symlinks) {
                let mut mounted_pkg_dir = false;
                if *agent == AgentKind::Codex
                    && let Some(openai_dir) = find_enclosing_openai_scope_dir(&canon)
                    && openai_dir.is_dir()
                    && !is_forbidden_host_secret_path(&openai_dir, home_dir)
                {
                    let dir_str = openai_dir.to_string_lossy().into_owned();
                    push_ro_bind(&mut binds, &mut seen_guests, openai_dir, dir_str);
                    mounted_pkg_dir = true;
                }
                if !mounted_pkg_dir
                    && let Ok(rel_opt) = canon.strip_prefix("/opt")
                    && let Some(pkg) = rel_opt.components().next()
                {
                    let pkg_dir = PathBuf::from("/opt").join(pkg.as_os_str());
                    if pkg_dir.is_dir() {
                        let pkg_str = pkg_dir.to_string_lossy().into_owned();
                        push_ro_bind(&mut binds, &mut seen_guests, pkg_dir, pkg_str);
                        mounted_pkg_dir = true;
                    }
                }
                if !mounted_pkg_dir && canon.is_file() {
                    let canon_str = canon.to_string_lossy().into_owned();
                    push_ro_bind(&mut binds, &mut seen_guests, canon.clone(), canon_str);
                }
            }
            if found != canon
                && !is_covered_by_binds(&found, &binds, &symlinks)
                && !is_forbidden_host_secret_path(&found, home_dir)
                && canon.is_file()
            {
                if let Some(parent) = canon.parent() {
                    active_agent_bin_dir = Some(parent.to_string_lossy().into_owned());
                }
            } else if let Some(parent) = found.parent() {
                active_agent_bin_dir = Some(parent.to_string_lossy().into_owned());
            }
        }
        active_agent_found = Some(found);
        active_agent_canon = Some(canon);
    }

    // 6. Guest PATH construction (only directories covered by read-only binds).
    let mut guest_path_dirs: Vec<String> = Vec::new();
    let mut push_path_dir = |dir_str: String| {
        if !dir_str.is_empty() && !guest_path_dirs.contains(&dir_str) {
            guest_path_dirs.push(dir_str);
        }
    };
    if let Some(dir) = active_agent_bin_dir {
        let dir_path = Path::new(&dir);
        if is_covered_by_binds(dir_path, &binds, &symlinks)
            || binds
                .iter()
                .any(|b| Path::new(&b.guest_path).parent() == Some(dir_path))
        {
            push_path_dir(dir);
        }
    }
    if let Some(raw_path) = host_path_env {
        for dir in std::env::split_paths(raw_path) {
            if dir.is_absolute() && is_covered_by_binds(&dir, &binds, &symlinks) {
                push_path_dir(dir.to_string_lossy().into_owned());
            }
        }
    }
    for std_dir in [
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ] {
        if is_covered_by_binds(Path::new(std_dir), &binds, &symlinks) {
            push_path_dir(std_dir.to_string());
        }
    }

    // 7. Unselected agent isolation across all guest PATH directories.
    let mut extra_deny_paths: BTreeSet<String> = BTreeSet::new();
    if let Some(ref active) = active_agent {
        for other in AgentKind::all_registered() {
            if &other == active {
                continue;
            }
            for dir_str in &guest_path_dirs {
                let cand = Path::new(dir_str).join(other.binary_name());
                let Ok(meta) = fs::symlink_metadata(&cand) else {
                    continue;
                };
                extra_deny_paths.insert(cand.to_string_lossy().into_owned());
                if meta.file_type().is_symlink()
                    && let Ok(canon) = fs::canonicalize(&cand)
                {
                    let base_name = canon.file_name().and_then(OsStr::to_str).unwrap_or("");
                    let is_shared = SHARED_INTERPRETERS.contains(&base_name);
                    let is_active = active_agent_canon.as_deref() == Some(canon.as_path());
                    if !is_shared
                        && !is_active
                        && canon.is_file()
                        && is_covered_by_binds(&canon, &binds, &symlinks)
                    {
                        extra_deny_paths.insert(canon.to_string_lossy().into_owned());
                    }
                    if other == AgentKind::Codex && !is_active {
                        if let Some(pkg_root) = find_codex_package_root(&canon)
                            && is_covered_by_binds(&pkg_root, &binds, &symlinks)
                        {
                            extra_deny_paths.insert(pkg_root.to_string_lossy().into_owned());
                        }
                        for vendor_bin in discover_codex_vendor_binaries(&canon) {
                            if is_covered_by_binds(&vendor_bin, &binds, &symlinks) {
                                extra_deny_paths.insert(vendor_bin.to_string_lossy().into_owned());
                            }
                        }
                    }
                }
            }
        }
    }

    // 8. Canonical and guest-mapped host binary aliases for strict /proc binary-identity attribution.
    let mut binary_aliases: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let record_alias = |aliases: &mut BTreeMap<String, Vec<String>>, bin_name: &str, p: &Path| {
        if is_writable_or_pseudo_path(p) || !is_covered_by_binds(p, &binds, &symlinks) {
            return;
        }
        let s = p.to_string_lossy().into_owned();
        let list = aliases.entry(bin_name.to_string()).or_default();
        if !list.contains(&s) {
            list.push(s);
        }
    };
    for bin_name in policy_binary_names {
        if let Some(ref active) = active_agent
            && let Ok(owner) = AgentKind::parse(bin_name)
            && &owner != active
        {
            continue;
        }
        let mut candidates: Vec<PathBuf> = Vec::new();
        for dir_str in &guest_path_dirs {
            let p = Path::new(dir_str).join(bin_name);
            if is_executable_file(&p) {
                candidates.push(p);
            }
        }
        for cand in candidates {
            record_alias(&mut binary_aliases, bin_name, &cand);
            if let Ok(canon) = fs::canonicalize(&cand) {
                record_alias(&mut binary_aliases, bin_name, &canon);
                if let Some(guest_mapped) = map_host_path_to_guest_path(&canon, &binds) {
                    record_alias(&mut binary_aliases, bin_name, &guest_mapped);
                }
            }
        }
    }
    if policy_binary_names.contains("python3")
        && let Some(home) = home_dir
    {
        for cand in collect_managed_python_aliases(home) {
            record_alias(&mut binary_aliases, "python3", &cand);
            if let Some(guest_mapped) = map_host_path_to_guest_path(&cand, &binds) {
                record_alias(&mut binary_aliases, "python3", &guest_mapped);
            }
        }
    }
    // 8b. rustup toolchain cargo binaries under the bound ~/.rustup. rustup execs
    // <RUSTUP_HOME>/toolchains/<name>/bin/cargo, which no policy rule lists by default.
    // Symlinked toolchain entries are followed only when their canonical target is itself
    // covered by a read-only bind; otherwise they are skipped.
    let rustup_bind = home_dir.and_then(|home| {
        let guest = home.join(".rustup").to_string_lossy().into_owned();
        binds.iter().find(|b| b.guest_path == guest).cloned()
    });
    let rustup_home = rustup_bind.as_ref().map(|b| b.guest_path.clone());
    if let (Some(rustup_bind), true) = (rustup_bind, policy_binary_names.contains("cargo")) {
        let host_toolchains = rustup_bind.host_path.join("toolchains");
        let mut names: Vec<String> = fs::read_dir(&host_toolchains)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        for name in names {
            let rel = Path::new("toolchains")
                .join(&name)
                .join("bin")
                .join("cargo");
            let host_cargo = rustup_bind.host_path.join(&rel);
            if !is_executable_file(&host_cargo) {
                continue;
            }
            let Ok(canon) = fs::canonicalize(&host_cargo) else {
                continue;
            };
            let Some(guest_canon) = map_host_path_to_guest_path(&canon, &binds) else {
                continue;
            };
            record_alias(&mut binary_aliases, "cargo", &guest_canon);
            if canon == host_cargo {
                let guest_cargo = Path::new(&rustup_bind.guest_path).join(&rel);
                record_alias(&mut binary_aliases, "cargo", &guest_cargo);
            }
        }
    }

    if let Some(ref active) = active_agent {
        let bin_name = active.binary_name();
        if let Some(ref guest_exec) = active_agent_guest_exec {
            record_alias(&mut binary_aliases, &bin_name, guest_exec);
        }
        if let Some(ref found) = active_agent_found {
            record_alias(&mut binary_aliases, &bin_name, found);
        }
        if let Some(ref canon) = active_agent_canon {
            record_alias(&mut binary_aliases, &bin_name, canon);
            if let Some(guest_mapped) = map_host_path_to_guest_path(canon, &binds) {
                record_alias(&mut binary_aliases, &bin_name, &guest_mapped);
            }
            if *active == AgentKind::Codex {
                for vendor_bin in discover_codex_vendor_binaries(canon) {
                    record_alias(&mut binary_aliases, &bin_name, &vendor_bin);
                    if let Some(guest_mapped) = map_host_path_to_guest_path(&vendor_bin, &binds) {
                        record_alias(&mut binary_aliases, &bin_name, &guest_mapped);
                    }
                }
            }
        }
    }

    Ok(HostRootfsPlan {
        binds,
        symlinks,
        guest_path_dirs,
        extra_deny_paths: extra_deny_paths.into_iter().collect(),
        binary_aliases,
        rustup_home,
    })
}

/// Returns `true` if creating a stub at `guest_path` would descend through a symlink.
fn has_symlink_ancestor(guest_path: &str, symlinks: &[SkeletonSymlink]) -> bool {
    symlinks
        .iter()
        .any(|link| str_is_child_of(guest_path, &link.guest_path))
}

/// Materializes an ephemeral read-only skeleton rootfs directory for zero-overlay mode.
///
/// Creates standard FHS mountpoints, synthetic non-secret `/etc/{passwd,group,hosts,resolv.conf}`,
/// preserved host symlinks, and empty mountpoint stubs for every bind mount not beneath a
/// `tmpfs` root or another bind mount.
pub fn materialize_host_skeleton(
    skeleton_root: &Path,
    plan: &HostRootfsPlan,
    all_binds: &[HostBindMount],
) -> Result<(), String> {
    fs::create_dir_all(skeleton_root).map_err(|e| {
        format!(
            "failed to create host-rootfs skeleton {}: {e}",
            skeleton_root.display()
        )
    })?;
    #[cfg(unix)]
    let _ = fs::set_permissions(skeleton_root, fs::Permissions::from_mode(0o755));

    for rel in [
        "usr",
        "etc",
        "etc/dbus-1/session.d",
        "dev",
        "proc",
        "sys",
        "tmp",
        "run",
        "var",
        "var/tmp",
        "var/cache",
        "var/lib/dbus",
        "var/log",
        "opt",
        "workspace",
        "sandbox",
        "mnt",
        "root",
        "home",
    ] {
        let dir = skeleton_root.join(rel);
        fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create skeleton dir {}: {e}", dir.display()))?;
    }

    for (rel, target) in [
        ("var/run", "/run"),
        ("var/lock", "/run/lock"),
        ("var/lib/dbus/machine-id", "/etc/machine-id"),
    ] {
        let link_path = skeleton_root.join(rel);
        if fs::symlink_metadata(&link_path).is_err() {
            #[cfg(unix)]
            std::os::unix::fs::symlink(target, &link_path).map_err(|e| {
                format!(
                    "failed to create skeleton symlink {} -> {target}: {e}",
                    link_path.display()
                )
            })?;
            #[cfg(not(unix))]
            return Err(format!(
                "failed to create skeleton symlink {} -> {target}: unsupported on non-Unix host",
                link_path.display()
            ));
        }
    }

    let synthetic_files = [
        (
            "etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\n\
             nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n\
             sandbox:x:1000:1000:sandbox:/sandbox:/bin/bash\n",
        ),
        (
            "etc/group",
            "root:x:0:\n\
             nogroup:x:65534:\n\
             sandbox:x:1000:\n",
        ),
        (
            "etc/hosts",
            "127.0.0.1 localhost host.gshell.internal host.openshell.internal\n\
             ::1 localhost\n",
        ),
        ("etc/resolv.conf", "nameserver 127.0.0.1\n"),
        ("etc/machine-id", "677368656c6c73616e64626f78303031\n"),
    ];
    for (rel, content) in synthetic_files {
        let path = skeleton_root.join(rel);
        fs::write(&path, content.as_bytes())
            .map_err(|e| format!("failed to write synthetic {}: {e}", path.display()))?;
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("failed to chmod synthetic {}: {e}", path.display()))?;
    }

    for link in &plan.symlinks {
        let rel = link.guest_path.trim_start_matches('/');
        if rel.is_empty() || has_symlink_ancestor(&link.guest_path, &plan.symlinks) {
            continue;
        }
        let dest = skeleton_root.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create parent for skeleton symlink {}: {e}",
                    dest.display()
                )
            })?;
        }
        if fs::symlink_metadata(&dest).is_err() {
            #[cfg(unix)]
            std::os::unix::fs::symlink(&link.target, &dest).map_err(|e| {
                format!(
                    "failed to create skeleton symlink {} -> {}: {e}",
                    dest.display(),
                    link.target.display()
                )
            })?;
            #[cfg(not(unix))]
            return Err(format!(
                "failed to create skeleton symlink {} -> {}: unsupported on non-Unix host",
                dest.display(),
                link.target.display()
            ));
        }
    }

    // Create empty mountpoint stubs so --overlay2=none (read-only /) never fails to mount.
    for bind in all_binds {
        if TMPFS_MOUNT_ROOTS
            .iter()
            .any(|root| str_is_child_of(&bind.guest_path, root))
        {
            continue;
        }
        if all_binds.iter().any(|other| {
            other.guest_path != bind.guest_path
                && str_is_child_of(&bind.guest_path, &other.guest_path)
        }) {
            continue;
        }
        if has_symlink_ancestor(&bind.guest_path, &plan.symlinks) {
            continue;
        }
        let rel = bind.guest_path.trim_start_matches('/');
        if rel.is_empty() {
            continue;
        }
        let stub = skeleton_root.join(rel);
        if fs::symlink_metadata(&stub).is_ok() {
            continue;
        }
        if bind.host_path.is_dir() {
            fs::create_dir_all(&stub)
                .map_err(|e| format!("failed to create mount stub dir {}: {e}", stub.display()))?;
        } else {
            if let Some(parent) = stub.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "failed to create mount stub parent {}: {e}",
                        parent.display()
                    )
                })?;
            }
            fs::write(&stub, b"")
                .map_err(|e| format!("failed to create mount stub file {}: {e}", stub.display()))?;
        }
    }

    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::crypto::generate_capability_token;

    #[test]
    fn test_resolve_rootfs_mode_linux_macos_and_kill_switch() {
        let flags_on = FeatureFlags::default();
        let mut flags_off = FeatureFlags::default();
        flags_off
            .flags
            .insert("gshell.disable-host-rootfs".to_string(), true);

        // Linux auto defaults to Host unless --rootfs is explicit or kill-switch is set.
        assert_eq!(
            resolve_rootfs_mode("auto", None, false, &flags_on, "linux").expect("linux auto"),
            EffectiveRootfsMode::Host
        );
        assert_eq!(
            resolve_rootfs_mode("auto", None, true, &flags_on, "linux")
                .expect("linux explicit rootfs"),
            EffectiveRootfsMode::Image
        );
        assert_eq!(
            resolve_rootfs_mode("auto", None, false, &flags_off, "linux")
                .expect("linux kill-switch"),
            EffectiveRootfsMode::Image
        );
        assert_eq!(
            resolve_rootfs_mode("auto", Some("image"), false, &flags_on, "linux")
                .expect("linux cli image"),
            EffectiveRootfsMode::Image
        );
        assert_eq!(
            resolve_rootfs_mode("image", Some("host"), true, &flags_on, "linux")
                .expect("linux cli host override"),
            EffectiveRootfsMode::Host
        );
        assert_eq!(
            resolve_rootfs_mode("host", None, false, &flags_off, "linux")
                .expect("linux host disabled by flag"),
            EffectiveRootfsMode::Image
        );

        // macOS always uses Image and rejects explicit Host mode.
        assert_eq!(
            resolve_rootfs_mode("auto", None, false, &flags_on, "macos").expect("mac auto"),
            EffectiveRootfsMode::Image
        );
        assert_eq!(
            resolve_rootfs_mode("image", None, false, &flags_on, "macos").expect("mac image"),
            EffectiveRootfsMode::Image
        );
        assert!(resolve_rootfs_mode("host", None, false, &flags_on, "macos").is_err());
        assert!(resolve_rootfs_mode("auto", Some("bogus"), false, &flags_on, "linux").is_err());
    }

    #[test]
    fn test_is_forbidden_host_secret_path() {
        let home = Path::new("/home/alice");
        for bad in [
            "/etc/shadow",
            "/etc/sudoers",
            "/etc/sudoers.d/alice",
            "/etc/ssh/ssh_host_rsa_key",
            "/etc/ssl/private/key.pem",
            "/etc/gshell/keys.env",
            "/etc/openshell/keys.env",
            "/home/alice/.ssh",
            "/home/alice/.aws/credentials",
            "/home/alice/.cargo/credentials.toml",
            "/home/alice/.config/gshell/keys.env",
            "/home/alice/.npmrc",
            "/home/alice/.claude/settings.json",
        ] {
            assert!(
                is_forbidden_host_secret_path(Path::new(bad), Some(home)),
                "expected forbidden: {bad}"
            );
        }
        for ok in [
            "/etc/ssl/certs",
            "/etc/nsswitch.conf",
            "/home/alice/.local/bin",
            "/home/alice/.cargo/bin",
            "/usr/bin/curl",
        ] {
            assert!(
                !is_forbidden_host_secret_path(Path::new(ok), Some(home)),
                "expected allowed: {ok}"
            );
        }
    }

    #[test]
    fn test_plan_and_materialize_host_skeleton_curated_etc_and_stubs() {
        let base = std::env::temp_dir().join(format!(
            "gshell-host-rootfs-test-{}",
            generate_capability_token().expect("rand")
        ));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let fake_local_bin = fake_home.join(".local/bin");
        let fake_claude_share = fake_home.join(".local/share/claude/versions");
        let skeleton = base.join("skeleton");
        let ws = base.join("ws");
        let extra_file = base.join("extra-file.txt");

        fs::create_dir_all(&fake_local_bin).expect("mkdir local bin");
        fs::create_dir_all(&fake_claude_share).expect("mkdir claude share");
        fs::create_dir_all(&ws).expect("mkdir ws");
        fs::write(&extra_file, b"hi").expect("write extra file");

        let real_claude = fake_claude_share.join("2.1.0");
        fs::write(&real_claude, b"#!/bin/sh\n").expect("write claude");
        fs::set_permissions(&real_claude, fs::Permissions::from_mode(0o755)).expect("chmod claude");
        std::os::unix::fs::symlink(&real_claude, fake_local_bin.join("claude"))
            .expect("link claude");

        let fake_codex = fake_local_bin.join("codex");
        fs::write(&fake_codex, b"#!/bin/sh\n").expect("write codex");
        fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).expect("chmod codex");

        let path_env = format!("{}:/usr/bin:/bin", fake_local_bin.display());
        let mut policy_bins = BTreeSet::new();
        policy_bins.insert("claude".to_string());
        policy_bins.insert("codex".to_string());
        policy_bins.insert("sh".to_string());

        let plan = plan_host_rootfs(
            Some(OsStr::new(&path_env)),
            Some(&fake_home),
            Some(AgentKind::Claude),
            &policy_bins,
        )
        .expect("plan host rootfs");

        // Never exposes forbidden host /etc secret paths.
        for bind in &plan.binds {
            assert!(
                !is_forbidden_host_secret_path(&PathBuf::from(&bind.guest_path), Some(&fake_home)),
                "forbidden host path leaked into binds: {}",
                bind.guest_path
            );
            assert!(bind.read_only, "all host rootfs binds must be ro");
        }
        assert!(plan.binds.iter().any(|b| b.guest_path == "/usr"));
        assert!(
            plan.binds
                .iter()
                .any(|b| b.guest_path == fake_local_bin.to_string_lossy())
        );
        assert!(
            plan.extra_deny_paths
                .contains(&fake_codex.to_string_lossy().into_owned())
        );
        assert!(
            !plan
                .extra_deny_paths
                .contains(&fake_local_bin.join("claude").to_string_lossy().into_owned())
        );
        let link_claude_str = fake_local_bin.join("claude").to_string_lossy().into_owned();
        if let Some(claude_aliases) = plan.binary_aliases.get("claude") {
            assert!(
                !claude_aliases.contains(&link_claude_str),
                "writable /tmp path {link_claude_str} must not be emitted in binary_aliases: {claude_aliases:?}"
            );
        }
        // Symlinked non-/tmp system binary (sh -> dash) records both link and canonical target.
        let sh_aliases = plan
            .binary_aliases
            .get("sh")
            .expect("sh binary aliases must be populated");
        assert!(
            sh_aliases
                .iter()
                .any(|p| p == "/usr/bin/sh" || p == "/bin/sh"),
            "expected sh link path in aliases: {sh_aliases:?}"
        );
        if let Ok(sh_canon) = fs::canonicalize("/bin/sh") {
            let sh_canon_str = sh_canon.to_string_lossy().into_owned();
            assert!(
                sh_aliases.contains(&sh_canon_str),
                "expected canonical target {sh_canon_str} in sh aliases: {sh_aliases:?}"
            );
        }
        // Verify longest-prefix host-to-guest mapping for symlinked tool directories.
        let synthetic_binds = vec![
            HostBindMount {
                host_path: PathBuf::from("/opt/store"),
                guest_path: "/home/alice/.local/share".to_string(),
                read_only: true,
            },
            HostBindMount {
                host_path: PathBuf::from("/opt/store/claude-real"),
                guest_path: "/home/alice/.local/share/claude".to_string(),
                read_only: true,
            },
        ];
        assert_eq!(
            map_host_path_to_guest_path(
                Path::new("/opt/store/claude-real/versions/2.1.0"),
                &synthetic_binds
            ),
            Some(PathBuf::from(
                "/home/alice/.local/share/claude/versions/2.1.0"
            ))
        );
        assert!(
            !plan.binary_aliases.contains_key("codex"),
            "unselected agent alias must not be emitted"
        );

        let mut all_binds = plan.binds.clone();
        all_binds.push(HostBindMount {
            host_path: ws.clone(),
            guest_path: "/workspace".to_string(),
            read_only: false,
        });
        all_binds.push(HostBindMount {
            host_path: extra_file.clone(),
            guest_path: "/mnt/extra-file.txt".to_string(),
            read_only: true,
        });
        all_binds.push(HostBindMount {
            host_path: base.join("dot"),
            guest_path: "/root/.claude".to_string(),
            read_only: false,
        });

        materialize_host_skeleton(&skeleton, &plan, &all_binds).expect("materialize skeleton");

        for synthetic in ["etc/passwd", "etc/group", "etc/hosts", "etc/resolv.conf"] {
            assert!(
                skeleton.join(synthetic).is_file(),
                "missing synthetic {synthetic}"
            );
        }
        let hosts = fs::read_to_string(skeleton.join("etc/hosts")).expect("read hosts");
        assert!(hosts.contains("host.gshell.internal"));
        assert!(skeleton.join("mnt/extra-file.txt").is_file());
        assert!(skeleton.join("workspace").is_dir());
        assert!(!skeleton.join("root/.claude").exists());

        let discovered = discover_host_agents(Some(OsStr::new(&path_env)), Some(&fake_home));
        assert!(discovered.contains(&AgentKind::Claude));
        assert!(discovered.contains(&AgentKind::Codex));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_discover_codex_vendor_binaries_layouts() {
        let base = std::env::temp_dir().join(format!(
            "gshell-codex-vendor-test-{}",
            generate_capability_token().expect("rand")
        ));
        let _ = fs::remove_dir_all(&base);

        let scope = base.join("node_modules/@openai");
        let pkg = scope.join("codex");
        let entry = pkg.join("bin/codex.js");
        let nested_bin = pkg.join(
            "node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex",
        );
        let nested_helper = pkg.join(
            "node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex-code-mode-host",
        );
        let hoisted_bin =
            scope.join("codex-linux-arm64/vendor/aarch64-unknown-linux-musl/bin/codex");
        let legacy_bin = pkg.join("vendor/x86_64-unknown-linux-musl/codex/codex");

        for f in [
            &entry,
            &nested_bin,
            &nested_helper,
            &hoisted_bin,
            &legacy_bin,
        ] {
            fs::create_dir_all(f.parent().expect("parent")).expect("mkdir");
            fs::write(f, b"#!/bin/sh\n").expect("write");
            fs::set_permissions(f, fs::Permissions::from_mode(0o755)).expect("chmod");
        }

        let found = discover_codex_vendor_binaries(&entry);
        for expected in [&nested_bin, &nested_helper, &hoisted_bin, &legacy_bin] {
            let canon = fs::canonicalize(expected).unwrap_or_else(|_| expected.clone());
            assert!(
                found.contains(&canon),
                "expected {} in discovered vendor binaries: {found:?}",
                canon.display()
            );
        }
        assert_eq!(find_enclosing_openai_scope_dir(&entry), Some(scope));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_plan_host_rootfs_agy_home_gemini_bin_and_dbus_skeleton() {
        let base = std::env::temp_dir().join(format!(
            "gshell-agy-home-bin-test-{}",
            generate_capability_token().expect("rand")
        ));
        let _ = fs::remove_dir_all(&base);

        let fake_home = base.join("home");
        let fake_local_bin = fake_home.join(".local/bin");
        let fake_gemini_bin = fake_home.join(".gemini/bin");
        let fake_oauth = fake_home.join(".gemini/oauth_creds.json");
        let skeleton = base.join("skeleton");
        fs::create_dir_all(&fake_local_bin).expect("mkdir local bin");
        fs::create_dir_all(&fake_gemini_bin).expect("mkdir gemini bin");

        let real_agy = fake_gemini_bin.join("agy");
        fs::write(&real_agy, b"#!/bin/sh\n").expect("write agy");
        fs::set_permissions(&real_agy, fs::Permissions::from_mode(0o755)).expect("chmod agy");
        fs::write(&fake_oauth, b"{}").expect("write oauth");
        fs::set_permissions(&fake_oauth, fs::Permissions::from_mode(0o755)).expect("chmod oauth");

        let fake_claude = fake_local_bin.join("claude");
        fs::write(&fake_claude, b"#!/bin/sh\n").expect("write claude");
        fs::set_permissions(&fake_claude, fs::Permissions::from_mode(0o755)).expect("chmod claude");

        let path_env = "/usr/bin:/bin";
        let policy_bins = BTreeSet::from(["agy".to_string(), "claude".to_string()]);

        // 1. discover_host_agents finds agy under ~/.gemini/bin even when absent from PATH.
        let discovered = discover_host_agents(Some(OsStr::new(path_env)), Some(&fake_home));
        assert!(discovered.contains(&AgentKind::Agy));

        // 2. plan_host_rootfs proxies only ~/.gemini/bin/agy RO at /opt/gshell-agent/bin/agy.
        let plan = plan_host_rootfs(
            Some(OsStr::new(path_env)),
            Some(&fake_home),
            Some(AgentKind::Agy),
            &policy_bins,
        )
        .expect("plan host rootfs for agy");
        let canon_agy = fs::canonicalize(&real_agy).unwrap_or_else(|_| real_agy.clone());
        let agy_bind = plan
            .binds
            .iter()
            .find(|b| b.guest_path == "/opt/gshell-agent/bin/agy")
            .expect("expected /opt/gshell-agent/bin/agy RO bind");
        assert!(agy_bind.read_only);
        assert_eq!(agy_bind.host_path, canon_agy);
        assert_eq!(
            plan.guest_path_dirs.first().map(String::as_str),
            Some("/opt/gshell-agent/bin")
        );
        assert!(
            plan.binary_aliases
                .get("agy")
                .is_some_and(|list| list.contains(&"/opt/gshell-agent/bin/agy".to_string()))
        );
        for bind in &plan.binds {
            assert_ne!(bind.host_path, fake_home.join(".gemini"));
            assert_ne!(bind.host_path, fake_oauth);
            assert!(
                !bind.guest_path.ends_with("/.gemini")
                    && !bind.guest_path.ends_with("/oauth_creds.json"),
                "leaked .gemini path into binds: {}",
                bind.guest_path
            );
        }

        // 3. Symlink ~/.local/bin/agy -> ~/.gemini/bin/agy resolves cleanly to /opt/gshell-agent/bin/agy.
        std::os::unix::fs::symlink(&real_agy, fake_local_bin.join("agy")).expect("link agy");
        let symlink_path_env = format!("{}:/usr/bin:/bin", fake_local_bin.display());
        let sym_plan = plan_host_rootfs(
            Some(OsStr::new(&symlink_path_env)),
            Some(&fake_home),
            Some(AgentKind::Agy),
            &policy_bins,
        )
        .expect("plan host rootfs for symlinked agy");
        assert!(
            sym_plan
                .binds
                .iter()
                .any(|b| b.guest_path == "/opt/gshell-agent/bin/agy" && b.read_only)
        );
        assert_eq!(
            sym_plan.guest_path_dirs.first().map(String::as_str),
            Some("/opt/gshell-agent/bin")
        );

        // 4. Symlink ~/.local/bin/agy -> ~/.gemini/oauth_creds.json is rejected loudly.
        let _ = fs::remove_file(fake_local_bin.join("agy"));
        std::os::unix::fs::symlink(&fake_oauth, fake_local_bin.join("agy"))
            .expect("link agy to oauth");
        assert!(
            plan_host_rootfs(
                Some(OsStr::new(&symlink_path_env)),
                Some(&fake_home),
                Some(AgentKind::Agy),
                &policy_bins,
            )
            .is_err()
        );

        // 5. Claude sessions never bind or expose ~/.gemini/bin/agy.
        let _ = fs::remove_file(fake_local_bin.join("agy"));
        let claude_plan = plan_host_rootfs(
            Some(OsStr::new(&symlink_path_env)),
            Some(&fake_home),
            Some(AgentKind::Claude),
            &policy_bins,
        )
        .expect("plan host rootfs for claude");
        assert!(
            claude_plan.binds.iter().all(
                |b| !b.guest_path.contains("/gshell-agent/bin/agy") && b.host_path != canon_agy
            )
        );

        // 6. Skeleton includes synthetic machine-id, D-Bus session.d, var/lib/dbus/machine-id symlink, and agy stub.
        materialize_host_skeleton(&skeleton, &plan, &plan.binds).expect("materialize skeleton");
        let mid_path = skeleton.join("etc/machine-id");
        let mid_content = fs::read_to_string(&mid_path).expect("read machine-id");
        assert_eq!(mid_content.len(), 33);
        assert!(mid_content.ends_with('\n'));
        assert!(
            mid_content
                .trim_end()
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_eq!(
            fs::metadata(&mid_path)
                .expect("stat machine-id")
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert!(skeleton.join("etc/dbus-1/session.d").is_dir());
        assert_eq!(
            fs::read_link(skeleton.join("var/lib/dbus/machine-id")).expect("read dbus mid link"),
            PathBuf::from("/etc/machine-id")
        );
        assert!(skeleton.join("opt/gshell-agent/bin/agy").is_file());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_plan_host_rootfs_codex_standalone_home_bin() {
        let base = std::env::temp_dir().join(format!(
            "gshell-codex-home-bin-test-{}",
            generate_capability_token().expect("rand")
        ));
        let _ = fs::remove_dir_all(&base);

        let fake_home = base.join("home");
        let fake_local_bin = fake_home.join(".local/bin");
        let fake_codex_bin_dir = fake_home
            .join(".codex/packages/standalone/releases/0.173.0-x86_64-unknown-linux-musl/bin");
        let fake_auth = fake_home.join(".codex/auth.json");
        fs::create_dir_all(&fake_local_bin).expect("mkdir local bin");
        fs::create_dir_all(&fake_codex_bin_dir).expect("mkdir codex standalone bin");

        let real_codex = fake_codex_bin_dir.join("codex");
        fs::write(&real_codex, b"#!/bin/sh\n").expect("write codex");
        fs::set_permissions(&real_codex, fs::Permissions::from_mode(0o755)).expect("chmod codex");
        fs::write(&fake_auth, b"{}").expect("write auth");
        fs::set_permissions(&fake_auth, fs::Permissions::from_mode(0o755)).expect("chmod auth");

        let fake_claude = fake_local_bin.join("claude");
        fs::write(&fake_claude, b"#!/bin/sh\n").expect("write claude");
        fs::set_permissions(&fake_claude, fs::Permissions::from_mode(0o755)).expect("chmod claude");

        std::os::unix::fs::symlink(&real_codex, fake_local_bin.join("codex")).expect("link codex");
        let path_env = format!("{}:/usr/bin:/bin", fake_local_bin.display());
        let policy_bins = BTreeSet::from(["codex".to_string(), "claude".to_string()]);

        // 1. Symlink ~/.local/bin/codex -> ~/.codex/packages/standalone/releases/.../bin/codex
        //    proxies only the binary RO at /opt/gshell-agent/bin/codex without exposing ~/.codex.
        let plan = plan_host_rootfs(
            Some(OsStr::new(&path_env)),
            Some(&fake_home),
            Some(AgentKind::Codex),
            &policy_bins,
        )
        .expect("plan host rootfs for standalone codex");
        let canon_codex = fs::canonicalize(&real_codex).unwrap_or_else(|_| real_codex.clone());
        let codex_bind = plan
            .binds
            .iter()
            .find(|b| b.guest_path == "/opt/gshell-agent/bin/codex")
            .expect("expected /opt/gshell-agent/bin/codex RO bind");
        assert!(codex_bind.read_only);
        assert_eq!(codex_bind.host_path, canon_codex);
        assert_eq!(
            plan.guest_path_dirs.first().map(String::as_str),
            Some("/opt/gshell-agent/bin")
        );
        for bind in &plan.binds {
            assert_ne!(bind.host_path, fake_home.join(".codex"));
            assert_ne!(bind.host_path, fake_auth);
            assert!(
                !bind.guest_path.ends_with("/.codex") && !bind.guest_path.ends_with("/auth.json"),
                "leaked .codex path into binds: {}",
                bind.guest_path
            );
        }

        // 2. Symlink ~/.local/bin/codex -> ~/.codex/auth.json is rejected loudly.
        let _ = fs::remove_file(fake_local_bin.join("codex"));
        std::os::unix::fs::symlink(&fake_auth, fake_local_bin.join("codex"))
            .expect("link codex to auth");
        assert!(
            plan_host_rootfs(
                Some(OsStr::new(&path_env)),
                Some(&fake_home),
                Some(AgentKind::Codex),
                &policy_bins,
            )
            .is_err()
        );

        // 3. Claude sessions never bind or expose standalone codex.
        let _ = fs::remove_file(fake_local_bin.join("codex"));
        let claude_plan = plan_host_rootfs(
            Some(OsStr::new(&path_env)),
            Some(&fake_home),
            Some(AgentKind::Claude),
            &policy_bins,
        )
        .expect("plan host rootfs for claude");
        assert!(claude_plan.binds.iter().all(|b| {
            !b.guest_path.contains("/gshell-agent/bin/codex") && b.host_path != canon_codex
        }));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_hermes_forbidden_home_dir_and_uv_python_aliases() {
        let base = std::env::temp_dir().join(format!(
            "gshell-hermes-rootfs-test-{}",
            generate_capability_token().expect("rand")
        ));
        let _ = fs::remove_dir_all(&base);

        let fake_home = base.join("home");
        let hermes_bin_dir = fake_home.join(".hermes/hermes-agent/.hermes/bin");
        let hermes_bin = hermes_bin_dir.join("hermes");
        let hermes_auth = fake_home.join(".hermes/auth.json");
        let uv_py_dir = fake_home.join(".local/share/uv/python/cpython-3.11/bin");
        let uv_py = uv_py_dir.join("python3.11");
        fs::create_dir_all(&hermes_bin_dir).expect("mkdir hermes bin");
        fs::create_dir_all(&uv_py_dir).expect("mkdir uv py");
        fs::write(&hermes_bin, b"#!/bin/sh\n").expect("write hermes");
        fs::set_permissions(&hermes_bin, fs::Permissions::from_mode(0o755)).expect("chmod hermes");
        fs::write(&hermes_auth, b"{}").expect("write auth");
        fs::write(&uv_py, b"#!/bin/sh\n").expect("write uv python");
        fs::set_permissions(&uv_py, fs::Permissions::from_mode(0o755)).expect("chmod uv py");

        // 1. .hermes and files beneath it are forbidden from general host-rootfs proxying.
        assert!(is_forbidden_host_secret_path(
            &fake_home.join(".hermes"),
            Some(&fake_home)
        ));
        assert!(is_forbidden_host_secret_path(
            &fake_home.join(".hermes/.env"),
            Some(&fake_home)
        ));
        assert!(is_forbidden_host_secret_path(
            &hermes_auth,
            Some(&fake_home)
        ));

        // 2. Registered hermes spec allows only binaries under declared host_search_dirs.
        let spec = crate::agent::HarnessSpec::from_yaml_str(
            r#"
version: 1
name: hermes
dot_dir: .hermes
host_search_dirs:
  - .hermes/hermes-agent/.hermes/bin
"#,
        )
        .expect("parse hermes spec");
        let canon_hermes = fs::canonicalize(&hermes_bin).unwrap_or(hermes_bin);
        let canon_auth = fs::canonicalize(&hermes_auth).unwrap_or(hermes_auth);
        assert!(is_allowed_agent_home_bin_with_spec(
            &spec,
            &canon_hermes,
            Some(&fake_home)
        ));
        assert!(!is_allowed_agent_home_bin_with_spec(
            &spec,
            &canon_auth,
            Some(&fake_home)
        ));

        // 3. uv-managed python3.11 is discovered by collect_managed_python_aliases and bound RO,
        //    while writable /tmp prefixes remain excluded from binary_aliases.
        let py_found = collect_managed_python_aliases(&fake_home);
        let canon_uv_py = fs::canonicalize(&uv_py).unwrap_or(uv_py);
        assert!(
            py_found.contains(&canon_uv_py),
            "missing uv python3.11 in discovered aliases: {py_found:?}"
        );
        let policy_bins = BTreeSet::from(["python3".to_string()]);
        let plan = plan_host_rootfs(
            Some(OsStr::new("/usr/bin:/bin")),
            Some(&fake_home),
            None,
            &policy_bins,
        )
        .expect("plan host rootfs with uv python");
        let uv_root = fake_home.join(".local/share/uv");
        let canon_uv_root = fs::canonicalize(&uv_root).unwrap_or(uv_root);
        assert!(
            plan.binds
                .iter()
                .any(|b| b.host_path == canon_uv_root && b.read_only),
            "expected .local/share/uv RO bind in plan"
        );
        let py_aliases = plan
            .binary_aliases
            .get("python3")
            .expect("expected python3 aliases");
        assert!(
            !py_aliases.contains(&canon_uv_py.to_string_lossy().into_owned()),
            "writable /tmp path must remain excluded from binary_aliases: {py_aliases:?}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    /// Writes an executable file (mode 0755) for rustup fixture trees.
    fn write_exec_fixture(path: &Path) {
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir fixture");
        fs::write(path, b"#!/bin/sh\n").expect("write fixture");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod fixture");
    }

    /// Builds a fake host home with a rustup tree and returns `(home, base)`.
    fn rustup_fixture_home(base: &Path) -> PathBuf {
        let fake_home = base.join("home");
        let rustup = fake_home.join(".rustup/toolchains");
        write_exec_fixture(&rustup.join("1.98.0-x86_64-unknown-linux-gnu/bin/cargo"));
        write_exec_fixture(&rustup.join("1.97.1-x86_64-unknown-linux-gnu/bin/cargo"));
        // Non-executable cargo entry must never become an alias.
        let not_exec = rustup.join("broken/bin/cargo");
        fs::create_dir_all(not_exec.parent().expect("parent")).expect("mkdir broken");
        fs::write(&not_exec, b"x").expect("write broken");
        fs::set_permissions(&not_exec, fs::Permissions::from_mode(0o644)).expect("chmod broken");
        // Toolchain dir symlinked to a cargo outside every bind must be refused.
        let outside = base.join("outside/cargo");
        write_exec_fixture(&outside);
        let linked = rustup.join("linked/bin");
        fs::create_dir_all(&linked).expect("mkdir linked");
        std::os::unix::fs::symlink(&outside, linked.join("cargo")).expect("link cargo");
        fake_home
    }

    #[test]
    fn test_plan_host_rootfs_rustup_toolchain_cargo_aliases() {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!(
                "rustup-alias-test-{}",
                generate_capability_token().expect("rand")
            ));
        let _ = fs::remove_dir_all(&base);
        let fake_home = rustup_fixture_home(&base);
        let guest_rustup = fake_home.join(".rustup").to_string_lossy().into_owned();
        let policy_bins = BTreeSet::from(["cargo".to_string()]);

        let plan = plan_host_rootfs(
            Some(OsStr::new("/usr/bin:/bin")),
            Some(&fake_home),
            None,
            &policy_bins,
        )
        .expect("plan host rootfs for rustup cargo");

        let toolchain_aliases: Vec<String> = plan
            .binary_aliases
            .get("cargo")
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|p| p.contains("/toolchains/"))
            .collect();
        // Deterministic, sorted by toolchain directory name, one entry per executable toolchain.
        assert_eq!(
            toolchain_aliases,
            vec![
                format!("{guest_rustup}/toolchains/1.97.1-x86_64-unknown-linux-gnu/bin/cargo"),
                format!("{guest_rustup}/toolchains/1.98.0-x86_64-unknown-linux-gnu/bin/cargo"),
            ]
        );
        assert_eq!(plan.rustup_home.as_deref(), Some(guest_rustup.as_str()));
        assert!(toolchain_aliases.iter().all(|p| !p.contains("broken")));
        assert!(toolchain_aliases.iter().all(|p| !p.contains("linked")));

        // Without a cargo rule in policy, no toolchain aliases are recorded.
        let no_cargo = BTreeSet::from(["claude".to_string()]);
        let plan_none = plan_host_rootfs(
            Some(OsStr::new("/usr/bin:/bin")),
            Some(&fake_home),
            None,
            &no_cargo,
        )
        .expect("plan host rootfs without cargo rule");
        assert_eq!(
            plan_none.rustup_home.as_deref(),
            Some(guest_rustup.as_str())
        );
        assert!(
            plan_none
                .binary_aliases
                .get("cargo")
                .is_none_or(|v| v.iter().all(|p| !p.contains("/toolchains/")))
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_plan_host_rootfs_rustup_aliases_refused_for_writable_home() {
        // A home under /tmp is a writable prefix: its rustup toolchains must never become aliases.
        let base = std::env::temp_dir().join(format!(
            "gshell-rustup-writable-test-{}",
            generate_capability_token().expect("rand")
        ));
        let _ = fs::remove_dir_all(&base);
        let fake_home = rustup_fixture_home(&base);
        let policy_bins = BTreeSet::from(["cargo".to_string()]);
        let plan = plan_host_rootfs(
            Some(OsStr::new("/usr/bin:/bin")),
            Some(&fake_home),
            None,
            &policy_bins,
        )
        .expect("plan host rootfs for writable home");
        assert!(
            plan.binary_aliases
                .get("cargo")
                .is_none_or(|v| v.iter().all(|p| !p.contains("/toolchains/")))
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_rustup_paths_under_root_are_never_writable_alias_candidates() {
        // /root stays a blocked alias prefix: rustup under /root/.rustup must be refused.
        assert!(is_writable_or_pseudo_path(Path::new(
            "/root/.rustup/toolchains/1.98.0-x86_64-unknown-linux-gnu/bin/cargo"
        )));
        assert!(!is_writable_or_pseudo_path(Path::new(
            "/home/penguin/.rustup/toolchains/1.98.0-x86_64-unknown-linux-gnu/bin/cargo"
        )));
    }
}
