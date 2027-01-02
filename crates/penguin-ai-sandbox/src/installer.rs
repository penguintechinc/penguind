//! Installer, verifier and remover for the pinned gVisor runtime (`runsc` on
//! Linux, `sentrydarwin` on macOS 26+ `arm64`) and the agent wrapper shims.
//!
//! The only runtime accepted is the one in the archive whose SHA-256 is pinned
//! (compiled in on Linux; configured via `macos_runtime_url` and
//! `macos_runtime_sha256` on macOS 26+ `arm64`). Releases live side by side
//! under `releases/`, and the `current` link names the one in use. macOS
//! `x86_64` is unsupported; on Windows the runtime belongs inside WSL2.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::AiSandboxError;
use crate::tls;

/// Pinned upstream gVisor release tag (Linux main release line).
pub const GVISOR_LINUX_RELEASE: &str = "release-20261222.0";
/// Base URL for pinned gVisor release tarballs.
pub const GVISOR_LINUX_BASE_URL: &str =
    "https://storage.googleapis.com/gvisor/releases/release/20261222.0";
/// Pinned SHA256 for `x86_64/gvisor.tar.bz2`.
pub const SHA256_GVISOR_LINUX_AMD64: &str =
    "a1cd07aee73c564cb77366a8030dbf2ca2174a7ebe7ef7a42a12559869a2347c";
/// Pinned SHA256 for `aarch64/gvisor.tar.bz2`.
pub const SHA256_GVISOR_LINUX_ARM64: &str =
    "32b6329c1d9ad2afbc96ea5b7255dc4c9d5eb0016a1cab1438e2c7413a5ee94e";

/// Pinned `mrene/gvisor` fork repository for macOS (`sentrydarwin`).
pub const SENTRYDARWIN_REPO: &str = "https://github.com/mrene/gvisor.git";
/// Pinned `mrene/gvisor` commit SHA for macOS (`sentrydarwin`).
pub const SENTRYDARWIN_COMMIT: &str = "771270e24ac0e0076b9095c56cf96b056290c992";
/// Minimum supported macOS major version for `sentrydarwin` (`hv_vm_config_set_ipa_granule`).
pub const MACOS_MIN_MAJOR: u32 = 26;
/// Minimum supported Darwin kernel major version (macOS 26 corresponds to Darwin 25).
pub const DARWIN_MIN_MAJOR: u32 = 25;
/// Archive filename for pinned macOS `sentrydarwin` tarballs.
pub const MACOS_ARCHIVE_NAME: &str = "sentrydarwin.tar.gz";
/// Release directory prefix for macOS `sentrydarwin` installs.
pub const SENTRYDARWIN_RELEASE_PREFIX: &str = "sentrydarwin-";

/// Actionable recommendation shown on Windows hosts where native gVisor is unavailable.
pub const WINDOWS_WSL_RECOMMENDATION: &str = "gVisor is not supported natively on Windows yet; \
     we recommend running penguin-ai-sandbox inside Ubuntu on WSL2 \
     (wsl --install -d Ubuntu).";

/// Default agent wrapper shim names installed alongside the gVisor runtime.
pub const AGENT_WRAPPERS: &[&str] = &["gclaude", "gcodex", "gagy", "gopencode"];
/// Maximum allowed gVisor archive download size (256 MiB).
pub const MAX_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// Platform-specific pinned gVisor runtime source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeTarget {
    /// Linux upstream gVisor (`runsc` + `gvisor-bin/*`).
    Linux {
        /// Release tag (e.g. `release-20261222.0`).
        release: &'static str,
        /// Download URL.
        url: String,
        /// Expected lowercase SHA-256 hex digest.
        sha256: &'static str,
        /// Archive filename (`gvisor.tar.bz2`).
        filename: &'static str,
    },
    /// macOS 26+ `arm64` `mrene/gvisor` (`sentrydarwin` with Apple Hypervisor.framework).
    MacOs {
        /// Git repository URL (`https://github.com/mrene/gvisor.git`).
        repo: &'static str,
        /// Pinned commit SHA.
        commit: &'static str,
        /// HTTPS download URL for the pinned `sentrydarwin` `.tar.gz` archive.
        url: String,
        /// Expected lowercase SHA-256 hex digest (64 chars).
        sha256: String,
        /// Archive filename (`sentrydarwin.tar.gz`).
        filename: &'static str,
    },
    /// Windows (unsupported natively; recommends Ubuntu on WSL2).
    WindowsUnsupported {
        /// Recommendation message for the operator.
        recommendation: &'static str,
    },
}

/// Current installation status of the local gVisor runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeInstallStatus {
    /// Whether the platform runtime binary (`runsc` or `sentrydarwin`) is installed.
    pub installed: bool,
    /// Binary name (`runsc` on Linux, `sentrydarwin` on macOS).
    pub binary_name: String,
    /// Path where the runtime binary is (or will be) installed.
    pub binary_path: String,
    /// Pinned gVisor release tag or `mrene/gvisor` commit SHA.
    pub version_ref: String,
    /// Recorded SHA256 of the installed binary, if present.
    pub sha256: Option<String>,
    /// Optional platform note (e.g. WSL2 recommendation on Windows).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Checks whether a Darwin kernel release string (e.g. `"25.0.0"`) meets
/// [`DARWIN_MIN_MAJOR`] (macOS [`MACOS_MIN_MAJOR`]+).
pub fn check_darwin_kernel_release(release: &str) -> Result<(), AiSandboxError> {
    let major_str = release.trim().split('.').next().unwrap_or("");
    let major = major_str.parse::<u32>().map_err(|_| {
        AiSandboxError::Config(format!(
            "macOS gVisor runtime (sentrydarwin) requires macOS {MACOS_MIN_MAJOR}+ \
             (Darwin {DARWIN_MIN_MAJOR}+); could not parse Darwin kernel release '{release}'"
        ))
    })?;
    if major < DARWIN_MIN_MAJOR {
        return Err(AiSandboxError::Config(format!(
            "macOS gVisor runtime (sentrydarwin) requires macOS {MACOS_MIN_MAJOR}+ \
             (Darwin {DARWIN_MIN_MAJOR}+); detected Darwin {release}"
        )));
    }
    Ok(())
}

/// Checks whether the running macOS host's Darwin kernel meets [`DARWIN_MIN_MAJOR`].
/// Returns `Ok(())` on non-macOS hosts.
pub fn current_darwin_kernel_ok() -> Result<(), AiSandboxError> {
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("uname").arg("-r").output().map_err(|e| {
            AiSandboxError::Config(format!(
                "macOS gVisor runtime (sentrydarwin) requires macOS {MACOS_MIN_MAJOR}+ \
                 (Darwin {DARWIN_MIN_MAJOR}+); failed to run uname -r: {e}"
            ))
        })?;
        if !out.status.success() {
            return Err(AiSandboxError::Config(format!(
                "macOS gVisor runtime (sentrydarwin) requires macOS {MACOS_MIN_MAJOR}+ \
                 (Darwin {DARWIN_MIN_MAJOR}+); uname -r exited with {}",
                out.status
            )));
        }
        let rel = String::from_utf8_lossy(&out.stdout);
        check_darwin_kernel_release(&rel)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(())
    }
}

/// Returns the release directory prefix for a `sentrydarwin` commit SHA.
pub fn sentrydarwin_release(commit: &str) -> String {
    format!("{SENTRYDARWIN_RELEASE_PREFIX}{commit}")
}

/// Resolves the pinned gVisor runtime target for `(os, arch)` without any
/// operator-configured macOS pin.
pub fn runtime_target_for(os: &str, arch: &str) -> Result<RuntimeTarget, AiSandboxError> {
    runtime_target_for_config(os, arch, None, None)
}

/// Resolves the pinned gVisor runtime target for `(os, arch)` and optional
/// macOS archive pin (`macos_url`, `macos_sha256`).
///
/// Supported platforms (exact 5):
/// - Linux `x86_64` and `aarch64`: compiled-in upstream `runsc` pin.
/// - macOS 26+ `aarch64`: `sentrydarwin.tar.gz` when both `macos_url`
///   (`https://...`) and `macos_sha256` (64 lowercase hex chars) are set;
///   macOS `x86_64` is explicitly unsupported.
/// - Windows `x86_64` and `aarch64`: WSL2 recommendation (`gwshell.exe`).
pub fn runtime_target_for_config(
    os: &str,
    arch: &str,
    macos_url: Option<&str>,
    macos_sha256: Option<&str>,
) -> Result<RuntimeTarget, AiSandboxError> {
    match (os, arch) {
        ("linux", "x86_64") => Ok(RuntimeTarget::Linux {
            release: GVISOR_LINUX_RELEASE,
            url: format!("{GVISOR_LINUX_BASE_URL}/x86_64/gvisor.tar.bz2"),
            sha256: SHA256_GVISOR_LINUX_AMD64,
            filename: "gvisor.tar.bz2",
        }),
        ("linux", "aarch64") => Ok(RuntimeTarget::Linux {
            release: GVISOR_LINUX_RELEASE,
            url: format!("{GVISOR_LINUX_BASE_URL}/aarch64/gvisor.tar.bz2"),
            sha256: SHA256_GVISOR_LINUX_ARM64,
            filename: "gvisor.tar.bz2",
        }),
        ("macos", "aarch64") => {
            let (Some(url), Some(sha256)) = (macos_url, macos_sha256) else {
                return Err(macos_refusal());
            };
            if !url.starts_with("https://") {
                return Err(AiSandboxError::Config(
                    "macos_runtime_url must start with https://".to_string(),
                ));
            }
            if !crate::policy::validate_etag_hex(sha256) {
                return Err(AiSandboxError::Config(
                    "macos_runtime_sha256 must be 64 lowercase hex characters".to_string(),
                ));
            }
            Ok(RuntimeTarget::MacOs {
                repo: SENTRYDARWIN_REPO,
                commit: SENTRYDARWIN_COMMIT,
                url: url.to_string(),
                sha256: sha256.to_string(),
                filename: MACOS_ARCHIVE_NAME,
            })
        }
        ("macos", "x86_64") => Err(AiSandboxError::Config(format!(
            "macOS x86_64 (Intel) is unsupported: sentrydarwin requires macOS {MACOS_MIN_MAJOR}+ \
             on Apple Silicon (arm64 / aarch64) with Hypervisor.framework"
        ))),
        ("windows", "x86_64") | ("windows", "aarch64") => Ok(RuntimeTarget::WindowsUnsupported {
            recommendation: WINDOWS_WSL_RECOMMENDATION,
        }),
        _ => Err(AiSandboxError::Config(format!(
            "gVisor runtime is not supported on {os}/{arch}"
        ))),
    }
}

/// Computes the lowercase hex SHA-256 digest of `path`.
pub fn file_sha256(path: &Path) -> Result<String, AiSandboxError> {
    let mut f = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

fn hex(digest: &[u8]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Verifies `path` matches `expected_sha256` (case-insensitive hex).
pub fn verify_sha256(path: &Path, expected_sha256: &str) -> Result<(), AiSandboxError> {
    let actual = file_sha256(path)?;
    if !actual.eq_ignore_ascii_case(expected_sha256.trim()) {
        return Err(AiSandboxError::Config(format!(
            "checksum mismatch for {}: got {actual}, expected {expected_sha256}",
            path.display()
        )));
    }
    Ok(())
}

/// Inspects whether the platform gVisor binary is already installed in `bin_dir`.
pub fn inspect_runtime(bin_dir: &Path) -> RuntimeInstallStatus {
    inspect_runtime_for(bin_dir, std::env::consts::OS)
}

/// Inspects whether the gVisor binary for `os` is installed in `bin_dir`.
pub fn inspect_runtime_for(bin_dir: &Path, os: &str) -> RuntimeInstallStatus {
    match os {
        "macos" => {
            // Never reported installed: there is no pinned hash to verify against.
            let bin = bin_dir.join("sentrydarwin");
            RuntimeInstallStatus {
                installed: false,
                binary_name: "sentrydarwin".to_string(),
                binary_path: bin.display().to_string(),
                version_ref: format!("mrene/gvisor@{SENTRYDARWIN_COMMIT}"),
                sha256: None,
                note: Some(macos_refusal().to_string()),
            }
        }
        "windows" => RuntimeInstallStatus {
            installed: false,
            binary_name: "runsc".to_string(),
            binary_path: bin_dir.join("runsc").display().to_string(),
            version_ref: "unsupported".to_string(),
            sha256: None,
            note: Some(WINDOWS_WSL_RECOMMENDATION.to_string()),
        },
        _ => match current_linux_pin() {
            Some(sha) => inspect_linux_runtime(bin_dir, GVISOR_LINUX_RELEASE, sha),
            None => RuntimeInstallStatus {
                installed: false,
                binary_name: "runsc".to_string(),
                binary_path: bin_dir.join("current/runsc").display().to_string(),
                version_ref: GVISOR_LINUX_RELEASE.to_string(),
                sha256: None,
                note: Some("no pinned gVisor archive for this architecture".to_string()),
            },
        },
    }
}

/// The in-module pinned archive digest for `arch` on Linux.
pub(crate) fn current_linux_pin_for(arch: &str) -> Option<&'static str> {
    match arch {
        "x86_64" => Some(SHA256_GVISOR_LINUX_AMD64),
        "aarch64" => Some(SHA256_GVISOR_LINUX_ARM64),
        _ => None,
    }
}

/// The in-module pinned archive digest for the running architecture.
pub(crate) fn current_linux_pin() -> Option<&'static str> {
    current_linux_pin_for(std::env::consts::ARCH)
}

fn macos_refusal() -> AiSandboxError {
    AiSandboxError::Config(
        "macOS gVisor runtime (sentrydarwin) is refused: this build has no pinned binary hash \
         for it, and a checksum stored beside the binary is not trusted"
            .to_string(),
    )
}

/// The verified release archive, kept beside the runtime: it is what the
/// installed files are compared with. Nothing else stored there is trusted.
pub(crate) const ARCHIVE_NAME: &str = "gvisor.tar.bz2";

/// Helper name (under `gvisor-bin`) or `runsc` to lowercase hex SHA-256.
pub(crate) type FileHashes = BTreeMap<String, String>;

const HELPER_DIR: &str = "gvisor-bin";
/// Holds one directory per installed release.
pub(crate) const RELEASES_DIR: &str = "releases";
/// The only link in a runtime directory: it names the release in use, and
/// replacing it is how an install takes effect.
pub(crate) const CURRENT_LINK: &str = "current";
/// Written by earlier builds that installed directly into the directory.
const OLD_MANIFEST: &str = "runtime-manifest.json";
/// Every release name, and so every directory this module makes, starts so.
const RELEASE_PREFIX: &str = "release-";

/// Archive and binary layout descriptor for a pinned runtime release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RuntimeSpec<'a> {
    pub(crate) binary_name: &'a str,
    pub(crate) archive_name: &'a str,
    pub(crate) gzip: bool,
    pub(crate) include_helpers: bool,
}

impl RuntimeSpec<'static> {
    pub(crate) const LINUX: Self = Self {
        binary_name: "runsc",
        archive_name: ARCHIVE_NAME,
        gzip: false,
        include_helpers: true,
    };

    pub(crate) const MACOS: Self = Self {
        binary_name: "sentrydarwin",
        archive_name: MACOS_ARCHIVE_NAME,
        gzip: true,
        include_helpers: false,
    };
}

/// Returns `true` when `name` is a release directory managed by this module.
fn is_release_dir_name(name: &str) -> bool {
    name.starts_with(RELEASE_PREFIX) || name.starts_with(SENTRYDARWIN_RELEASE_PREFIX)
}

/// The release directory `current` names, relative to `bin_dir`.
pub(crate) fn current_release(bin_dir: &Path) -> Option<PathBuf> {
    let target = fs::read_link(bin_dir.join(CURRENT_LINK)).ok()?;
    let mut parts = target.components();
    let inside = matches!(parts.next(), Some(Component::Normal(d)) if d == RELEASES_DIR)
        && matches!(parts.next(), Some(Component::Normal(_)))
        && parts.next().is_none();
    inside.then_some(target)
}

/// Returns `<bin_dir>/current/<binary_name>` when `current` resolves to a
/// release directory inside `releases/`. Callers must also confirm
/// verification status.
pub fn current_runtime_path(bin_dir: &Path, binary_name: &str) -> Option<PathBuf> {
    current_release(bin_dir)?;
    Some(bin_dir.join(CURRENT_LINK).join(binary_name))
}

/// Returns `<bin_dir>/current/runsc` when `current` resolves to a release
/// directory inside `releases/`. Callers must also confirm verification status.
pub fn current_runsc_path(bin_dir: &Path) -> Option<PathBuf> {
    current_runtime_path(bin_dir, "runsc")
}

fn link_dir(target: &Path, link: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(target, link)
    }
}

/// Makes what was written to `path`, a file or directory, survive a crash.
fn sync(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        fs::File::open(path)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

fn mismatch(message: String) -> AiSandboxError {
    AiSandboxError::Config(message)
}

/// Whether a runtime file or directory with this owner and mode can only be
/// changed by `euid` or root.
#[cfg(unix)]
fn only_us_or_root(owner: u32, mode: u32, euid: u32) -> bool {
    (owner == euid || owner == 0) && mode & 0o022 == 0
}

#[cfg(unix)]
fn check_access(path: &Path, meta: &fs::Metadata) -> Result<(), AiSandboxError> {
    use std::os::unix::fs::MetadataExt;
    let euid = nix::unistd::geteuid().as_raw();
    if only_us_or_root(meta.uid(), meta.mode(), euid) {
        return Ok(());
    }
    Err(mismatch(format!(
        "{} can be changed by another user (owner {}, mode {:o}): it must belong to this \
         user or root and not be group or world writable",
        path.display(),
        meta.uid(),
        meta.mode() & 0o7777
    )))
}

#[cfg(not(unix))]
fn check_access(_path: &Path, _meta: &fs::Metadata) -> Result<(), AiSandboxError> {
    Ok(())
}

/// `path` must be what `kind` says, not a link to it.
fn require(path: &Path, directory: bool) -> Result<(), AiSandboxError> {
    let meta = fs::symlink_metadata(path).map_err(|e| absent(path, e))?;
    let right = if directory {
        meta.is_dir()
    } else {
        meta.is_file()
    };
    if !right {
        return Err(mismatch(format!(
            "{} is not a regular {}",
            path.display(),
            if directory { "directory" } else { "file" }
        )));
    }
    check_access(path, &meta)
}

/// A missing file is a fact about the runtime; any other failure to look at
/// one (no permission, no descriptor, a bad disk) is not.
fn absent(path: &Path, err: std::io::Error) -> AiSandboxError {
    if err.kind() == std::io::ErrorKind::NotFound {
        return mismatch(format!("{} is missing: {err}", path.display()));
    }
    AiSandboxError::Unavailable(format!("{}: {err}", path.display()))
}

/// The directory runtime files live in; it may itself be reached by a link.
fn check_bin_dir(bin_dir: &Path) -> Result<(), AiSandboxError> {
    let meta = fs::metadata(bin_dir).map_err(|e| absent(bin_dir, e))?;
    check_access(bin_dir, &meta).map_err(|e| match chmod_remedy(bin_dir, &meta) {
        Some(command) => mismatch(format!("{e}; run: {command}")),
        None => e,
    })
}

/// The command that closes a directory of this user that others can write to.
#[cfg(unix)]
fn chmod_remedy(dir: &Path, meta: &fs::Metadata) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let ours = meta.uid() == nix::unistd::geteuid().as_raw();
    // Quoted for a shell, whatever the name holds.
    let quoted = dir.display().to_string().replace('\'', r"'\''");
    (ours && meta.mode() & 0o022 != 0).then(|| format!("chmod go-w '{quoted}'"))
}

#[cfg(not(unix))]
fn chmod_remedy(_dir: &Path, _meta: &fs::Metadata) -> Option<String> {
    None
}

/// Takes group and other write away from `bin_dir`, a directory this module
/// chose, when it is this user's own. A directory the operator configured is
/// theirs to change: see the command in the check's refusal.
pub(crate) fn repair_bin_dir(bin_dir: &Path) -> Result<(), AiSandboxError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = match fs::symlink_metadata(bin_dir) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        if meta.is_dir() && chmod_remedy(bin_dir, &meta).is_some() {
            set_mode(bin_dir, meta.mode() & 0o7755)?;
            tracing::warn!(path = %bin_dir.display(), "removed group and other write access");
        }
    }
    #[cfg(not(unix))]
    let _ = bin_dir;
    Ok(())
}

/// A new directory only this user can enter.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(dir)
    }
}

fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

fn read_archive(path: &Path) -> Result<Vec<u8>, AiSandboxError> {
    require(path, false)?;
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_DOWNLOAD_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_DOWNLOAD_BYTES {
        return Err(mismatch(format!("{} is too large", path.display())));
    }
    Ok(bytes)
}

/// Sets its flag when dropped, so that work on a blocking thread learns that
/// whoever waited for it has given up.
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Runs `command` with `input` on its stdin until it ends. Once `cancelled` is
/// set the child is killed, and the result is an error however it ended.
fn run_cancellable(
    mut command: Command,
    input: &[u8],
    cancelled: &AtomicBool,
) -> std::io::Result<ExitStatus> {
    use std::io::Write;
    let mut child = command.stdin(Stdio::piped()).spawn()?;
    let stdin = child.stdin.take();
    std::thread::scope(|scope| {
        let feeder = stdin.map(|mut pipe| scope.spawn(move || pipe.write_all(input)));
        let status = loop {
            if cancelled.load(Ordering::SeqCst) {
                // Killing a child that has just ended is no error to report.
                let _ = child.kill();
                child.wait()?;
                break Err(std::io::Error::other("cancelled"));
            }
            match child.try_wait()? {
                Some(status) => break Ok(status),
                None => std::thread::sleep(Duration::from_millis(10)),
            }
        };
        let fed = match feeder.map(|thread| thread.join()) {
            Some(Ok(fed)) => fed,
            _ => Err(std::io::Error::other("the child was not fed")),
        };
        let status = status?;
        // A failed child says more than the broken pipe it left behind.
        if status.success() {
            fed?;
        }
        Ok(status)
    })
}

/// `tar` unpacking its input into `dest`. As root it would otherwise give the
/// files whatever owner and mode (set-id bits included) the archive names; the
/// install sets the modes it wants itself.
fn unpack_command(dest: &Path, gzip: bool) -> Command {
    let mut tar = Command::new("tar");
    let flags = if gzip { "-xzf" } else { "-xjf" };
    tar.args(["--no-same-owner", "--no-same-permissions", flags, "-", "-C"]);
    tar.arg(dest);
    tar
}

/// Extracts `archive` into `dest` if it is the one `sha256` names. The bytes
/// hashed are the bytes extracted, whatever happens to any file meanwhile.
fn extract_pinned(
    archive: &[u8],
    sha256: &str,
    dest: &Path,
    gzip: bool,
    cancelled: &AtomicBool,
) -> Result<(), AiSandboxError> {
    let actual = hex(&Sha256::digest(archive));
    if !actual.eq_ignore_ascii_case(sha256) {
        return Err(mismatch(format!(
            "checksum mismatch for the gVisor archive: got {actual}, expected {sha256}"
        )));
    }
    let status = run_cancellable(unpack_command(dest, gzip), archive, cancelled)
        .map_err(|e| mismatch(format!("failed to run tar: {e}")))?;
    if !status.success() {
        return Err(mismatch(format!(
            "tar extraction failed with status {status}"
        )));
    }
    Ok(())
}

/// The runtime files of an extracted archive: the runtime binary and optional
/// `gvisor-bin/` helpers.
fn extracted_files(
    root: &Path,
    binary_name: &str,
    include_helpers: bool,
) -> Result<BTreeMap<String, PathBuf>, AiSandboxError> {
    let bin = root.join(binary_name);
    if !bin.is_file() {
        return Err(mismatch(format!(
            "no {binary_name} at the top of the gVisor archive"
        )));
    }
    let mut files = BTreeMap::from([(binary_name.to_string(), bin)]);
    if include_helpers {
        let helpers = root.join(HELPER_DIR);
        if fs::symlink_metadata(&helpers).is_ok_and(|m| m.is_dir()) {
            for entry in fs::read_dir(&helpers)? {
                let entry = entry?;
                if entry.file_type()?.is_file() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    files.insert(format!("{HELPER_DIR}/{name}"), entry.path());
                }
            }
        }
    }
    Ok(files)
}

/// What the files of the pinned release hash to, taken from the archive by
/// unpacking it under `scratch_root`. The caller has checked the archive, so a
/// failure here is the machine's: no space, no `tar`, no permission.
fn pinned_hashes(
    archive: &[u8],
    sha256: &str,
    spec: RuntimeSpec<'_>,
    scratch_root: &Path,
) -> Result<FileHashes, AiSandboxError> {
    use rand::RngCore;
    let unavailable = |e: AiSandboxError| AiSandboxError::Unavailable(e.to_string());
    let scratch = scratch_root.join(format!(
        "penguin-ai-sandbox-verify-{:016x}",
        rand::rng().next_u64()
    ));
    create_private_dir(&scratch).map_err(|e| unavailable(e.into()))?;
    let hashes = extract_pinned(
        archive,
        sha256,
        &scratch,
        spec.gzip,
        &AtomicBool::new(false),
    )
    .and_then(|()| {
        extracted_files(&scratch, spec.binary_name, spec.include_helpers)?
            .into_iter()
            .map(|(name, path)| Ok((name, file_sha256(&path)?)))
            .collect()
    });
    let removed = fs::remove_dir_all(&scratch);
    if let Err(err) = removed {
        tracing::warn!(error = %err, path = %scratch.display(), "failed to remove scratch files");
    }
    hashes.map_err(unavailable)
}

/// Checks the installed runtime against the kept archive, and that archive
/// against `sha256`. `known` carries the archive's file hashes from one check
/// to the next. Returns the hash of `spec.binary_name`.
pub(crate) fn verify_runtime(
    bin_dir: &Path,
    release: &str,
    sha256: &str,
    spec: RuntimeSpec<'_>,
    known: &mut Option<FileHashes>,
    scratch_root: &Path,
) -> Result<String, AiSandboxError> {
    check_bin_dir(bin_dir)?;
    require(&bin_dir.join(RELEASES_DIR), true)?;
    let current = current_release(bin_dir)
        .ok_or_else(|| mismatch(format!("no current release in {}", bin_dir.display())))?;
    let name = current.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name != release && !name.starts_with(&format!("{release}-")) {
        return Err(mismatch(format!(
            "the current release is not the pinned {release}"
        )));
    }
    let release_dir = bin_dir.join(&current);
    require(&release_dir, true)?;
    for entry in fs::read_dir(&release_dir)? {
        let name = entry?.file_name();
        let allowed = name == spec.archive_name
            || name == spec.binary_name
            || (spec.include_helpers && name == HELPER_DIR);
        if !allowed {
            return Err(mismatch(format!(
                "unexpected entry in the release directory: {}",
                name.to_string_lossy()
            )));
        }
    }
    let archive = read_archive(&release_dir.join(spec.archive_name))?;
    let actual = hex(&Sha256::digest(&archive));
    if !actual.eq_ignore_ascii_case(sha256) {
        return Err(mismatch(
            "the kept gVisor archive is not the pinned one".to_string(),
        ));
    }
    let expected = match known {
        Some(hashes) => hashes,
        None => known.insert(pinned_hashes(&archive, sha256, spec, scratch_root)?),
    };

    let mut installed = BTreeMap::from([(
        spec.binary_name.to_string(),
        release_dir.join(spec.binary_name),
    )]);
    if spec.include_helpers {
        let helpers = release_dir.join(HELPER_DIR);
        if fs::symlink_metadata(&helpers).is_ok() {
            require(&helpers, true)?;
            for entry in fs::read_dir(&helpers)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().into_owned();
                installed.insert(format!("{HELPER_DIR}/{name}"), entry.path());
            }
        }
    }
    if !installed.keys().eq(expected.keys()) {
        return Err(mismatch(
            "installed runtime files are not those of the pinned release".to_string(),
        ));
    }
    for (name, path) in &installed {
        require(path, false)?;
        if expected.get(name) != Some(&file_sha256(path)?) {
            return Err(mismatch(format!("{name} is not the pinned file")));
        }
    }
    Ok(expected.get(spec.binary_name).cloned().unwrap_or_default())
}

/// Checks the installed Linux runtime against the kept `gvisor.tar.bz2`.
#[cfg(test)]
pub(crate) fn verify_linux_runtime(
    bin_dir: &Path,
    release: &str,
    sha256: &str,
    known: &mut Option<FileHashes>,
    scratch_root: &Path,
) -> Result<String, AiSandboxError> {
    verify_runtime(
        bin_dir,
        release,
        sha256,
        RuntimeSpec::LINUX,
        known,
        scratch_root,
    )
}

/// The status of a runtime for a finished verification.
pub(crate) fn runtime_status(
    bin_dir: &Path,
    binary_name: &str,
    release: &str,
    verified: Result<String, AiSandboxError>,
) -> RuntimeInstallStatus {
    // Never through the link: what was verified is what gets run.
    let dir = current_release(bin_dir).unwrap_or_else(|| PathBuf::from(CURRENT_LINK));
    RuntimeInstallStatus {
        installed: verified.is_ok(),
        binary_name: binary_name.to_string(),
        binary_path: bin_dir.join(dir).join(binary_name).display().to_string(),
        version_ref: release.to_string(),
        note: verified.as_ref().err().map(|e| e.to_string()),
        sha256: verified.ok(),
    }
}

/// Reports a runtime as installed only when [`verify_runtime`] passes.
pub(crate) fn inspect_runtime_for_spec(
    bin_dir: &Path,
    release: &str,
    archive_sha256: &str,
    spec: RuntimeSpec<'_>,
) -> RuntimeInstallStatus {
    let scratch = std::env::temp_dir();
    let verified = verify_runtime(bin_dir, release, archive_sha256, spec, &mut None, &scratch);
    runtime_status(bin_dir, spec.binary_name, release, verified)
}

/// Reports a Linux runtime as installed only when [`verify_runtime`] passes.
pub fn inspect_linux_runtime(
    bin_dir: &Path,
    release: &str,
    archive_sha256: &str,
) -> RuntimeInstallStatus {
    inspect_runtime_for_spec(bin_dir, release, archive_sha256, RuntimeSpec::LINUX)
}

/// Reports a macOS `sentrydarwin` runtime as installed only when
/// [`verify_runtime`] passes.
pub fn inspect_macos_runtime(
    bin_dir: &Path,
    release: &str,
    archive_sha256: &str,
) -> RuntimeInstallStatus {
    inspect_runtime_for_spec(bin_dir, release, archive_sha256, RuntimeSpec::MACOS)
}

/// Installs the gVisor runtime for `target` into `bin_dir`.
///
/// - **Linux**: downloads (or copies from `asset_dir`) `gvisor.tar.bz2`,
///   verifies its SHA-256, and installs it as a new release. Without `force`,
///   an install that already verifies is left alone.
/// - **macOS 26+ `arm64`**: downloads (or copies from `asset_dir`)
///   `sentrydarwin.tar.gz` when both `url` (`https://...`) and `sha256` (64
///   lowercase hex chars) are pinned and the host Darwin kernel is `>= 25`.
/// - **Windows**: fails with [`WINDOWS_WSL_RECOMMENDATION`].
pub async fn install_gvisor_runtime(
    bin_dir: &Path,
    target: &RuntimeTarget,
    asset_dir: Option<&Path>,
    force: bool,
) -> Result<RuntimeInstallStatus, AiSandboxError> {
    let check_spec = match target {
        RuntimeTarget::Linux {
            release, sha256, ..
        } => Some((
            (*release).to_string(),
            (*sha256).to_string(),
            RuntimeSpec::LINUX,
        )),
        RuntimeTarget::MacOs {
            commit,
            url,
            sha256,
            ..
        } => {
            if !crate::policy::validate_etag_hex(sha256) {
                return Err(macos_refusal());
            }
            if !url.starts_with("https://") {
                return Err(AiSandboxError::Config(
                    "macos_runtime_url must start with https://".to_string(),
                ));
            }
            current_darwin_kernel_ok()?;
            Some((
                sentrydarwin_release(commit),
                sha256.clone(),
                RuntimeSpec::MACOS,
            ))
        }
        RuntimeTarget::WindowsUnsupported { .. } => None,
    };
    // Skip only a runtime that verifies; anything else is replaced (upgrade or
    // repair).
    if let Some((ref release, ref sha256, spec)) = check_spec
        && !force
    {
        let status = inspect_off_thread(bin_dir, release.clone(), sha256.clone(), spec).await?;
        if status.installed {
            return Ok(status);
        }
    }
    write_runtime(bin_dir, target, asset_dir, Arc::new(())).await?;
    match check_spec {
        Some((release, sha256, spec)) => inspect_off_thread(bin_dir, release, sha256, spec).await,
        None => Err(AiSandboxError::Config(
            WINDOWS_WSL_RECOMMENDATION.to_string(),
        )),
    }
}

/// Something kept alive while an install may still write files: the threads
/// doing so hold it, and outlive a caller that stops waiting.
pub(crate) type Held = Arc<dyn Send + Sync>;

/// An install's private directory, removed once nothing uses it, and what
/// must live as long.
struct Work {
    dir: PathBuf,
    _held: Held,
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Writes the runtime for `target` into `bin_dir`, keeping `held` until the
/// last write has ended. What is there is replaced, and nothing is verified
/// afterwards: that is the caller's.
pub(crate) async fn write_runtime(
    bin_dir: &Path,
    target: &RuntimeTarget,
    asset_dir: Option<&Path>,
    held: Held,
) -> Result<(), AiSandboxError> {
    match target {
        RuntimeTarget::WindowsUnsupported { recommendation } => {
            Err(AiSandboxError::Config((*recommendation).to_string()))
        }
        RuntimeTarget::Linux {
            release,
            url,
            sha256,
            filename,
        } => {
            let source = Source {
                release,
                url,
                sha256,
                filename,
                asset_dir,
                spec: RuntimeSpec::LINUX,
            };
            install_archive(bin_dir, &source, held, |from, to| fs::copy(from, to)).await
        }
        RuntimeTarget::MacOs {
            commit,
            url,
            sha256,
            filename,
            ..
        } => {
            if !crate::policy::validate_etag_hex(sha256) {
                return Err(macos_refusal());
            }
            if !url.starts_with("https://") {
                return Err(AiSandboxError::Config(
                    "macos_runtime_url must start with https://".to_string(),
                ));
            }
            current_darwin_kernel_ok()?;
            let release = sentrydarwin_release(commit);
            let source = Source {
                release: &release,
                url,
                sha256,
                filename,
                asset_dir,
                spec: RuntimeSpec::MACOS,
            };
            install_archive(bin_dir, &source, held, |from, to| fs::copy(from, to)).await
        }
    }
}

/// [`inspect_runtime_for_spec`] off the async threads: it hashes every file.
async fn inspect_off_thread(
    bin_dir: &Path,
    release: String,
    sha256: String,
    spec: RuntimeSpec<'static>,
) -> Result<RuntimeInstallStatus, AiSandboxError> {
    let bin_dir = bin_dir.to_path_buf();
    tokio::task::spawn_blocking(move || inspect_runtime_for_spec(&bin_dir, &release, &sha256, spec))
        .await
        .map_err(|e| AiSandboxError::Unavailable(format!("runtime check task failed: {e}")))
}

/// What to install and where to get it.
struct Source<'a> {
    release: &'a str,
    url: &'a str,
    sha256: &'a str,
    filename: &'a str,
    asset_dir: Option<&'a Path>,
    spec: RuntimeSpec<'static>,
}

/// Builds the release beside the ones in use, verifies it, then switches
/// `current` to it. Until that switch the old install is untouched.
async fn install_archive(
    bin_dir: &Path,
    source: &Source<'_>,
    held: Held,
    copy: fn(&Path, &Path) -> std::io::Result<u64>,
) -> Result<(), AiSandboxError> {
    use rand::RngCore;
    let Source {
        release,
        url,
        sha256,
        filename,
        asset_dir,
        spec,
    } = *source;
    prepare_bin_dir(bin_dir)?;
    let releases = bin_dir.join(RELEASES_DIR);
    if fs::symlink_metadata(&releases).is_err() {
        fs::create_dir(&releases)?;
        set_mode(&releases, 0o755)?;
    }
    require(&releases, true)?;
    remove_unfinished(bin_dir)?;

    let name = format!("{release}-{:016x}", rand::rng().next_u64());
    let stage = releases.join(format!("{name}.tmp"));
    create_private_dir(&stage)?;
    // Removes the stage unless it was renamed into place.
    let work = Arc::new(Work {
        dir: stage,
        _held: held,
    });
    let work_dir = work.dir.as_path();
    let archive_path = if let Some(dir) = asset_dir {
        let local = dir.join(filename);
        if !local.is_file() {
            return Err(AiSandboxError::Config(format!(
                "pre-staged gVisor archive not found: {}",
                local.display()
            )));
        }
        // Copy into the private stage first: the source directory may be
        // writable by another user, so hashing and extracting the source would
        // be a time-of-check/time-of-use gap. Everything below uses the copy.
        let staged = work_dir.join(spec.archive_name);
        let (from, to) = (local.clone(), staged.clone());
        let copying = Arc::clone(&work);
        tokio::task::spawn_blocking(move || {
            let _held = copying;
            copy(&from, &to)
        })
        .await
        .map_err(|e| AiSandboxError::Config(format!("copy task failed: {e}")))??;
        staged
    } else {
        let dl_path = work_dir.join(spec.archive_name);
        download_file(url, &dl_path).await?;
        dl_path
    };

    let expected_sha = sha256.to_string();
    let bin_dir_owned = bin_dir.to_path_buf();
    // Dropping this future, as `stop` does, ends the extraction too.
    let cancelled = Arc::new(AtomicBool::new(false));
    let _on_drop = CancelOnDrop(Arc::clone(&cancelled));
    tokio::task::spawn_blocking(move || -> Result<(), AiSandboxError> {
        let stage = work.dir.as_path();
        let archive = read_archive(&archive_path)?;
        let extract_dir = stage.join("extract");
        create_private_dir(&extract_dir)?;
        extract_pinned(&archive, &expected_sha, &extract_dir, spec.gzip, &cancelled)?;
        let files = extracted_files(&extract_dir, spec.binary_name, spec.include_helpers)?;

        let helpers = stage.join(HELPER_DIR);
        if spec.include_helpers && files.len() > 1 {
            fs::create_dir(&helpers)?;
            set_mode(&helpers, 0o755)?;
        }
        for (name, path) in &files {
            let dest = stage.join(name);
            fs::rename(path, &dest)?;
            set_mode(&dest, 0o755)?;
            sync(&dest)?;
        }
        fs::remove_dir_all(&extract_dir)?;
        set_mode(&archive_path, 0o644)?;
        sync(&archive_path)?;
        if spec.include_helpers && files.len() > 1 {
            sync(&helpers)?;
        }
        set_mode(stage, 0o755)?;
        sync(stage)?;
        activate(&bin_dir_owned, stage, &name)
    })
    .await
    .map_err(|e| AiSandboxError::Config(format!("runtime installer task failed: {e}")))??;

    Ok(())
}

/// Puts the finished `stage` in place as `name` and switches `current` to it.
fn activate(bin_dir: &Path, stage: &Path, name: &str) -> Result<(), AiSandboxError> {
    let releases = bin_dir.join(RELEASES_DIR);
    let previous = current_release(bin_dir);
    fs::rename(stage, releases.join(name))?;
    sync(&releases)?;
    let target = Path::new(RELEASES_DIR).join(name);
    let next = bin_dir.join(format!("{CURRENT_LINK}.tmp-{name}"));
    link_dir(&target, &next)?;
    if let Err(err) = fs::rename(&next, bin_dir.join(CURRENT_LINK)) {
        let _ = remove_dir_link(&next);
        let _ = fs::remove_dir_all(releases.join(name));
        return Err(err.into());
    }
    sync(bin_dir)?;

    // The new release is in use; what follows only frees space. The one it
    // replaced stays for whatever is still running from it.
    let keep = [Some(target), previous];
    let mut old = Vec::new();
    for entry in fs::read_dir(&releases)? {
        let file_name = entry?.file_name();
        if is_release_dir_name(&file_name.to_string_lossy())
            && !keep
                .iter()
                .flatten()
                .any(|k| k.file_name() == Some(file_name.as_os_str()))
        {
            old.push(releases.join(file_name));
        }
    }
    let mut failures = Vec::new();
    for dir in old {
        remove(&dir, &mut failures);
    }
    remove_flat_install(bin_dir, &mut failures);
    for failure in failures {
        tracing::warn!(%failure, "failed to remove an old runtime file");
    }
    Ok(())
}

/// Removes a directory symlink created by [`link_dir`].
fn remove_dir_link(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        fs::remove_file(path)
    }
    #[cfg(windows)]
    {
        fs::remove_dir(path)
    }
}

/// Removes a file, link or directory tree, noting why it could not.
fn remove(path: &Path, failures: &mut Vec<String>) {
    let removed = match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        #[cfg(windows)]
        Ok(meta) if std::os::windows::fs::FileTypeExt::is_symlink_dir(&meta.file_type()) => {
            fs::remove_dir(path)
        }
        Ok(_) => fs::remove_file(path),
        Err(err) => Err(err),
    };
    match removed {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => failures.push(format!("{}: {err}", path.display())),
    }
}

/// The names in `dir` that `wanted` picks.
fn entries_named(
    dir: &Path,
    wanted: impl Fn(&str) -> bool,
) -> Result<Vec<PathBuf>, AiSandboxError> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if wanted(&entry.file_name().to_string_lossy()) {
            found.push(entry.path());
        }
    }
    Ok(found)
}

/// What an install that crashed leaves behind.
fn unfinished(bin_dir: &Path) -> Result<Vec<PathBuf>, AiSandboxError> {
    let mut found = entries_named(bin_dir, |n| {
        n.starts_with(&format!("{CURRENT_LINK}.tmp-")) || n.starts_with(".gvisor-install-")
    })?;
    let releases = bin_dir.join(RELEASES_DIR);
    if fs::symlink_metadata(&releases).is_ok_and(|m| m.is_dir()) {
        found.extend(entries_named(&releases, |n| {
            is_release_dir_name(n) && n.ends_with(".tmp")
        })?);
    }
    Ok(found)
}

/// Clears an earlier crash's files. Callers hold the install lock.
fn remove_unfinished(bin_dir: &Path) -> Result<(), AiSandboxError> {
    let mut failures = Vec::new();
    for path in unfinished(bin_dir)? {
        remove(&path, &mut failures);
    }
    report(failures)
}

/// Removes what an earlier build installed directly into `bin_dir`. Without
/// its manifest or archive, a `runsc` there is someone else's.
fn remove_flat_install(bin_dir: &Path, failures: &mut Vec<String>) {
    let ours = [OLD_MANIFEST, ARCHIVE_NAME];
    if ours.iter().any(|name| bin_dir.join(name).exists()) {
        for name in ["runsc", HELPER_DIR, ARCHIVE_NAME, OLD_MANIFEST] {
            remove(&bin_dir.join(name), failures);
        }
    }
}

fn report(failures: Vec<String>) -> Result<(), AiSandboxError> {
    if failures.is_empty() {
        return Ok(());
    }
    Err(AiSandboxError::Config(format!(
        "could not remove: {}",
        failures.join("; ")
    )))
}

/// Creates `bin_dir` if needed and refuses one that others can write to.
fn prepare_bin_dir(bin_dir: &Path) -> Result<(), AiSandboxError> {
    if fs::metadata(bin_dir).is_err() {
        fs::create_dir_all(bin_dir)?;
        set_mode(bin_dir, 0o755)?;
    }
    check_bin_dir(bin_dir)
}

/// Script body for the `g<agent>` wrapper. Also the identity used to tell an
/// ai-sandbox wrapper from a same-named file that someone else placed there.
fn wrapper_script(wrapper: &str) -> String {
    let agent = wrapper.trim_start_matches('g');
    format!("#!/bin/sh\nset -eu\nexec gshell run --agent {agent} \"$@\"\n")
}

/// Installs lightweight `gclaude`, `gcodex`, `gagy`, and `gopencode` wrapper
/// scripts in `bin_dir` that invoke `gshell`.
///
/// The wrappers exec `gshell`, so they are installed only when `gshell` is
/// present in `bin_dir`; otherwise nothing is written. A same-named file that
/// is not an ai-sandbox wrapper is never overwritten, and no wrapper is
/// written if any name is taken.
pub fn install_agent_wrappers(bin_dir: &Path) -> Result<Vec<PathBuf>, AiSandboxError> {
    if !bin_dir.join("gshell").is_file() {
        return Ok(Vec::new());
    }
    fs::create_dir_all(bin_dir)?;
    let mut planned = Vec::new();
    for wrapper in AGENT_WRAPPERS {
        let script = wrapper_script(wrapper);
        let dest = bin_dir.join(wrapper);
        if dest.exists() && fs::read(&dest)? != script.as_bytes() {
            return Err(AiSandboxError::Config(format!(
                "refusing to overwrite {}: it is not an ai-sandbox wrapper",
                dest.display()
            )));
        }
        planned.push((dest, script));
    }
    let mut installed = Vec::new();
    for (dest, script) in planned {
        write_exec_script(&dest, script.as_bytes())?;
        installed.push(dest);
    }
    Ok(installed)
}

/// Removes everything an install put in `bin_dir`: the releases, the
/// `current` link, leftovers of interrupted installs and the `g<agent>`
/// wrappers. Carries on past a failure and reports them all. Callers hold the
/// install lock.
pub fn uninstall_runtime(bin_dir: &Path) -> Result<(), AiSandboxError> {
    match fs::metadata(bin_dir) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    }
    let mut failures = Vec::new();
    // First, so that a partial removal never leaves a runtime that looks whole.
    if current_release(bin_dir).is_some() {
        remove(&bin_dir.join(CURRENT_LINK), &mut failures);
    }
    for path in unfinished(bin_dir)? {
        remove(&path, &mut failures);
    }
    let releases = bin_dir.join(RELEASES_DIR);
    if fs::symlink_metadata(&releases).is_ok_and(|m| m.is_dir()) {
        for path in entries_named(&releases, is_release_dir_name)? {
            remove(&path, &mut failures);
        }
        // Left if someone else put something in it.
        let empty = fs::read_dir(&releases)?.next().is_none();
        if empty && let Err(err) = fs::remove_dir(&releases) {
            failures.push(format!("{}: {err}", releases.display()));
        }
    }
    remove_flat_install(bin_dir, &mut failures);
    remove(&bin_dir.join("sentrydarwin"), &mut failures);
    for wrapper in AGENT_WRAPPERS {
        let p = bin_dir.join(wrapper);
        // Remove only files that are still our wrapper.
        if p.is_file() && fs::read(&p)? == wrapper_script(wrapper).as_bytes() {
            remove(&p, &mut failures);
        }
    }
    report(failures)
}

async fn download_file(url: &str, dest: &Path) -> Result<(), AiSandboxError> {
    let tls_cfg = tls::build_tls_config();
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .map_err(|e| AiSandboxError::Client(format!("http client error: {e}")))?;

    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| AiSandboxError::Client(format!("failed to download {url}: {e}")))?;

    if !resp.status().is_success() {
        return Err(AiSandboxError::Client(format!(
            "download {url} returned HTTP {}",
            resp.status()
        )));
    }
    if let Some(len) = resp.content_length()
        && len > MAX_DOWNLOAD_BYTES
    {
        return Err(AiSandboxError::Client(format!(
            "download {url} exceeds max size ({len} > {MAX_DOWNLOAD_BYTES})"
        )));
    }

    let mut resp = resp;
    let mut out = fs::File::create(dest)?;
    let mut total = 0u64;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| AiSandboxError::Client(format!("failed reading {url} body: {e}")))?
    {
        total = total.saturating_add(chunk.len() as u64);
        if total > MAX_DOWNLOAD_BYTES {
            let _ = fs::remove_file(dest);
            return Err(AiSandboxError::Client(format!(
                "download {url} exceeds max size ({MAX_DOWNLOAD_BYTES} bytes)"
            )));
        }
        use std::io::Write;
        out.write_all(&chunk)?;
    }
    Ok(())
}

fn write_exec_script(dst: &Path, bytes: &[u8]) -> Result<(), AiSandboxError> {
    use rand::RngCore;
    use std::io::Write;
    let parent = dst
        .parent()
        .ok_or_else(|| AiSandboxError::Config("install path has no parent".to_string()))?;
    let suffix = rand::rng().next_u64();
    let tmp = parent.join(format!(
        ".{}.tmp.{suffix:016x}",
        dst.file_name().and_then(|n| n.to_str()).unwrap_or("bin")
    ));
    {
        let mut f = fs::File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o755));
        }
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dst)?;
    Ok(())
}

/// A stand-in runtime for tests of the code that requires one.
#[cfg(test)]
pub(crate) mod test_runtime {
    use std::sync::OnceLock;

    use super::*;
    use crate::runtime_check::Pin;

    pub(crate) const RUNSC: &[u8] = b"runsc-bytes";
    pub(crate) const HELPER: &[u8] = b"helper-bytes";

    /// Packs `runsc` and one helper as a release archive.
    pub(crate) fn pack(runsc: &[u8]) -> Vec<u8> {
        let tmp = tempfile::TempDir::new().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join(HELPER_DIR)).unwrap();
        fs::write(src.join("runsc"), runsc).unwrap();
        fs::write(src.join(HELPER_DIR).join("helper"), HELPER).unwrap();
        let archive = tmp.path().join(ARCHIVE_NAME);
        let packed = Command::new("tar")
            .arg("-cjf")
            .arg(&archive)
            .arg("-C")
            .arg(&src)
            .args(["runsc", HELPER_DIR])
            .status()
            .unwrap();
        assert!(packed.success());
        fs::read(archive).unwrap()
    }

    const SEEDED: &str = "release-test-0";

    /// Where `seed` puts the runtime files.
    pub(crate) fn release_dir(bin_dir: &Path) -> PathBuf {
        bin_dir.join(RELEASES_DIR).join(SEEDED)
    }

    /// Puts a runtime in `bin_dir` and returns the pin that accepts it.
    pub(crate) fn seed(bin_dir: &Path) -> Pin {
        static ARCHIVE: OnceLock<Vec<u8>> = OnceLock::new();
        let archive = ARCHIVE.get_or_init(|| pack(RUNSC));
        let dir = release_dir(bin_dir);
        fs::create_dir_all(dir.join(HELPER_DIR)).unwrap();
        fs::write(dir.join(ARCHIVE_NAME), archive).unwrap();
        fs::write(dir.join("runsc"), RUNSC).unwrap();
        fs::write(dir.join(HELPER_DIR).join("helper"), HELPER).unwrap();
        let link = bin_dir.join(CURRENT_LINK);
        if fs::symlink_metadata(&link).is_err() {
            link_dir(&Path::new(RELEASES_DIR).join(SEEDED), &link).unwrap();
        }
        for path in [
            bin_dir.to_path_buf(),
            bin_dir.join(RELEASES_DIR),
            dir.clone(),
            dir.join(HELPER_DIR),
            dir.join(ARCHIVE_NAME),
            dir.join("runsc"),
            dir.join("gvisor-bin/helper"),
        ] {
            set_mode(&path, 0o755).unwrap();
        }
        Pin::linux("release-test", hex(&Sha256::digest(archive)))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::sync::Arc;

    /// The archive has been checked by then, so `tar` failing on it is the
    /// machine's doing.
    #[test]
    fn a_failing_unpack_is_not_a_finding_about_the_runtime() {
        let garbage = b"not an archive";
        let sha = hex(&Sha256::digest(garbage));
        let result = pinned_hashes(garbage, &sha, RuntimeSpec::LINUX, &std::env::temp_dir());
        assert!(
            matches!(result, Err(AiSandboxError::Unavailable(_))),
            "{result:?}"
        );
    }

    #[test]
    fn runsc_is_taken_from_the_top_of_the_archive_only() {
        let dir = tempfile::TempDir::new().unwrap();
        fs::create_dir(dir.path().join("gvisor")).unwrap();
        fs::write(dir.path().join("gvisor/runsc"), "x").unwrap();
        assert!(extracted_files(dir.path(), "runsc", true).is_err());
        fs::write(dir.path().join("runsc"), "x").unwrap();
        assert!(extracted_files(dir.path(), "runsc", true).is_ok());
    }

    #[test]
    fn unpacking_takes_no_owner_or_mode_from_the_archive() {
        for gzip in [false, true] {
            let command = unpack_command(Path::new("/d"), gzip);
            let args: Vec<_> = command.get_args().collect();
            for flag in ["--no-same-owner", "--no-same-permissions"] {
                assert!(args.iter().any(|a| *a == flag), "{args:?}");
            }
            let expected = if gzip { "-xzf" } else { "-xjf" };
            assert!(args.iter().any(|a| *a == expected), "{args:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_child_whose_waiter_gave_up_is_killed() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let waiter = CancelOnDrop(Arc::clone(&cancelled));
        let gave_up = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(waiter);
        });
        let mut sleep = Command::new("sleep");
        sleep.arg("30");
        let started = std::time::Instant::now();
        assert!(run_cancellable(sleep, b"", &cancelled).is_err());
        assert!(started.elapsed() < Duration::from_secs(10));
        gave_up.join().unwrap();
        // Even one that had already ended does not count.
        assert!(run_cancellable(Command::new("true"), b"", &cancelled).is_err());
    }

    use super::*;
    use tempfile::TempDir;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn resolves_linux_macos_mrene_and_windows_wsl_recommendation() {
        let pin_sha = "0123456789abcdef".repeat(4);
        let pin_url = "https://example.invalid/sentrydarwin-darwin-arm64.tar.gz";

        for (arch, expected_sha, suffix) in [
            (
                "x86_64",
                SHA256_GVISOR_LINUX_AMD64,
                "/x86_64/gvisor.tar.bz2",
            ),
            (
                "aarch64",
                SHA256_GVISOR_LINUX_ARM64,
                "/aarch64/gvisor.tar.bz2",
            ),
        ] {
            match runtime_target_for_config("linux", arch, None, None).unwrap() {
                RuntimeTarget::Linux { sha256, url, .. } => {
                    assert_eq!(sha256, expected_sha);
                    assert!(url.ends_with(suffix));
                }
                other => panic!("unexpected target for linux/{arch}: {other:?}"),
            }
        }

        // macOS arm64 succeeds only when both HTTPS URL and 64-hex SHA-256 are pinned.
        match runtime_target_for_config("macos", "aarch64", Some(pin_url), Some(&pin_sha)).unwrap()
        {
            RuntimeTarget::MacOs {
                repo,
                commit,
                url,
                sha256,
                filename,
            } => {
                assert_eq!(repo, SENTRYDARWIN_REPO);
                assert_eq!(commit, SENTRYDARWIN_COMMIT);
                assert_eq!(url, pin_url);
                assert_eq!(sha256, pin_sha);
                assert_eq!(filename, MACOS_ARCHIVE_NAME);
            }
            other => panic!("unexpected target for pinned macos/aarch64: {other:?}"),
        }
        // Unpinned macOS arm64 is refused; macOS x86_64 is explicitly unsupported even with a pin.
        assert!(runtime_target_for("macos", "aarch64").is_err());
        assert!(runtime_target_for_config("macos", "aarch64", Some(pin_url), None).is_err());
        assert!(runtime_target_for_config("macos", "aarch64", None, Some(&pin_sha)).is_err());
        let x86_err = runtime_target_for_config("macos", "x86_64", Some(pin_url), Some(&pin_sha))
            .unwrap_err()
            .to_string();
        assert!(x86_err.contains("unsupported"), "{x86_err}");
        assert!(runtime_target_for("macos", "x86_64").is_err());

        for arch in ["x86_64", "aarch64"] {
            match runtime_target_for_config("windows", arch, None, None).unwrap() {
                RuntimeTarget::WindowsUnsupported { recommendation } => {
                    assert!(recommendation.contains("Ubuntu on WSL2"));
                }
                other => panic!("unexpected target for windows/{arch}: {other:?}"),
            }
        }
        assert!(runtime_target_for("freebsd", "x86_64").is_err());
    }

    #[test]
    fn darwin_kernel_release_check_enforces_major_25() {
        for ok in ["25.0.0", "25.1.0\n", "26.0.0", "30.4.1"] {
            assert!(check_darwin_kernel_release(ok).is_ok(), "{ok:?}");
        }
        for bad in ["24.6.0", "23.0.0", "0.0.0", "", "invalid", "25x.0.0"] {
            let err = check_darwin_kernel_release(bad).unwrap_err().to_string();
            assert!(err.contains("Darwin 25+"), "{bad:?}: {err}");
        }
    }

    #[tokio::test]
    async fn windows_install_returns_wsl_recommendation() {
        let tmp = TempDir::new().unwrap();
        let target = runtime_target_for("windows", "x86_64").unwrap();
        let err = install_gvisor_runtime(tmp.path(), &target, None, false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("WSL2"));
    }

    /// macOS has no pinned binary hash in this build, so the runtime is refused
    /// outright. A sidecar `sentrydarwin.sha256` in the asset directory is
    /// written by the same party as the binary and must never be trusted.
    #[tokio::test]
    async fn macos_runtime_is_refused_and_a_matching_sidecar_is_not_trusted() {
        let tmp = TempDir::new().unwrap();
        let asset_dir = tmp.path().join("assets");
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&asset_dir).unwrap();
        let bin_src = asset_dir.join("sentrydarwin");
        fs::write(&bin_src, b"#!/bin/sh\necho sentrydarwin\n").unwrap();
        let sha = file_sha256(&bin_src).unwrap();
        fs::write(
            asset_dir.join("sentrydarwin.sha256"),
            format!("{sha}  sentrydarwin\n"),
        )
        .unwrap();

        let arm_err = runtime_target_for("macos", "aarch64")
            .unwrap_err()
            .to_string();
        assert!(arm_err.contains("no pinned binary hash"), "{arm_err}");
        let x86_err = runtime_target_for("macos", "x86_64")
            .unwrap_err()
            .to_string();
        assert!(x86_err.contains("unsupported"), "{x86_err}");

        let target = RuntimeTarget::MacOs {
            repo: SENTRYDARWIN_REPO,
            commit: SENTRYDARWIN_COMMIT,
            url: String::new(),
            sha256: String::new(),
            filename: MACOS_ARCHIVE_NAME,
        };
        let err = install_gvisor_runtime(&bin_dir, &target, Some(&asset_dir), true)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("no pinned binary hash"), "{err}");
        assert!(!bin_dir.join("sentrydarwin").exists());
        assert!(!inspect_runtime_for(&bin_dir, "macos").installed);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn macos_tar_gz_installs_verifies_activates_cleans_and_uninstalls() {
        let tmp = TempDir::new().unwrap();
        let [src_old, src_new, assets_old, assets_new, bin_dir] =
            ["src_old", "src_new", "assets_old", "assets_new", "bin"].map(|n| tmp.path().join(n));
        for dir in [&src_old, &src_new, &assets_old, &assets_new] {
            fs::create_dir_all(dir).unwrap();
        }
        let pack_gz = |src: &Path, assets: &Path, bytes: &[u8]| -> String {
            fs::write(src.join("sentrydarwin"), bytes).unwrap();
            let archive = assets.join(MACOS_ARCHIVE_NAME);
            let status = Command::new("tar")
                .arg("-czf")
                .arg(&archive)
                .arg("-C")
                .arg(src)
                .arg("sentrydarwin")
                .status()
                .unwrap();
            assert!(status.success());
            file_sha256(&archive).unwrap()
        };

        let old_sha = pack_gz(&src_old, &assets_old, b"#!/bin/sh\necho old\n");
        let new_sha = pack_gz(&src_new, &assets_new, b"#!/bin/sh\necho new\n");
        let url = "https://example.invalid/sentrydarwin-darwin-arm64.tar.gz".to_string();
        let release = sentrydarwin_release(SENTRYDARWIN_COMMIT);

        let old_target = RuntimeTarget::MacOs {
            repo: SENTRYDARWIN_REPO,
            commit: SENTRYDARWIN_COMMIT,
            url: url.clone(),
            sha256: old_sha.clone(),
            filename: MACOS_ARCHIVE_NAME,
        };
        let installed = install_gvisor_runtime(&bin_dir, &old_target, Some(&assets_old), false)
            .await
            .unwrap();
        assert!(installed.installed);
        assert_eq!(installed.binary_name, "sentrydarwin");
        assert_eq!(
            current_runtime_path(&bin_dir, "sentrydarwin"),
            Some(bin_dir.join(CURRENT_LINK).join("sentrydarwin"))
        );
        assert!(inspect_macos_runtime(&bin_dir, &release, &old_sha).installed);
        assert!(!inspect_macos_runtime(&bin_dir, &release, &new_sha).installed);

        // Leave a crashed sentrydarwin-*.tmp entry; next install must remove it.
        let partial = bin_dir.join(RELEASES_DIR).join("sentrydarwin-dead.tmp");
        fs::create_dir(&partial).unwrap();
        let first_release = current_release(&bin_dir).unwrap();

        let new_target = RuntimeTarget::MacOs {
            repo: SENTRYDARWIN_REPO,
            commit: SENTRYDARWIN_COMMIT,
            url,
            sha256: new_sha.clone(),
            filename: MACOS_ARCHIVE_NAME,
        };
        install_gvisor_runtime(&bin_dir, &new_target, Some(&assets_new), false)
            .await
            .unwrap();
        assert!(!partial.exists());
        assert!(inspect_macos_runtime(&bin_dir, &release, &new_sha).installed);
        assert!(bin_dir.join(&first_release).join("sentrydarwin").is_file());

        // Unexpected helper directory is rejected under macOS spec.
        let active_dir = bin_dir.join(current_release(&bin_dir).unwrap());
        fs::create_dir(active_dir.join(HELPER_DIR)).unwrap();
        assert!(!inspect_macos_runtime(&bin_dir, &release, &new_sha).installed);
        fs::remove_dir(active_dir.join(HELPER_DIR)).unwrap();

        // A third install prunes the oldest sentrydarwin-* release.
        install_gvisor_runtime(&bin_dir, &new_target, Some(&assets_new), true)
            .await
            .unwrap();
        assert!(!bin_dir.join(&first_release).exists());

        // Wrong checksum fails loud and keeps existing release intact.
        let bad_target = RuntimeTarget::MacOs {
            repo: SENTRYDARWIN_REPO,
            commit: SENTRYDARWIN_COMMIT,
            url: "https://example.invalid/bad.tar.gz".to_string(),
            sha256: "00".repeat(32),
            filename: MACOS_ARCHIVE_NAME,
        };
        assert!(
            install_gvisor_runtime(&bin_dir, &bad_target, Some(&assets_new), true)
                .await
                .is_err()
        );
        assert!(inspect_macos_runtime(&bin_dir, &release, &new_sha).installed);

        // Uninstall clears sentrydarwin-* releases and current symlink.
        uninstall_runtime(&bin_dir).unwrap();
        assert!(!bin_dir.join(CURRENT_LINK).exists());
        assert!(names(&bin_dir).is_empty());
    }

    #[cfg(unix)]
    fn local<'a>(sha256: &'a str, assets: &'a Path) -> Source<'a> {
        Source {
            release: "release-test",
            url: "http://127.0.0.1:1/unused",
            sha256,
            filename: ARCHIVE_NAME,
            asset_dir: Some(assets),
            spec: RuntimeSpec::LINUX,
        }
    }

    #[cfg(unix)]
    async fn install_linux(
        bin_dir: &Path,
        source: &Source<'_>,
        held: Held,
        copy: fn(&Path, &Path) -> std::io::Result<u64>,
    ) -> Result<(), AiSandboxError> {
        install_archive(bin_dir, source, held, copy).await
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[cfg(unix)]
    /// A release archive staged for install, and its pin.
    fn staged(dir: &Path, runsc: &[u8]) -> String {
        fs::create_dir_all(dir).unwrap();
        let archive = test_runtime::pack(runsc);
        fs::write(dir.join(ARCHIVE_NAME), &archive).unwrap();
        hex(&Sha256::digest(&archive))
    }

    #[cfg(unix)]
    async fn install(bin: &Path, assets: &Path, sha: &str) -> Result<(), AiSandboxError> {
        install_linux(bin, &local(sha, assets), Arc::new(()), |from, to| {
            fs::copy(from, to)
        })
        .await
    }

    /// A bin dir holding an installed release, and a newer one staged.
    #[cfg(unix)]
    async fn upgradable() -> (TempDir, PathBuf, String, PathBuf, String) {
        let tmp = TempDir::new().unwrap();
        let [bin, old, new] = ["bin", "old", "new"].map(|n| tmp.path().join(n));
        let old_sha = staged(&old, b"old runsc");
        let new_sha = staged(&new, b"new runsc");
        install(&bin, &old, &old_sha).await.unwrap();
        (tmp, bin, old_sha, new, new_sha)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_upgrade_switches_one_link_and_keeps_the_release_it_replaced() {
        let (tmp, bin, old_sha, new, new_sha) = upgradable().await;
        let first = current_release(&bin).unwrap();
        install(&bin, &new, &new_sha).await.unwrap();
        assert!(accepted(&bin, &new_sha));
        assert!(!accepted(&bin, &old_sha));
        assert!(bin.join(&first).join("runsc").is_file(), "still running?");
        assert_eq!(names(&bin), [CURRENT_LINK, RELEASES_DIR]);
        // A repair of the same release; only now is the first one removed.
        install(&bin, &new, &new_sha).await.unwrap();
        assert!(accepted(&bin, &new_sha));
        assert!(!bin.join(&first).exists());
        assert_eq!(names(&bin.join(RELEASES_DIR)).len(), 2);
        drop(tmp);
    }

    // Tests Linux's atomic symlink-replace semantics for install_linux; macOS APFS
    // can return EINVAL (os error 22) when open() races a concurrent rename() over
    // a symlink, and install_linux only runs on Linux.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_current_release_is_usable_at_every_moment_of_an_upgrade() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let (_tmp, bin, _, new, new_sha) = upgradable().await;
        let done = Arc::new(AtomicBool::new(false));
        let reads = Arc::new(AtomicUsize::new(0));
        let (watched, stop, reads_bg) = (
            bin.join("current/runsc"),
            Arc::clone(&done),
            Arc::clone(&reads),
        );
        let watcher = std::thread::spawn(move || {
            let mut errors = Vec::new();
            while !stop.load(Ordering::SeqCst) {
                if let Err(err) = fs::read(&watched) {
                    errors.push(err.to_string());
                }
                reads_bg.fetch_add(1, Ordering::SeqCst);
            }
            errors
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while reads.load(Ordering::SeqCst) < 1 {
            assert!(
                std::time::Instant::now() < deadline,
                "watcher did not start reading"
            );
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        for _ in 0..5 {
            install(&bin, &new, &new_sha).await.unwrap();
            // Let the watcher complete two reads after each swap so a preempted
            // thread cannot still hold release N-1 when the next upgrade deletes it.
            let after = reads.load(Ordering::SeqCst);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while reads.load(Ordering::SeqCst) < after + 2 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "watcher stalled at {} reads (wanted {})",
                    reads.load(Ordering::SeqCst),
                    after + 2
                );
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        }
        done.store(true, Ordering::SeqCst);
        let errors = watcher.join().unwrap();
        assert!(errors.is_empty(), "{errors:?}");
    }

    /// The disk fills while the archive is being staged.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_full_disk_leaves_the_old_install_working() {
        fn fills_up(_: &Path, to: &Path) -> std::io::Result<u64> {
            fs::write(to, b"half")?;
            Err(std::io::Error::other("No space left on device"))
        }
        let (_tmp, bin, old_sha, new, new_sha) = upgradable().await;
        let before = names(&bin.join(RELEASES_DIR));
        let err = install_linux(&bin, &local(&new_sha, &new), Arc::new(()), fills_up)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("No space"), "{err}");
        assert!(accepted(&bin, &old_sha));
        assert_eq!(names(&bin.join(RELEASES_DIR)), before);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_release_that_cannot_be_unpacked_leaves_the_old_install_working() {
        let (_tmp, bin, old_sha, new, _) = upgradable().await;
        fs::write(new.join(ARCHIVE_NAME), b"not an archive").unwrap();
        let pinned = file_sha256(&new.join(ARCHIVE_NAME)).unwrap();
        let before = names(&bin.join(RELEASES_DIR));
        assert!(install(&bin, &new, &pinned).await.is_err());
        assert!(accepted(&bin, &old_sha));
        assert_eq!(names(&bin.join(RELEASES_DIR)), before);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn what_a_crashed_install_left_is_ignored_and_then_removed() {
        let (_tmp, bin, old_sha, new, new_sha) = upgradable().await;
        let partial = bin.join("releases/release-test-dead.tmp");
        fs::create_dir(&partial).unwrap();
        fs::write(partial.join("runsc"), b"half").unwrap();
        link_dir(
            Path::new("releases/release-test-dead.tmp"),
            &bin.join("current.tmp-release-test-dead"),
        )
        .unwrap();
        assert!(accepted(&bin, &old_sha));
        install(&bin, &new, &new_sha).await.unwrap();
        assert!(accepted(&bin, &new_sha));
        assert!(!partial.exists());
        assert_eq!(names(&bin), [CURRENT_LINK, RELEASES_DIR]);
    }

    #[cfg(unix)]
    #[test]
    fn current_must_be_a_link_to_a_release_of_this_pin() {
        use std::os::unix::fs::symlink;
        for target in ["releases/release-other-0", "../elsewhere", "releases/.."] {
            let (tmp, bin_dir, sha) = seeded();
            let link = bin_dir.join(CURRENT_LINK);
            let good = test_runtime::release_dir(&bin_dir);
            // A complete copy of the runtime under the wrong name.
            let other = bin_dir.join("releases/release-other-0");
            let outside = tmp.path().join("elsewhere");
            for copy in [&other, &outside] {
                let copied = Command::new("cp")
                    .arg("-a")
                    .arg(&good)
                    .arg(copy)
                    .status()
                    .unwrap();
                assert!(copied.success());
            }
            fs::remove_file(&link).unwrap();
            symlink(target, &link).unwrap();
            assert!(!accepted(&bin_dir, &sha), "{target}");
        }
    }

    #[test]
    fn anything_extra_in_the_release_directory_is_refused() {
        let (_tmp, bin_dir, sha) = seeded();
        fs::write(file(&bin_dir, "other"), b"x").unwrap();
        assert!(!accepted(&bin_dir, &sha));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn uninstall_reports_what_it_could_not_remove_and_removes_the_rest() {
        let (_tmp, bin, ..) = upgradable().await;
        let stuck = bin.join("releases/release-stuck/inner");
        fs::create_dir_all(&stuck).unwrap();
        fs::write(stuck.join("file"), b"x").unwrap();
        set_mode(&stuck, 0o500).unwrap();
        let result = uninstall_runtime(&bin);
        // Root removes it regardless.
        if !nix::unistd::geteuid().is_root() {
            set_mode(&stuck, 0o700).unwrap();
            let err = result.unwrap_err().to_string();
            assert!(err.contains("release-stuck"), "{err}");
            assert_eq!(names(&bin.join(RELEASES_DIR)), ["release-stuck"]);
        } else {
            if stuck.exists() {
                set_mode(&stuck, 0o700).unwrap();
            }
            result.unwrap();
        }
        assert!(!bin.join(CURRENT_LINK).exists());
    }

    #[test]
    fn a_runsc_this_module_did_not_install_is_left_alone() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("runsc"), b"the system's own").unwrap();
        uninstall_runtime(tmp.path()).unwrap();
        assert!(tmp.path().join("runsc").is_file());
        // An earlier build's install is recognised by its manifest.
        fs::write(tmp.path().join(OLD_MANIFEST), b"{}").unwrap();
        uninstall_runtime(tmp.path()).unwrap();
        assert!(names(tmp.path()).is_empty());
    }

    fn accepted(bin_dir: &Path, sha: &str) -> bool {
        inspect_linux_runtime(bin_dir, "release-test", sha).installed
    }

    fn seeded() -> (TempDir, PathBuf, String) {
        let tmp = TempDir::new().unwrap();
        let bin_dir = tmp.path().join("bin");
        let sha = test_runtime::seed(&bin_dir).archive_sha256;
        assert!(accepted(&bin_dir, &sha));
        (tmp, bin_dir, sha)
    }

    /// A file of the seeded release.
    fn file(bin_dir: &Path, name: &str) -> PathBuf {
        test_runtime::release_dir(bin_dir).join(name)
    }

    /// Writing both a program and a description of it must prove nothing.
    #[test]
    fn a_runtime_is_trusted_only_through_the_pinned_archive() {
        let (_tmp, bin_dir, sha) = seeded();
        let script: &[u8] = b"#!/bin/sh\necho not gvisor\n";
        fs::write(file(&bin_dir, "runsc"), script).unwrap();
        let hashes = [
            ("runsc", file_sha256(&file(&bin_dir, "runsc")).unwrap()),
            (
                "gvisor-bin/helper",
                file_sha256(&file(&bin_dir, "gvisor-bin/helper")).unwrap(),
            ),
        ];
        let manifest = serde_json::json!({
            "release": "release-test",
            "archive_sha256": sha,
            "files": BTreeMap::from(hashes),
        });
        fs::write(bin_dir.join("runtime-manifest.json"), manifest.to_string()).unwrap();
        assert!(!accepted(&bin_dir, &sha), "a self-written manifest");

        // An archive that agrees with the program is not the pinned one.
        fs::write(file(&bin_dir, ARCHIVE_NAME), test_runtime::pack(script)).unwrap();
        assert!(!accepted(&bin_dir, &sha), "a substituted archive");

        fs::remove_file(file(&bin_dir, ARCHIVE_NAME)).unwrap();
        assert!(!accepted(&bin_dir, &sha), "no archive");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_place_of_a_runtime_file_is_refused() {
        use std::os::unix::fs::symlink;
        for name in ["runsc", "gvisor-bin/helper", "gvisor-bin", ARCHIVE_NAME] {
            let (tmp, bin_dir, sha) = seeded();
            // The very same content, reached through a link.
            let elsewhere = tmp.path().join("elsewhere");
            fs::rename(file(&bin_dir, name), &elsewhere).unwrap();
            symlink(&elsewhere, file(&bin_dir, name)).unwrap();
            let status = inspect_linux_runtime(&bin_dir, "release-test", &sha);
            assert!(!status.installed, "{name}");
            let why = status.note.unwrap_or_default();
            assert!(why.contains("not a regular"), "{name}: {why}");
        }
    }

    #[test]
    fn a_missing_helper_is_refused() {
        let (_tmp, bin_dir, sha) = seeded();
        fs::remove_file(file(&bin_dir, "gvisor-bin/helper")).unwrap();
        assert!(!accepted(&bin_dir, &sha));
    }

    /// The hashes taken from the archive are remembered; the archive must
    /// still be there and unchanged.
    #[test]
    fn a_changed_archive_is_refused_after_its_hashes_are_known() {
        let (_tmp, bin_dir, sha) = seeded();
        let mut known = None;
        verify_linux_runtime(
            &bin_dir,
            "release-test",
            &sha,
            &mut known,
            &std::env::temp_dir(),
        )
        .unwrap();
        fs::write(file(&bin_dir, ARCHIVE_NAME), b"other").unwrap();
        assert!(
            verify_linux_runtime(
                &bin_dir,
                "release-test",
                &sha,
                &mut known,
                &std::env::temp_dir()
            )
            .is_err()
        );
    }

    #[test]
    fn anything_extra_among_the_helpers_is_refused() {
        type Add = fn(&Path);
        let extras: [Add; 2] = [
            |p| fs::write(p, b"x").unwrap(),
            |p| fs::create_dir(p).unwrap(),
        ];
        for add in extras {
            let (_tmp, bin_dir, sha) = seeded();
            add(&file(&bin_dir, "gvisor-bin/extra"));
            assert!(!accepted(&bin_dir, &sha));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_runtime_another_user_could_change_is_refused() {
        for name in ["", "runsc", "gvisor-bin", "gvisor-bin/helper", ARCHIVE_NAME] {
            for mode in [0o775, 0o757] {
                let (_tmp, bin_dir, sha) = seeded();
                let path = if name.is_empty() {
                    bin_dir.clone()
                } else {
                    file(&bin_dir, name)
                };
                set_mode(&path, mode).unwrap();
                assert!(!accepted(&bin_dir, &sha), "{name} {mode:o}");
            }
        }
        // Another owner cannot be arranged without privileges.
        assert!(only_us_or_root(1000, 0o755, 1000));
        assert!(only_us_or_root(0, 0o755, 1000));
        assert!(!only_us_or_root(1001, 0o755, 1000));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn nothing_is_installed_into_a_directory_others_can_write() {
        let tmp = TempDir::new().unwrap();
        set_mode(tmp.path(), 0o777).unwrap();
        let target = runtime_target_for("linux", "x86_64").unwrap();
        let err = install_gvisor_runtime(tmp.path(), &target, None, true)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("another user"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_pre_staged_archive_is_verified_and_extracted_from_the_private_copy() {
        let tmp = TempDir::new().unwrap();
        let [src, assets, bin] = ["src", "assets", "bin"].map(|n| tmp.path().join(n));
        for dir in [&src, &assets] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(src.join("runsc"), b"#!/bin/sh\necho staged\n").unwrap();
        let good = tmp.path().join("good.tar.bz2");
        let tar = Command::new("tar")
            .arg("-cjf")
            .arg(&good)
            .arg("-C")
            .arg(&src)
            .arg("runsc")
            .status()
            .unwrap();
        assert!(tar.success());
        let sha = file_sha256(&good).unwrap();
        // What the source holds after the copy was taken is irrelevant.
        fs::write(assets.join("gvisor.tar.bz2"), b"swapped").unwrap();
        fn copy_taken_earlier(source: &Path, staged: &Path) -> std::io::Result<u64> {
            let good = source.parent().and_then(Path::parent).unwrap();
            fs::copy(good.join("good.tar.bz2"), staged)
        }
        install_linux(
            &bin,
            &local(&sha, &assets),
            Arc::new(()),
            copy_taken_earlier,
        )
        .await
        .unwrap();
        assert_eq!(
            fs::read(bin.join("current/runsc")).unwrap(),
            b"#!/bin/sh\necho staged\n"
        );
    }

    /// An install abandoned by its caller still holds what it was given until
    /// the thread writing files has ended.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_abandoned_install_is_held_until_its_thread_ends() {
        use std::sync::atomic::{AtomicBool, Ordering};
        static RELEASE: AtomicBool = AtomicBool::new(false);
        fn blocks(_: &Path, _: &Path) -> std::io::Result<u64> {
            while !RELEASE.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(std::io::Error::other("released"))
        }
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("gvisor.tar.bz2"), b"x").unwrap();
        let held: Held = Arc::new(());
        let (bin, source) = (tmp.path().join("bin"), local("00", tmp.path()));
        let abandoned = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            install_linux(&bin, &source, Arc::clone(&held), blocks),
        )
        .await;
        let holders = Arc::strong_count(&held);
        // Release before asserting: a parked thread would hang a failure.
        RELEASE.store(true, Ordering::SeqCst);
        assert!(abandoned.is_err());
        assert_eq!(holders, 2);
        while Arc::strong_count(&held) > 1 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn linux_installs_verifies_sha256_and_uninstalls_from_mock_server() {
        let tmp = TempDir::new().unwrap();
        let src_dir = tmp.path().join("src");
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(src_dir.join("gvisor-bin")).unwrap();
        fs::write(src_dir.join("runsc"), b"#!/bin/sh\necho runsc\n").unwrap();
        fs::write(src_dir.join("gvisor-bin/helper"), b"helper").unwrap();

        let archive = tmp.path().join("gvisor.tar.bz2");
        let tar_status = Command::new("tar")
            .arg("-cjf")
            .arg(&archive)
            .arg("-C")
            .arg(&src_dir)
            .arg("runsc")
            .arg("gvisor-bin")
            .status()
            .unwrap();
        assert!(tar_status.success());

        let expected_sha = file_sha256(&archive).unwrap();
        let archive_bytes = fs::read(&archive).unwrap();

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/gvisor.tar.bz2"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(archive_bytes))
            .mount(&server)
            .await;

        let bad_target = RuntimeTarget::Linux {
            release: GVISOR_LINUX_RELEASE,
            url: format!("{}/gvisor.tar.bz2", server.uri()),
            sha256: "0000000000000000000000000000000000000000000000000000000000000000",
            filename: "gvisor.tar.bz2",
        };
        assert!(
            install_gvisor_runtime(&bin_dir, &bad_target, None, false)
                .await
                .is_err()
        );
        assert!(!bin_dir.join(CURRENT_LINK).exists());

        let good_target = RuntimeTarget::Linux {
            release: GVISOR_LINUX_RELEASE,
            url: format!("{}/gvisor.tar.bz2", server.uri()),
            sha256: Box::leak(expected_sha.clone().into_boxed_str()),
            filename: "gvisor.tar.bz2",
        };
        install_gvisor_runtime(&bin_dir, &good_target, None, false)
            .await
            .unwrap();
        // This test archive is not the in-module pin, so the status path must
        // not report it as installed.
        assert!(inspect_linux_runtime(&bin_dir, GVISOR_LINUX_RELEASE, &expected_sha).installed);
        assert!(!inspect_runtime_for(&bin_dir, "linux").installed);
        assert!(bin_dir.join("current/runsc").is_file());
        assert!(bin_dir.join("current/gvisor-bin/helper").is_file());

        fs::write(bin_dir.join("gshell"), b"#!/bin/sh\n").unwrap();
        install_agent_wrappers(&bin_dir).unwrap();
        assert!(bin_dir.join("gclaude").is_file());

        uninstall_runtime(&bin_dir).unwrap();
        assert_eq!(names(&bin_dir), ["gshell"]);
    }

    #[test]
    fn agent_wrappers_wait_for_gshell_in_the_bundle() {
        let tmp = TempDir::new().unwrap();
        let installed = install_agent_wrappers(tmp.path()).unwrap();
        assert!(installed.is_empty());
        assert!(!tmp.path().join("gclaude").exists());
    }

    #[test]
    fn agent_wrappers_never_overwrite_or_remove_foreign_files() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("gshell"), b"#!/bin/sh\n").unwrap();
        fs::write(tmp.path().join("gclaude"), b"the user's own tool\n").unwrap();
        assert!(install_agent_wrappers(tmp.path()).is_err());
        assert_eq!(
            fs::read(tmp.path().join("gclaude")).unwrap(),
            b"the user's own tool\n"
        );
        // Uninstall leaves the same-named foreign file alone.
        uninstall_runtime(tmp.path()).unwrap();
        assert!(tmp.path().join("gclaude").is_file());
    }
}
