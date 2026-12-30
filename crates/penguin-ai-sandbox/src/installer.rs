//! Independent, cryptographically-verified installer and remover for the local
//! gVisor runtime (`runsc` from upstream gVisor on Linux, `sentrydarwin` from
//! `mrene/gvisor` on macOS, and Ubuntu-on-WSL2 guidance on Windows) plus agent
//! wrapper shims.
//!
//! Uses immutable pinned references (SHA-256 tarballs on Linux, pinned commit
//! SHA on `mrene/gvisor` for macOS) matching
//! `experiments/gvisor-sandbox/scripts/setup-gshell.sh`. Never fetches mutable
//! `latest`/`main` refs without verification.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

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
    /// macOS `mrene/gvisor` (`sentrydarwin` with Apple Hypervisor.framework).
    MacOs {
        /// Git repository URL (`https://github.com/mrene/gvisor.git`).
        repo: &'static str,
        /// Pinned commit SHA.
        commit: &'static str,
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

/// Resolves the pinned gVisor runtime target for `(os, arch)`.
pub fn runtime_target_for(os: &str, arch: &str) -> Result<RuntimeTarget, AiSandboxError> {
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
        ("macos", _) => Err(macos_refusal()),
        ("windows", _) => Ok(RuntimeTarget::WindowsUnsupported {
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
                binary_path: bin_dir.join("runsc").display().to_string(),
                version_ref: GVISOR_LINUX_RELEASE.to_string(),
                sha256: None,
                note: Some("no pinned gVisor archive for this architecture".to_string()),
            },
        },
    }
}

/// The in-module pinned archive digest for the running architecture.
pub(crate) fn current_linux_pin() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some(SHA256_GVISOR_LINUX_AMD64),
        "aarch64" => Some(SHA256_GVISOR_LINUX_ARM64),
        _ => None,
    }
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
    let meta = fs::symlink_metadata(path)
        .map_err(|e| mismatch(format!("{} is missing: {e}", path.display())))?;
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

/// The directory runtime files live in; it may itself be reached by a link.
fn check_bin_dir(bin_dir: &Path) -> Result<(), AiSandboxError> {
    let meta = fs::metadata(bin_dir)
        .map_err(|e| mismatch(format!("{} is missing: {e}", bin_dir.display())))?;
    check_access(bin_dir, &meta)
}

/// A new directory only this user can enter.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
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

/// Extracts `archive` into `dest` if it is the one `sha256` names. The bytes
/// hashed are the bytes extracted, whatever happens to any file meanwhile.
fn extract_pinned(archive: &[u8], sha256: &str, dest: &Path) -> Result<(), AiSandboxError> {
    use std::io::Write;
    let actual = hex(&Sha256::digest(archive));
    if !actual.eq_ignore_ascii_case(sha256) {
        return Err(mismatch(format!(
            "checksum mismatch for the gVisor archive: got {actual}, expected {sha256}"
        )));
    }
    let mut tar = Command::new("tar")
        .arg("-xjf")
        .arg("-")
        .arg("-C")
        .arg(dest)
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| mismatch(format!("failed to invoke tar: {e}")))?;
    // Reap tar before reporting a failed write.
    let fed = tar.stdin.take().map(|mut input| input.write_all(archive));
    let status = tar.wait()?;
    if !status.success() {
        return Err(mismatch(format!(
            "tar extraction failed with status {status}"
        )));
    }
    fed.unwrap_or_else(|| Err(std::io::Error::other("tar has no input")))?;
    Ok(())
}

/// The runtime files of an extracted archive: `runsc` and the helpers.
fn extracted_files(root: &Path) -> Result<BTreeMap<String, PathBuf>, AiSandboxError> {
    let runsc = find_runsc_binary(root)
        .ok_or_else(|| mismatch("runsc binary not found inside gVisor archive".to_string()))?;
    let mut files = BTreeMap::from([("runsc".to_string(), runsc)]);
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
    Ok(files)
}

/// What the files of the pinned release hash to, taken from the archive.
fn pinned_hashes(archive: &[u8], sha256: &str) -> Result<FileHashes, AiSandboxError> {
    use rand::RngCore;
    let scratch = std::env::temp_dir().join(format!(
        "penguin-ai-sandbox-verify-{:016x}",
        rand::rng().next_u64()
    ));
    create_private_dir(&scratch)?;
    let hashes = extract_pinned(archive, sha256, &scratch).and_then(|()| {
        extracted_files(&scratch)?
            .into_iter()
            .map(|(name, path)| Ok((name, file_sha256(&path)?)))
            .collect()
    });
    let removed = fs::remove_dir_all(&scratch);
    if let Err(err) = removed {
        tracing::warn!(error = %err, path = %scratch.display(), "failed to remove scratch files");
    }
    hashes
}

/// Checks the installed runtime against the kept archive, and that archive
/// against `sha256`. `known` carries the archive's file hashes from one check
/// to the next. Returns the hash of `runsc`.
pub(crate) fn verify_linux_runtime(
    bin_dir: &Path,
    sha256: &str,
    known: &mut Option<FileHashes>,
) -> Result<String, AiSandboxError> {
    check_bin_dir(bin_dir)?;
    let archive = read_archive(&bin_dir.join(ARCHIVE_NAME))?;
    let actual = hex(&Sha256::digest(&archive));
    if !actual.eq_ignore_ascii_case(sha256) {
        return Err(mismatch(
            "the kept gVisor archive is not the pinned one".to_string(),
        ));
    }
    let expected = match known {
        Some(hashes) => hashes,
        None => known.insert(pinned_hashes(&archive, sha256)?),
    };

    let mut installed = BTreeMap::from([("runsc".to_string(), bin_dir.join("runsc"))]);
    let helpers = bin_dir.join(HELPER_DIR);
    if fs::symlink_metadata(&helpers).is_ok() {
        require(&helpers, true)?;
        for entry in fs::read_dir(&helpers)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            installed.insert(format!("{HELPER_DIR}/{name}"), entry.path());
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
    Ok(expected.get("runsc").cloned().unwrap_or_default())
}

/// The status of a Linux runtime for a finished verification.
pub(crate) fn linux_status(
    bin_dir: &Path,
    release: &str,
    verified: Result<String, AiSandboxError>,
) -> RuntimeInstallStatus {
    RuntimeInstallStatus {
        installed: verified.is_ok(),
        binary_name: "runsc".to_string(),
        binary_path: bin_dir.join("runsc").display().to_string(),
        version_ref: release.to_string(),
        note: verified.as_ref().err().map(|e| e.to_string()),
        sha256: verified.ok(),
    }
}

/// Reports a Linux runtime as installed only when `verify_linux_runtime` passes.
pub fn inspect_linux_runtime(
    bin_dir: &Path,
    release: &str,
    archive_sha256: &str,
) -> RuntimeInstallStatus {
    let verified = verify_linux_runtime(bin_dir, archive_sha256, &mut None);
    linux_status(bin_dir, release, verified)
}

/// Installs the gVisor runtime for `target` into `bin_dir`.
///
/// - **Linux**: downloads (or reads from `asset_dir`) `gvisor.tar.bz2`,
///   verifies SHA-256, and installs `runsc` + `gvisor-bin/*`.
/// - **macOS**: verifies offline `sentrydarwin` + `sentrydarwin.sha256` from
///   `asset_dir`, or clones `mrene/gvisor` at pinned `SENTRYDARWIN_COMMIT`,
///   builds via `nix` or `bazel`, and ad-hoc codesigns with Hypervisor.framework
///   entitlements.
/// - **Windows**: fails with [`WINDOWS_WSL_RECOMMENDATION`].
pub async fn install_gvisor_runtime(
    bin_dir: &Path,
    target: &RuntimeTarget,
    asset_dir: Option<&Path>,
    force: bool,
) -> Result<RuntimeInstallStatus, AiSandboxError> {
    install_gvisor_runtime_held(bin_dir, target, asset_dir, force, Arc::new(())).await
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

/// [`install_gvisor_runtime`], keeping `held` until the last write has ended.
pub(crate) async fn install_gvisor_runtime_held(
    bin_dir: &Path,
    target: &RuntimeTarget,
    asset_dir: Option<&Path>,
    force: bool,
    held: Held,
) -> Result<RuntimeInstallStatus, AiSandboxError> {
    match target {
        RuntimeTarget::WindowsUnsupported { recommendation } => {
            Err(AiSandboxError::Config((*recommendation).to_string()))
        }
        RuntimeTarget::Linux {
            url,
            sha256,
            filename,
            ..
        } => {
            // Skip only a runtime that verifies against the manifest and pin;
            // a present-but-unverified runsc is replaced (upgrade or repair).
            if !force {
                let status = inspect_runtime_for(bin_dir, "linux");
                if status.installed {
                    return Ok(status);
                }
            }
            prepare_bin_dir(bin_dir)?;
            let work_dir = create_temp_subdir(bin_dir, "gvisor-install")?;
            let work = Arc::new(Work {
                dir: work_dir,
                _held: held,
            });
            install_linux_inner(
                bin_dir,
                work,
                url,
                sha256,
                filename,
                asset_dir,
                |from, to| fs::copy(from, to),
            )
            .await?;
            Ok(inspect_runtime_for(bin_dir, "linux"))
        }
        // No pinned hash for sentrydarwin: refuse before touching the disk.
        RuntimeTarget::MacOs { .. } => Err(macos_refusal()),
    }
}

async fn install_linux_inner(
    bin_dir: &Path,
    work: Arc<Work>,
    url: &str,
    sha256: &str,
    filename: &str,
    asset_dir: Option<&Path>,
    copy: fn(&Path, &Path) -> std::io::Result<u64>,
) -> Result<(), AiSandboxError> {
    let work_dir = work.dir.as_path();
    let archive_path = if let Some(dir) = asset_dir {
        let local = dir.join(filename);
        if !local.is_file() {
            return Err(AiSandboxError::Config(format!(
                "pre-staged gVisor archive not found: {}",
                local.display()
            )));
        }
        // Copy into the private work dir first: the source directory may be
        // writable by another user, so hashing and extracting the source would
        // be a time-of-check/time-of-use gap. Everything below uses the copy.
        let staged = work_dir.join(filename);
        let (source, destination) = (local.clone(), staged.clone());
        let copying = Arc::clone(&work);
        tokio::task::spawn_blocking(move || {
            let _held = copying;
            copy(&source, &destination)
        })
        .await
        .map_err(|e| AiSandboxError::Config(format!("copy task failed: {e}")))??;
        staged
    } else {
        let dl_path = work_dir.join(filename);
        download_file(url, &dl_path).await?;
        dl_path
    };

    let expected_sha = sha256.to_string();
    let bin_dir_owned = bin_dir.to_path_buf();
    let work_dir_owned = work_dir.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<(), AiSandboxError> {
        let _work = work;
        let archive = read_archive(&archive_path)?;
        let extract_dir = work_dir_owned.join("extract");
        create_private_dir(&extract_dir)?;
        extract_pinned(&archive, &expected_sha, &extract_dir)?;
        let files = extracted_files(&extract_dir)?;

        // Replace the helper directory wholesale so files from an older
        // release cannot survive an upgrade.
        let helper_dst = bin_dir_owned.join(HELPER_DIR);
        if helper_dst.exists() {
            fs::remove_dir_all(&helper_dst)?;
        }
        if files.len() > 1 {
            fs::create_dir(&helper_dst)?;
            set_mode(&helper_dst, 0o755)?;
        }
        for (name, path) in files {
            atomic_install_exec(&path, &bin_dir_owned.join(name))?;
        }
        set_mode(&archive_path, 0o644)?;
        fs::rename(&archive_path, bin_dir_owned.join(ARCHIVE_NAME))?;
        Ok(())
    })
    .await
    .map_err(|e| AiSandboxError::Config(format!("linux installer task failed: {e}")))??;

    Ok(())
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

/// Removes installed `runsc`, `sentrydarwin`, `gvisor-bin/`, and `g<agent>`
/// wrappers from `bin_dir`.
pub fn uninstall_runtime(bin_dir: &Path) -> Result<(), AiSandboxError> {
    for name in ["runsc", "sentrydarwin"] {
        let p = bin_dir.join(name);
        if p.exists() {
            fs::remove_file(&p)?;
        }
    }
    let helpers = bin_dir.join("gvisor-bin");
    if helpers.is_dir() {
        fs::remove_dir_all(&helpers)?;
    }
    for wrapper in AGENT_WRAPPERS {
        let p = bin_dir.join(wrapper);
        // Remove only files that are still our wrapper.
        if p.is_file() && fs::read(&p)? == wrapper_script(wrapper).as_bytes() {
            fs::remove_file(&p)?;
        }
    }
    Ok(())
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

fn find_runsc_binary(extract_dir: &Path) -> Option<PathBuf> {
    let direct = extract_dir.join("runsc");
    if direct.is_file() {
        return Some(direct);
    }
    let nested = extract_dir.join("gvisor").join("runsc");
    if nested.is_file() {
        return Some(nested);
    }
    None
}

fn create_temp_subdir(parent: &Path, prefix: &str) -> Result<PathBuf, AiSandboxError> {
    use rand::RngCore;
    let suffix = rand::rng().next_u64();
    let dir = parent.join(format!(".{prefix}-{suffix:016x}"));
    create_private_dir(&dir)?;
    Ok(dir)
}

fn atomic_install_exec(src: &Path, dst: &Path) -> Result<(), AiSandboxError> {
    let bytes = fs::read(src)?;
    write_exec_script(dst, &bytes)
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

    /// Puts a runtime in `bin_dir` and returns the pin that accepts it.
    pub(crate) fn seed(bin_dir: &Path) -> Pin {
        static ARCHIVE: OnceLock<Vec<u8>> = OnceLock::new();
        let archive = ARCHIVE.get_or_init(|| pack(RUNSC));
        fs::create_dir_all(bin_dir.join(HELPER_DIR)).unwrap();
        fs::write(bin_dir.join(ARCHIVE_NAME), archive).unwrap();
        fs::write(bin_dir.join("runsc"), RUNSC).unwrap();
        fs::write(bin_dir.join(HELPER_DIR).join("helper"), HELPER).unwrap();
        for dir in [bin_dir.to_path_buf(), bin_dir.join(HELPER_DIR)] {
            set_mode(&dir, 0o755).unwrap();
        }
        for file in [ARCHIVE_NAME, "runsc", "gvisor-bin/helper"] {
            set_mode(&bin_dir.join(file), 0o755).unwrap();
        }
        Pin {
            release: "release-test",
            archive_sha256: hex(&Sha256::digest(archive)),
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::sync::Arc;

    use super::*;
    use tempfile::TempDir;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn resolves_linux_macos_mrene_and_windows_wsl_recommendation() {
        match runtime_target_for("linux", "x86_64").unwrap() {
            RuntimeTarget::Linux { sha256, url, .. } => {
                assert_eq!(sha256, SHA256_GVISOR_LINUX_AMD64);
                assert!(url.ends_with("/x86_64/gvisor.tar.bz2"));
            }
            other => panic!("unexpected target: {other:?}"),
        }

        // macOS has no pinned binary hash, so it is refused (not a target).
        assert!(runtime_target_for("macos", "aarch64").is_err());
        assert!(runtime_target_for("macos", "x86_64").is_err());

        match runtime_target_for("windows", "x86_64").unwrap() {
            RuntimeTarget::WindowsUnsupported { recommendation } => {
                assert!(recommendation.contains("Ubuntu on WSL2"));
            }
            other => panic!("unexpected target: {other:?}"),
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

        for arch in ["aarch64", "x86_64"] {
            let err = runtime_target_for("macos", arch).unwrap_err().to_string();
            assert!(err.contains("no pinned binary hash"), "{arch}: {err}");
        }

        let target = RuntimeTarget::MacOs {
            repo: SENTRYDARWIN_REPO,
            commit: SENTRYDARWIN_COMMIT,
        };
        let err = install_gvisor_runtime(&bin_dir, &target, Some(&asset_dir), true)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("no pinned binary hash"), "{err}");
        assert!(!bin_dir.join("sentrydarwin").exists());
        assert!(!inspect_runtime_for(&bin_dir, "macos").installed);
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

    /// Writing both a program and a description of it must prove nothing.
    #[test]
    fn a_runtime_is_trusted_only_through_the_pinned_archive() {
        let (_tmp, bin_dir, sha) = seeded();
        let script: &[u8] = b"#!/bin/sh\necho not gvisor\n";
        fs::write(bin_dir.join("runsc"), script).unwrap();
        let hashes = [
            ("runsc", file_sha256(&bin_dir.join("runsc")).unwrap()),
            (
                "gvisor-bin/helper",
                file_sha256(&bin_dir.join("gvisor-bin/helper")).unwrap(),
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
        fs::write(bin_dir.join(ARCHIVE_NAME), test_runtime::pack(script)).unwrap();
        assert!(!accepted(&bin_dir, &sha), "a substituted archive");

        fs::remove_file(bin_dir.join(ARCHIVE_NAME)).unwrap();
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
            fs::rename(bin_dir.join(name), &elsewhere).unwrap();
            symlink(&elsewhere, bin_dir.join(name)).unwrap();
            let status = inspect_linux_runtime(&bin_dir, "release-test", &sha);
            assert!(!status.installed, "{name}");
            let why = status.note.unwrap_or_default();
            assert!(why.contains("not a regular"), "{name}: {why}");
        }
    }

    #[test]
    fn a_missing_helper_is_refused() {
        let (_tmp, bin_dir, sha) = seeded();
        fs::remove_file(bin_dir.join("gvisor-bin/helper")).unwrap();
        assert!(!accepted(&bin_dir, &sha));
    }

    /// The hashes taken from the archive are remembered; the archive must
    /// still be there and unchanged.
    #[test]
    fn a_changed_archive_is_refused_after_its_hashes_are_known() {
        let (_tmp, bin_dir, sha) = seeded();
        let mut known = None;
        verify_linux_runtime(&bin_dir, &sha, &mut known).unwrap();
        fs::write(bin_dir.join(ARCHIVE_NAME), b"other").unwrap();
        assert!(verify_linux_runtime(&bin_dir, &sha, &mut known).is_err());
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
            add(&bin_dir.join("gvisor-bin/extra"));
            assert!(!accepted(&bin_dir, &sha));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_runtime_another_user_could_change_is_refused() {
        for name in ["", "runsc", "gvisor-bin", "gvisor-bin/helper", ARCHIVE_NAME] {
            for mode in [0o775, 0o757] {
                let (_tmp, bin_dir, sha) = seeded();
                set_mode(&bin_dir.join(name), mode).unwrap();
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
        let [src, assets, work, bin] = ["src", "assets", "work", "bin"].map(|n| tmp.path().join(n));
        for dir in [&src, &assets, &work, &bin] {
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
        install_linux_inner(
            &bin,
            Arc::new(Work {
                dir: work.clone(),
                _held: Arc::new(()),
            }),
            "http://127.0.0.1:1/unused",
            &sha,
            "gvisor.tar.bz2",
            Some(&assets),
            copy_taken_earlier,
        )
        .await
        .unwrap();
        assert_eq!(
            fs::read(bin.join("runsc")).unwrap(),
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
        let abandoned = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            install_linux_inner(
                tmp.path(),
                Arc::new(Work {
                    dir: tmp.path().join("work"),
                    _held: Arc::clone(&held),
                }),
                "http://127.0.0.1:1/unused",
                "00",
                "gvisor.tar.bz2",
                Some(tmp.path()),
                blocks,
            ),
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
        assert!(!bin_dir.join("runsc").exists());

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
        assert!(bin_dir.join("runsc").is_file());
        assert!(bin_dir.join("gvisor-bin/helper").is_file());

        fs::write(bin_dir.join("gshell"), b"#!/bin/sh\n").unwrap();
        install_agent_wrappers(&bin_dir).unwrap();
        assert!(bin_dir.join("gclaude").is_file());

        uninstall_runtime(&bin_dir).unwrap();
        assert!(!bin_dir.join("runsc").exists());
        assert!(!bin_dir.join("gvisor-bin").exists());
        assert!(!bin_dir.join("gclaude").exists());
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
