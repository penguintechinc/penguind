//! Independent, cryptographically-verified installer and remover for the local
//! gVisor runtime (`runsc` from upstream gVisor on Linux, `sentrydarwin` from
//! `mrene/gvisor` on macOS, and Ubuntu-on-WSL2 guidance on Windows) plus agent
//! wrapper shims.
//!
//! Uses immutable pinned references (SHA-256 tarballs on Linux, pinned commit
//! SHA on `mrene/gvisor` for macOS) matching
//! `experiments/gvisor-sandbox/scripts/setup-gshell.sh`. Never fetches mutable
//! `latest`/`main` refs without verification.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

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
        ("macos", "aarch64") | ("macos", "x86_64") => Ok(RuntimeTarget::MacOs {
            repo: SENTRYDARWIN_REPO,
            commit: SENTRYDARWIN_COMMIT,
        }),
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
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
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
            let bin = bin_dir.join("sentrydarwin");
            let installed = bin.is_file();
            RuntimeInstallStatus {
                installed,
                binary_name: "sentrydarwin".to_string(),
                binary_path: bin.display().to_string(),
                version_ref: format!("mrene/gvisor@{SENTRYDARWIN_COMMIT}"),
                sha256: if installed {
                    file_sha256(&bin).ok()
                } else {
                    None
                },
                note: None,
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
        _ => {
            let bin = bin_dir.join("runsc");
            let installed = bin.is_file();
            RuntimeInstallStatus {
                installed,
                binary_name: "runsc".to_string(),
                binary_path: bin.display().to_string(),
                version_ref: GVISOR_LINUX_RELEASE.to_string(),
                sha256: if installed {
                    file_sha256(&bin).ok()
                } else {
                    None
                },
                note: None,
            }
        }
    }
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
            let dest = bin_dir.join("runsc");
            if dest.is_file() && !force {
                return Ok(inspect_runtime_for(bin_dir, "linux"));
            }
            fs::create_dir_all(bin_dir)?;
            let work_dir = create_temp_subdir(bin_dir, "gvisor-install")?;
            let res = install_linux_inner(
                bin_dir,
                &work_dir,
                url,
                sha256,
                filename,
                asset_dir,
                |from, to| fs::copy(from, to),
            )
            .await;
            let _ = fs::remove_dir_all(&work_dir);
            res?;
            Ok(inspect_runtime_for(bin_dir, "linux"))
        }
        RuntimeTarget::MacOs { repo, commit } => {
            let dest = bin_dir.join("sentrydarwin");
            if dest.is_file() && !force {
                return Ok(inspect_runtime_for(bin_dir, "macos"));
            }
            fs::create_dir_all(bin_dir)?;
            let bin_dir_owned = bin_dir.to_path_buf();
            let repo_str = (*repo).to_string();
            let commit_str = (*commit).to_string();
            let asset_dir_owned = asset_dir.map(Path::to_path_buf);
            tokio::task::spawn_blocking(move || {
                install_macos_inner(
                    &bin_dir_owned,
                    &repo_str,
                    &commit_str,
                    asset_dir_owned.as_deref(),
                )
            })
            .await
            .map_err(|e| AiSandboxError::Config(format!("macos installer task failed: {e}")))??;
            Ok(inspect_runtime_for(bin_dir, "macos"))
        }
    }
}

async fn install_linux_inner(
    bin_dir: &Path,
    work_dir: &Path,
    url: &str,
    sha256: &str,
    filename: &str,
    asset_dir: Option<&Path>,
    copy: fn(&Path, &Path) -> std::io::Result<u64>,
) -> Result<(), AiSandboxError> {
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
        tokio::task::spawn_blocking(move || copy(&source, &destination))
            .await
            .map_err(|e| AiSandboxError::Config(format!("copy task failed: {e}")))??;
        staged
    } else {
        let dl_path = work_dir.join(filename);
        download_file(url, &dl_path).await?;
        dl_path
    };

    let archive_path_for_sha = archive_path.clone();
    let expected_sha = sha256.to_string();
    let bin_dir_owned = bin_dir.to_path_buf();
    let work_dir_owned = work_dir.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<(), AiSandboxError> {
        verify_sha256(&archive_path_for_sha, &expected_sha)?;

        let extract_dir = work_dir_owned.join("extract");
        fs::create_dir_all(&extract_dir)?;

        let status = Command::new("tar")
            .arg("-xjf")
            .arg(&archive_path_for_sha)
            .arg("-C")
            .arg(&extract_dir)
            .status()
            .map_err(|e| AiSandboxError::Config(format!("failed to invoke tar: {e}")))?;

        if !status.success() {
            return Err(AiSandboxError::Config(format!(
                "tar extraction failed with status {status}"
            )));
        }

        let extracted_runsc = find_runsc_binary(&extract_dir).ok_or_else(|| {
            AiSandboxError::Config("runsc binary not found inside gVisor archive".to_string())
        })?;
        atomic_install_exec(&extracted_runsc, &bin_dir_owned.join("runsc"))?;

        let helper_src = extract_dir.join("gvisor-bin");
        if helper_src.is_dir() {
            let helper_dst = bin_dir_owned.join("gvisor-bin");
            fs::create_dir_all(&helper_dst)?;
            for entry in fs::read_dir(&helper_src)? {
                let entry = entry?;
                let p = entry.path();
                if p.is_file()
                    && let Some(name) = p.file_name()
                {
                    atomic_install_exec(&p, &helper_dst.join(name))?;
                }
            }
        }
        Ok(())
    })
    .await
    .map_err(|e| AiSandboxError::Config(format!("linux installer task failed: {e}")))??;

    Ok(())
}

fn install_macos_inner(
    bin_dir: &Path,
    repo: &str,
    commit: &str,
    asset_dir: Option<&Path>,
) -> Result<(), AiSandboxError> {
    if let Some(dir) = asset_dir {
        let offline_bin = dir.join("sentrydarwin");
        if offline_bin.is_file() {
            let sha_file = dir.join("sentrydarwin.sha256");
            let expected = fs::read_to_string(&sha_file).map_err(|e| {
                AiSandboxError::Config(format!(
                    "offline sentrydarwin requires {}: {e}",
                    sha_file.display()
                ))
            })?;
            let expected_hex = expected.split_whitespace().next().unwrap_or("");
            if expected_hex.is_empty() {
                return Err(AiSandboxError::Config(format!(
                    "empty checksum file {}",
                    sha_file.display()
                )));
            }
            verify_sha256(&offline_bin, expected_hex)?;
            return atomic_install_exec(&offline_bin, &bin_dir.join("sentrydarwin"));
        }
    }

    let hv_out = Command::new("sysctl")
        .args(["-n", "kern.hv_support"])
        .output()
        .map_err(|e| AiSandboxError::Config(format!("failed to check kern.hv_support: {e}")))?;
    if String::from_utf8_lossy(&hv_out.stdout).trim() != "1" {
        return Err(AiSandboxError::Config(
            "Apple Hypervisor.framework (kern.hv_support=1) is required on macOS".to_string(),
        ));
    }

    let src_dir = create_temp_subdir(bin_dir, "mrene-gvisor-src")?;
    let res = build_sentrydarwin_from_git(bin_dir, &src_dir, repo, commit);
    let _ = fs::remove_dir_all(&src_dir);
    res
}

fn build_sentrydarwin_from_git(
    bin_dir: &Path,
    src_dir: &Path,
    repo: &str,
    commit: &str,
) -> Result<(), AiSandboxError> {
    run_checked(
        Command::new("git")
            .args(["clone", "--filter=blob:none", "--no-checkout", repo])
            .arg(src_dir),
        "git clone mrene/gvisor",
    )?;
    run_checked(
        Command::new("git")
            .current_dir(src_dir)
            .args(["fetch", "--depth", "1", "origin", commit]),
        "git fetch pinned mrene/gvisor commit",
    )?;
    run_checked(
        Command::new("git")
            .current_dir(src_dir)
            .args(["checkout", "--detach", commit]),
        "git checkout pinned mrene/gvisor commit",
    )?;

    let head_out = Command::new("git")
        .current_dir(src_dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| AiSandboxError::Config(format!("git rev-parse HEAD failed: {e}")))?;
    let actual_head = String::from_utf8_lossy(&head_out.stdout).trim().to_string();
    if actual_head != commit {
        return Err(AiSandboxError::Config(format!(
            "mrene/gvisor commit mismatch: got {actual_head}, expected {commit}"
        )));
    }

    let built_bin = if command_exists("nix") {
        run_checked(
            Command::new("nix")
                .current_dir(src_dir)
                .args(["build", ".#sentrydarwin"]),
            "nix build .#sentrydarwin",
        )?;
        src_dir.join("result/bin/sentrydarwin")
    } else if command_exists("bazel") {
        run_checked(
            Command::new("bazel").current_dir(src_dir).args([
                "build",
                "--config=hvf",
                "//cmd/sentrydarwin",
            ]),
            "bazel build //cmd/sentrydarwin",
        )?;
        src_dir.join("bazel-bin/cmd/sentrydarwin/sentrydarwin_/sentrydarwin")
    } else {
        return Err(AiSandboxError::Config(
            "neither nix nor bazel found to build mrene/gvisor sentrydarwin".to_string(),
        ));
    };

    if !built_bin.is_file() {
        return Err(AiSandboxError::Config(format!(
            "built sentrydarwin binary not found at {}",
            built_bin.display()
        )));
    }

    let dest = bin_dir.join("sentrydarwin");
    atomic_install_exec(&built_bin, &dest)?;

    let entitlements = src_dir.join("cmd/sentrydarwin/entitlements.plist");
    if entitlements.is_file() && command_exists("codesign") {
        run_checked(
            Command::new("codesign")
                .arg("--entitlements")
                .arg(&entitlements)
                .args(["-f", "--sign", "-"])
                .arg(&dest),
            "codesign sentrydarwin",
        )?;
    }

    Ok(())
}

fn command_exists(name: &str) -> bool {
    Command::new("which")
        .arg(name)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn run_checked(cmd: &mut Command, label: &str) -> Result<(), AiSandboxError> {
    let status = cmd
        .status()
        .map_err(|e| AiSandboxError::Config(format!("{label} failed to launch: {e}")))?;
    if !status.success() {
        return Err(AiSandboxError::Config(format!(
            "{label} exited with status {status}"
        )));
    }
    Ok(())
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
    fs::create_dir_all(&dir)?;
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

#[cfg(test)]
mod tests {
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

        match runtime_target_for("macos", "aarch64").unwrap() {
            RuntimeTarget::MacOs { repo, commit } => {
                assert_eq!(repo, SENTRYDARWIN_REPO);
                assert_eq!(commit, SENTRYDARWIN_COMMIT);
            }
            other => panic!("unexpected target: {other:?}"),
        }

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

    #[tokio::test]
    async fn macos_offline_sentrydarwin_verifies_sha256_and_installs() {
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

        let target = runtime_target_for("macos", "aarch64").unwrap();
        let st = install_gvisor_runtime(&bin_dir, &target, Some(&asset_dir), false)
            .await
            .unwrap();
        assert!(st.installed);
        assert_eq!(st.binary_name, "sentrydarwin");
        assert!(bin_dir.join("sentrydarwin").is_file());

        uninstall_runtime(&bin_dir).unwrap();
        assert!(!bin_dir.join("sentrydarwin").exists());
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
            &work,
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
            sha256: Box::leak(expected_sha.into_boxed_str()),
            filename: "gvisor.tar.bz2",
        };
        let status = install_gvisor_runtime(&bin_dir, &good_target, None, false)
            .await
            .unwrap();
        assert!(status.installed);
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
