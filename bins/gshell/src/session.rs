//! Reusable long-lived persistent Linux `runsc` session tracking and lifecycle.
//!
//! Stores per-session metadata under `<runtime_dir>/sessions/<session_key>/`
//! (`0700`) with `flock`-synchronized transitions and atomic `0600` `session.json`.

use crate::cli::is_valid_session_name;
#[cfg(unix)]
use penguin_sandbox_core::ai_sandbox_ipc::{
    AiSandboxRequest, AiSandboxResponse, send_ai_sandbox_request,
};
#[cfg(unix)]
use penguin_sandbox_core::ipc::default_runtime_dir;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// On-disk metadata describing one persistent Linux `runsc` session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistentSessionRecord {
    /// Validated lowercase session key (`--persist <name>`).
    pub session_key: String,
    /// `gshelld`-registered sandbox identifier (`gs-...`).
    pub sandbox_id: String,
    /// Optional active agent slug (`hermes`, `claude`, etc.).
    pub agent: Option<String>,
    /// Canonical host workspace root bound at `/workspace` (and mirrored if enabled).
    pub workdir: String,
    /// Guest workspace root corresponding to `workdir`.
    pub workdir_guest: String,
    /// Effective base policy file path used when creating the session.
    pub policy_path: String,
    /// Persistent OCI bundle directory (`<session_dir>/bundle`).
    pub bundle_dir: String,
    /// Host path to the `runsc` binary used to manage this container.
    pub runsc_bin: String,
    /// Base `runsc` runtime flags (`--rootless`, `--platform=...`, etc.).
    pub runsc_args: Vec<String>,
    /// Host PID written by `runsc create --pid-file`.
    pub container_pid: Option<u32>,
    /// Session creation Unix timestamp in seconds.
    pub created_at_secs: u64,
    /// Last `runsc exec` Unix timestamp in seconds.
    pub last_exec_secs: u64,
    /// `gshell` package version that created this persistent session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gshell_version: Option<String>,
    /// Truncated SHA-256 hex fingerprint of the `gshell-guest` binary at creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_fingerprint: Option<String>,
}

/// Combined live status returned by `gshell session ls`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistentSessionStatus {
    /// Validated lowercase session key.
    pub session_key: String,
    /// Registered `gshelld` sandbox ID.
    pub sandbox_id: String,
    /// Active agent slug, if any.
    pub agent: Option<String>,
    /// Host workspace root path.
    pub workdir: String,
    /// Guest workspace root path.
    pub workdir_guest: String,
    /// Live host container PID, if known.
    pub container_pid: Option<u32>,
    /// Status string (`"running"` or `"stale"`).
    pub status: String,
    /// Creation Unix timestamp in seconds.
    pub created_at_secs: u64,
    /// Last execution Unix timestamp in seconds.
    pub last_exec_secs: u64,
    /// `gshell-guest` fingerprint stored when the session started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_fingerprint: Option<String>,
    /// `true` when running on a different `gshell-guest` build than the current host install.
    #[serde(default)]
    pub outdated: bool,
}

/// Exclusive `flock` guard synchronizing persistent session transitions.
pub struct SessionLock {
    _file: File,
}

impl SessionLock {
    /// Acquires an exclusive advisory lock on `<session_dir>/session.lock`.
    pub fn acquire(session_dir: &Path) -> Result<Self, String> {
        ensure_dir_0700(session_dir)?;
        let lock_path = session_dir.join("session.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("failed opening lock file {}: {e}", lock_path.display()))?;
        #[cfg(unix)]
        let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
        #[cfg(unix)]
        {
            #[allow(unsafe_code)] // Advisory flock(2) on the owned session.lock fd.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err(format!(
                    "failed acquiring lock on {}: {err}",
                    lock_path.display()
                ));
            }
        }
        #[cfg(not(unix))]
        let _ = &lock_path;
        Ok(Self { _file: file })
    }
}

/// Returns current Unix epoch time in seconds.
pub fn unix_time_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Ensures `dir` exists with owner-only `0700` permissions.
pub fn ensure_dir_0700(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("failed creating {}: {e}", dir.display()))?;
    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("failed chmod 0700 on {}: {e}", dir.display()))?;
    Ok(())
}

/// Returns the root directory storing persistent session directories.
pub fn sessions_root_dir() -> PathBuf {
    #[cfg(unix)]
    {
        default_runtime_dir().join("sessions")
    }
    #[cfg(not(unix))]
    {
        std::env::temp_dir().join("gshell").join("sessions")
    }
}

/// Returns the directory storing state and OCI bundle for `session_key`.
pub fn session_dir_for(session_key: &str) -> PathBuf {
    sessions_root_dir().join(session_key)
}

/// Reads `<session_dir>/session.json` when present.
pub fn load_session_record(session_dir: &Path) -> Result<Option<PersistentSessionRecord>, String> {
    let path = session_dir.join("session.json");
    if !path.is_file() {
        return Ok(None);
    }
    let raw =
        fs::read_to_string(&path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    let rec: PersistentSessionRecord = serde_json::from_str(&raw)
        .map_err(|e| format!("failed parsing {}: {e}", path.display()))?;
    Ok(Some(rec))
}

/// Atomically writes `record` to `<session_dir>/session.json` with `0600` permissions.
pub fn save_session_record(
    session_dir: &Path,
    record: &PersistentSessionRecord,
) -> Result<(), String> {
    ensure_dir_0700(session_dir)?;
    let path = session_dir.join("session.json");
    let tmp = session_dir.join(format!(".session.json.tmp.{}", std::process::id()));
    let encoded = serde_json::to_string_pretty(record)
        .map_err(|e| format!("failed serializing session record: {e}"))?;
    let write_res = (|| -> Result<(), String> {
        fs::write(&tmp, format!("{encoded}\n"))
            .map_err(|e| format!("failed writing {}: {e}", tmp.display()))?;
        #[cfg(unix)]
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed chmod 0600 on {}: {e}", tmp.display()))?;
        fs::rename(&tmp, &path).map_err(|e| format!("failed replacing {}: {e}", path.display()))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

/// Checks whether a host process ID is still alive (`kill(pid, 0)`).
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let Ok(raw_pid) = i32::try_from(pid) else {
            return false;
        };
        #[allow(unsafe_code)] // Non-destructive kill(pid, 0) liveness probe.
        let rc = unsafe { libc::kill(raw_pid, 0) };
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Maps `req_workdir` inside `session_host_root` onto its guest directory path.
///
/// Fails loudly when `req_workdir` lies outside the workspace bound into the session.
pub fn resolve_exec_workdir(
    session_host_root: &Path,
    session_guest_root: &str,
    req_workdir: &Path,
) -> Result<String, String> {
    let host_canon =
        fs::canonicalize(session_host_root).unwrap_or_else(|_| session_host_root.to_path_buf());
    let req_canon = fs::canonicalize(req_workdir).unwrap_or_else(|_| req_workdir.to_path_buf());
    if req_canon == host_canon {
        return Ok(session_guest_root.to_string());
    }
    let Ok(rel) = req_canon.strip_prefix(&host_canon) else {
        return Err(format!(
            "requested workdir {} is outside persistent session workspace {} (start a new --persist session or stop the existing one)",
            req_canon.display(),
            host_canon.display()
        ));
    };
    let base = session_guest_root.trim_end_matches('/');
    let rel_str = rel.to_string_lossy();
    if base.is_empty() {
        Ok(format!("/{rel_str}"))
    } else {
        Ok(format!("{base}/{rel_str}"))
    }
}

/// Queries `runsc state <sandbox_id>` and returns `true` when status is `"running"`.
pub fn runsc_container_is_running(
    runsc_bin: &Path,
    runsc_args: &[String],
    runsc_state: &Path,
    sandbox_id: &str,
) -> bool {
    let mut cmd = Command::new(runsc_bin);
    cmd.args(runsc_args)
        .arg("--root")
        .arg(runsc_state)
        .arg("state")
        .arg(sandbox_id)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        #[allow(unsafe_code)] // Query caller euid/egid and enter rootless userns before exec.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        if uid != 0 {
            #[allow(unsafe_code)] // Async-signal-safe rootless userns pre_exec setup.
            unsafe {
                cmd.pre_exec(move || crate::userns::enter_rootless_userns_pre_exec(uid, gid));
            }
        }
    }
    let Ok(out) = cmd.output() else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
        return false;
    };
    val.get("status").and_then(|v| v.as_str()) == Some("running")
}

/// Issues best-effort `runsc delete --force <sandbox_id>` cleanup.
pub fn runsc_delete_force(
    runsc_bin: &Path,
    runsc_args: &[String],
    runsc_state: &Path,
    sandbox_id: &str,
) {
    let mut cmd = Command::new(runsc_bin);
    cmd.args(runsc_args)
        .arg("--root")
        .arg(runsc_state)
        .arg("delete")
        .arg("--force")
        .arg(sandbox_id)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        #[allow(unsafe_code)] // Query caller euid/egid and enter rootless userns before exec.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        if uid != 0 {
            #[allow(unsafe_code)] // Async-signal-safe rootless userns pre_exec setup.
            unsafe {
                cmd.pre_exec(move || crate::userns::enter_rootless_userns_pre_exec(uid, gid));
            }
        }
    }
    let _ = cmd.status();
}

/// Fetches running sandbox IDs from `penguin-ai-sandbox` (`None` if daemon is unreachable).
pub fn fetch_daemon_running_ids(sock_path: &Path) -> Option<Vec<String>> {
    #[cfg(unix)]
    {
        match send_ai_sandbox_request(sock_path, &AiSandboxRequest::ListSandboxes) {
            Ok(AiSandboxResponse::SandboxList { sandboxes }) => Some(
                sandboxes
                    .into_iter()
                    .filter(|s| s.state == "running")
                    .map(|s| s.sandbox_id)
                    .collect(),
            ),
            _ => None,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = sock_path;
        None
    }
}

/// Checks whether a loaded session record corresponds to a live container and daemon registration.
pub fn is_session_live(rec: &PersistentSessionRecord, sock_path: &Path) -> bool {
    let pid_ok = rec.container_pid.map(is_pid_alive).unwrap_or(false);
    if !pid_ok {
        return false;
    }
    let runsc_state = Path::new(&rec.bundle_dir).join("runsc-state");
    if !runsc_container_is_running(
        Path::new(&rec.runsc_bin),
        &rec.runsc_args,
        &runsc_state,
        &rec.sandbox_id,
    ) {
        return false;
    }
    fetch_daemon_running_ids(sock_path)
        .map(|ids| ids.iter().any(|id| id == &rec.sandbox_id))
        .unwrap_or(false)
}

/// Lists all tracked persistent sessions with live `"running"` / `"stale"` status.
pub fn list_persistent_sessions(sock_path: &Path) -> Result<Vec<PersistentSessionStatus>, String> {
    let fp = crate::runner::compute_current_guest_fingerprint();
    list_persistent_sessions_in(&sessions_root_dir(), sock_path, fp.as_deref())
}

/// Lists persistent sessions stored beneath an explicit `root` directory.
pub fn list_persistent_sessions_in(
    root: &Path,
    sock_path: &Path,
    current_guest_fp: Option<&str>,
) -> Result<Vec<PersistentSessionStatus>, String> {
    let Ok(entries) = fs::read_dir(root) else {
        return Ok(Vec::new());
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| is_valid_session_name(n))
        .collect();
    names.sort();

    let daemon_running = fetch_daemon_running_ids(sock_path);
    let mut out = Vec::new();
    for name in names {
        let dir = root.join(&name);
        let Ok(Some(rec)) = load_session_record(&dir) else {
            continue;
        };
        let pid_ok = rec.container_pid.map(is_pid_alive).unwrap_or(false);
        let runsc_state = Path::new(&rec.bundle_dir).join("runsc-state");
        let runsc_ok = pid_ok
            && runsc_container_is_running(
                Path::new(&rec.runsc_bin),
                &rec.runsc_args,
                &runsc_state,
                &rec.sandbox_id,
            );
        let daemon_ok = daemon_running
            .as_ref()
            .map(|ids| ids.iter().any(|id| id == &rec.sandbox_id))
            .unwrap_or(false);
        let status = if pid_ok && runsc_ok && daemon_ok {
            "running"
        } else {
            "stale"
        };
        let outdated = status == "running"
            && match current_guest_fp {
                Some(cur) => rec.guest_fingerprint.as_deref() != Some(cur),
                None => false,
            };
        out.push(PersistentSessionStatus {
            session_key: rec.session_key,
            sandbox_id: rec.sandbox_id,
            agent: rec.agent,
            workdir: rec.workdir,
            workdir_guest: rec.workdir_guest,
            container_pid: rec.container_pid,
            status: status.to_string(),
            created_at_secs: rec.created_at_secs,
            last_exec_secs: rec.last_exec_secs,
            guest_fingerprint: rec.guest_fingerprint,
            outdated,
        });
    }
    Ok(out)
}

/// Tears down one persistent session (`runsc delete --force`, `gshelld` stop, remove state dir).
pub fn stop_persistent_session(sock_path: &Path, name: &str) -> Result<bool, String> {
    if !is_valid_session_name(name) {
        return Err(format!("invalid session name '{name}'"));
    }
    let dir = session_dir_for(name);
    if !dir.is_dir() {
        return Ok(false);
    }
    let _lock = SessionLock::acquire(&dir)?;
    let Some(rec) = load_session_record(&dir)? else {
        let _ = fs::remove_dir_all(&dir);
        return Ok(false);
    };
    let runsc_state = Path::new(&rec.bundle_dir).join("runsc-state");
    runsc_delete_force(
        Path::new(&rec.runsc_bin),
        &rec.runsc_args,
        &runsc_state,
        &rec.sandbox_id,
    );
    #[cfg(unix)]
    let _ = send_ai_sandbox_request(
        sock_path,
        &AiSandboxRequest::StopSandbox {
            sandbox_id: rec.sandbox_id,
        },
    );
    #[cfg(not(unix))]
    let _ = sock_path;
    drop(_lock);
    let _ = fs::remove_dir_all(&dir);
    Ok(true)
}

/// Stops every tracked persistent session and returns their session keys.
pub fn stop_all_persistent_sessions(sock_path: &Path) -> Result<Vec<String>, String> {
    let items = list_persistent_sessions(sock_path)?;
    let mut stopped = Vec::new();
    for item in items {
        if stop_persistent_session(sock_path, &item.session_key)? {
            stopped.push(item.session_key);
        }
    }
    Ok(stopped)
}

/// Restarts one persistent session by tearing down its container so the next run boots fresh.
///
/// Workspace files and persistent agent state on the host are untouched.
pub fn restart_persistent_session(sock_path: &Path, name: &str) -> Result<bool, String> {
    stop_persistent_session(sock_path, name)
}

/// Restarts persistent sessions (all running, or only those flagged `outdated`).
pub fn restart_persistent_sessions(
    sock_path: &Path,
    only_outdated: bool,
) -> Result<Vec<String>, String> {
    let items = list_persistent_sessions(sock_path)?;
    let mut restarted = Vec::new();
    for item in items {
        if item.status != "running" {
            continue;
        }
        if only_outdated && !item.outdated {
            continue;
        }
        if restart_persistent_session(sock_path, &item.session_key)? {
            restarted.push(item.session_key);
        }
    }
    Ok(restarted)
}

/// Removes stale persistent session directories and returns the count cleaned.
pub fn clean_stale_sessions(sock_path: &Path) -> Result<usize, String> {
    clean_stale_sessions_in(&sessions_root_dir(), sock_path)
}

/// Removes stale persistent sessions under an explicit `root` directory.
pub fn clean_stale_sessions_in(root: &Path, sock_path: &Path) -> Result<usize, String> {
    let items = list_persistent_sessions_in(root, sock_path, None)?;
    let mut cleaned = 0usize;
    for item in items {
        if item.status != "stale" {
            continue;
        }
        let dir = root.join(&item.session_key);
        if let Ok(_lock) = SessionLock::acquire(&dir) {
            if let Ok(Some(rec)) = load_session_record(&dir) {
                let runsc_state = Path::new(&rec.bundle_dir).join("runsc-state");
                runsc_delete_force(
                    Path::new(&rec.runsc_bin),
                    &rec.runsc_args,
                    &runsc_state,
                    &rec.sandbox_id,
                );
                #[cfg(unix)]
                let _ = send_ai_sandbox_request(
                    sock_path,
                    &AiSandboxRequest::UpdateSandboxState {
                        sandbox_id: rec.sandbox_id,
                        state: "stopped".to_string(),
                    },
                );
                #[cfg(not(unix))]
                let _ = sock_path;
            }
            drop(_lock);
            let _ = fs::remove_dir_all(&dir);
            cleaned += 1;
        }
    }
    Ok(cleaned)
}

/// Best-effort cleanup of any persistent session matching `sandbox_id` (used by `gshell stop`).
pub fn cleanup_session_for_sandbox_id(sandbox_id: &str) {
    let root = sessions_root_dir();
    let Ok(entries) = fs::read_dir(&root) else {
        return;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        if let Ok(Some(rec)) = load_session_record(&dir)
            && rec.sandbox_id == sandbox_id
        {
            let runsc_state = Path::new(&rec.bundle_dir).join("runsc-state");
            runsc_delete_force(
                Path::new(&rec.runsc_bin),
                &rec.runsc_args,
                &runsc_state,
                &rec.sandbox_id,
            );
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_session_record_roundtrip_and_workdir_resolution() {
        assert!(is_valid_session_name("hermes-default-1a2b3c4d"));
        assert!(is_valid_session_name("my.sess_1"));
        assert!(!is_valid_session_name(""));
        assert!(!is_valid_session_name("../escape"));
        assert!(!is_valid_session_name("a/b"));
        assert!(!is_valid_session_name("-bad"));

        let base = std::env::temp_dir().join(format!("gshell-session-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let sdir = base.join("sessions/hermes-1");
        let rec = PersistentSessionRecord {
            session_key: "hermes-1".to_string(),
            sandbox_id: "gs-deadbeef".to_string(),
            agent: Some("hermes".to_string()),
            workdir: "/tmp/ws".to_string(),
            workdir_guest: "/workspace".to_string(),
            policy_path: "/tmp/p.yaml".to_string(),
            bundle_dir: sdir.join("bundle").to_string_lossy().into_owned(),
            runsc_bin: "/nonexistent/runsc".to_string(),
            runsc_args: vec!["--rootless".to_string()],
            container_pid: Some(999_999_999),
            created_at_secs: 100,
            last_exec_secs: 200,
            gshell_version: Some("0.1.0".to_string()),
            guest_fingerprint: Some("0011223344556677".to_string()),
        };
        save_session_record(&sdir, &rec).expect("save session");
        let loaded = load_session_record(&sdir)
            .expect("load session")
            .expect("some record");
        assert_eq!(loaded, rec);

        let ws = base.join("ws");
        let sub = ws.join("packages/app");
        let outside = base.join("other");
        fs::create_dir_all(&sub).expect("mkdir sub");
        fs::create_dir_all(&outside).expect("mkdir outside");
        assert_eq!(
            resolve_exec_workdir(&ws, "/workspace", &ws).expect("same ws"),
            "/workspace"
        );
        assert_eq!(
            resolve_exec_workdir(&ws, "/workspace", &sub).expect("sub ws"),
            "/workspace/packages/app"
        );
        assert!(resolve_exec_workdir(&ws, "/workspace", &outside).is_err());

        let sock = base.join("no.sock");
        let listed = list_persistent_sessions_in(&base.join("sessions"), &sock, Some("deadbeef"))
            .expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].status, "stale");
        assert!(!listed[0].outdated);
        let cleaned = clean_stale_sessions_in(&base.join("sessions"), &sock).expect("clean");
        assert_eq!(cleaned, 1);
        assert!(!sdir.exists());

        let _ = fs::remove_dir_all(&base);
    }
}
