//! Host-side encrypted git commit/tag signing proxy over `GSHELL_ENC_V1`.
//!
//! Accepts `ChannelPurpose::GitSign` connections from `gshell-guest`, verifies
//! every payload is a well-formed git commit or annotated tag object (never an
//! arbitrary signing oracle), enforces host-configured format (`openpgp` or `ssh`),
//! rate-limits and audit-logs every request without PII, and invokes `gpg` or
//! `ssh-keygen` strictly on the host so zero private keys or agent sockets enter
//! the sandbox.

use crate::peer_cred::{ensure_user_scoped_dir, verify_uds_peer_same_user};
use crate::proxy::AuditEvent;
use crate::secure_channel::{ChannelPurpose, SecureReader, SecureWriter, server_handshake};
use crate::telemetry::unix_time_secs;
use std::collections::VecDeque;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Maximum git commit/tag payload accepted by the signing proxy (256 KiB).
pub const MAX_GIT_SIGN_PAYLOAD_BYTES: usize = 256 * 1024;
/// Maximum wire length of the `GIT-SIGN-V1 <format> <len>\n` request header.
pub const MAX_GIT_SIGN_HEADER_LINE_BYTES: usize = 128;
/// Default maximum concurrent signing subprocesses per sandbox.
pub const DEFAULT_MAX_CONCURRENT: usize = 2;
/// Maximum signing requests permitted per sandbox within [`RATE_LIMIT_WINDOW_SECS`].
pub const RATE_LIMIT_MAX_PER_WINDOW: usize = 20;
/// Sliding window duration in seconds for per-sandbox signing rate limiting.
pub const RATE_LIMIT_WINDOW_SECS: u64 = 60;
/// Maximum wall-clock timeout in seconds for a host `gpg` or `ssh-keygen` invocation.
pub const SIGN_CMD_TIMEOUT_SECS: u64 = 30;
const MAX_SIGN_OUTPUT_BYTES: usize = 256 * 1024;

/// Curated host environment variables forwarded to `gpg` and `ssh-keygen`.
const ALLOWED_SIGNER_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "GNUPGHOME",
    "GPG_TTY",
    "SSH_AUTH_SOCK",
    "SSH_ASKPASS",
    "SSH_ASKPASS_REQUIRE",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
];

/// Supported host git signing formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitSignFormat {
    /// OpenPGP signing via `gpg --status-fd=2 -bsa`.
    OpenPgp,
    /// SSH signing via `ssh-keygen -Y sign -n git`.
    Ssh,
}

impl GitSignFormat {
    /// Returns the canonical lowercase wire identifier (`"openpgp"` or `"ssh"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenPgp => "openpgp",
            Self::Ssh => "ssh",
        }
    }

    /// Parses a signing format string (`"openpgp"`/`"gpg"` or `"ssh"`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "openpgp" | "gpg" => Ok(Self::OpenPgp),
            "ssh" => Ok(Self::Ssh),
            other => Err(format!(
                "unsupported git signing format '{other}' (expected openpgp or ssh)"
            )),
        }
    }
}

/// Verified non-PII summary of a parsed git object approved for signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatedGitObject {
    /// Git commit object containing an 8-character prefix of its tree OID.
    Commit {
        /// First 8 lowercase hex characters of the commit's tree OID.
        tree_oid_prefix: String,
    },
    /// Annotated git tag object containing an 8-character prefix of its target OID.
    Tag {
        /// First 8 lowercase hex characters of the tagged object OID.
        object_oid_prefix: String,
    },
}

/// Host signing configuration discovered strictly from global git config and env overrides.
#[derive(Debug, Clone)]
pub struct HostGitSignConfig {
    /// Active signing format (`openpgp` by default).
    pub format: GitSignFormat,
    /// Configured `user.signingkey` value (or `GSHELL_GIT_SIGN_KEY`).
    pub signing_key: Option<String>,
    /// Resolved host `gpg` executable path, if found.
    pub gpg_bin: Option<PathBuf>,
    /// Resolved host `ssh-keygen` executable path, if found.
    pub ssh_keygen_bin: Option<PathBuf>,
}

/// Non-secret host signing readiness summary reported by `gshell doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostGitSignStatus {
    /// Active signing format name (`"openpgp"` or `"ssh"`).
    pub format: String,
    /// Whether `user.signingkey` is configured globally on the host.
    pub signing_key_configured: bool,
    /// Whether the signer binary (`gpg` or `ssh-keygen`) is present.
    pub binary_available: bool,
    /// Whether host-side signing is ready to serve requests.
    pub ready: bool,
}

/// Configuration for a per-sandbox host git-sign proxy listener.
#[derive(Debug, Clone)]
pub struct GitSignBridgeConfig {
    /// Sandbox identifier owning this listener.
    pub sandbox_id: String,
    /// Per-sandbox 256-bit hex HMAC secret shared with `gshell-guest`.
    pub hmac_secret: String,
    /// Maximum concurrent signing calls (`0` defaults to [`DEFAULT_MAX_CONCURRENT`]).
    pub max_concurrent: usize,
}

/// Lifecycle handle for a running host-side git-sign proxy listener.
///
/// Signals the accept thread to stop, terminates active signer subprocesses,
/// joins the listener thread, and removes any UDS file on shutdown or drop.
pub struct GitSignHandle {
    uds_path: Option<PathBuf>,
    tcp_addr: Option<SocketAddr>,
    stop: Arc<AtomicBool>,
    active_children: Arc<Mutex<Vec<u32>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl GitSignHandle {
    /// Returns the bound UDS path when started via [`start_uds_git_sign_bridge`].
    pub fn uds_path(&self) -> Option<&Path> {
        self.uds_path.as_deref()
    }

    /// Returns the bound loopback TCP address when started via [`start_tcp_git_sign_bridge`].
    pub fn local_tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp_addr
    }

    /// Stops accepting connections, terminates tracked signer children, and cleans up sockets.
    pub fn shutdown(&self) {
        let already_stopped = self.stop.swap(true, Ordering::SeqCst);
        if !already_stopped {
            if let Some(addr) = self.tcp_addr {
                let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
            }
            if let Some(ref uds) = self.uds_path {
                let _ = UnixStream::connect(uds);
            }
            if let Ok(pids) = self.active_children.lock() {
                for &pid in pids.iter() {
                    if pid > 0 {
                        #[allow(unsafe_code)]
                        // Sends SIGTERM to tracked signer child PIDs on shutdown.
                        unsafe {
                            let _ = libc::kill(pid as libc::pid_t, libc::SIGTERM);
                        }
                    }
                }
            }
        }
        if let Ok(mut guard) = self.thread.lock()
            && let Some(handle) = guard.take()
        {
            let _ = handle.join();
        }
        if let Some(ref uds) = self.uds_path {
            let _ = fs::remove_file(uds);
        }
    }
}

impl Drop for GitSignHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// RAII temporary directory removed automatically when dropped.
struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Reads a single key strictly from host global git config (`--global`).
///
/// Never reads repository-local `.git/config` so untrusted repos cannot redirect
/// signing format or signing keys.
fn read_global_git_config(key: &str) -> Option<String> {
    let out = Command::new("git")
        .args(["config", "--global", "--get", key])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if val.is_empty() { None } else { Some(val) }
}

/// Resolves an executable from `PATH`.
fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_env = env::var_os("PATH")?;
    for dir in env::split_paths(&path_env) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// Resolves a binary from an explicit env override or `PATH`.
fn resolve_signer_bin(env_key: &str, default_name: &str) -> Option<PathBuf> {
    if let Some(explicit) = env::var_os(env_key).filter(|v| !v.is_empty()) {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
        return None;
    }
    find_in_path(default_name)
}

/// Discovers host git signing settings from global git config and env overrides.
///
/// Ignores repo-local `.git/config` as well as `gpg.program` / `gpg.ssh.program`
/// so sandboxed repositories can never choose arbitrary host executables.
pub fn discover_host_git_sign_config() -> HostGitSignConfig {
    let format = env::var("GSHELL_GIT_SIGN_FORMAT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| read_global_git_config("gpg.format"))
        .and_then(|s| GitSignFormat::parse(&s).ok())
        .unwrap_or(GitSignFormat::OpenPgp);
    let signing_key = env::var("GSHELL_GIT_SIGN_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| read_global_git_config("user.signingkey"));
    let gpg_bin = resolve_signer_bin("GSHELL_GIT_SIGN_GPG_BIN", "gpg");
    let ssh_keygen_bin = resolve_signer_bin("GSHELL_GIT_SIGN_SSH_KEYGEN_BIN", "ssh-keygen");
    HostGitSignConfig {
        format,
        signing_key,
        gpg_bin,
        ssh_keygen_bin,
    }
}

/// Probes host git-sign readiness without exposing key paths or key material.
pub fn probe_host_git_sign_status() -> HostGitSignStatus {
    let cfg = discover_host_git_sign_config();
    let binary_available = match cfg.format {
        GitSignFormat::OpenPgp => cfg.gpg_bin.is_some(),
        GitSignFormat::Ssh => cfg.ssh_keygen_bin.is_some(),
    };
    let signing_key_configured = cfg.signing_key.is_some();
    let ready = match cfg.format {
        GitSignFormat::OpenPgp => binary_available,
        GitSignFormat::Ssh => binary_available && signing_key_configured,
    };
    HostGitSignStatus {
        format: cfg.format.as_str().to_string(),
        signing_key_configured,
        binary_available,
        ready,
    }
}

/// Returns `true` when `s` is a valid 40-char SHA-1 or 64-char SHA-256 lowercase hex OID.
fn is_valid_git_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Returns `true` when `s` matches a git identity line (`Name <email> <unix_ts> [+-]HHMM`).
fn is_valid_git_ident(s: &str) -> bool {
    let parts: Vec<&str> = s.rsplitn(3, ' ').collect();
    if parts.len() != 3 {
        return false;
    }
    let tz = parts[0];
    let ts = parts[1];
    let who = parts[2];
    let tz_bytes = tz.as_bytes();
    let tz_ok = tz_bytes.len() == 5
        && (tz_bytes[0] == b'+' || tz_bytes[0] == b'-')
        && tz_bytes[1..].iter().all(u8::is_ascii_digit);
    let ts_ok = !ts.is_empty() && ts.bytes().all(|b| b.is_ascii_digit());
    let who_ok = match (who.find('<'), who.rfind('>')) {
        (Some(open), Some(close)) => open < close && close == who.len() - 1,
        _ => false,
    };
    tz_ok && ts_ok && who_ok
}

/// Validates that `payload` is strictly a git commit or annotated tag object.
///
/// Rejects empty, oversized, NUL-containing, malformed, pre-signed (`gpgsig`),
/// or unknown-header inputs so the host proxy can never act as an arbitrary
/// signing oracle.
pub fn validate_git_sign_payload(payload: &[u8]) -> Result<ValidatedGitObject, String> {
    if payload.is_empty() {
        return Err("invalid_git_payload: empty payload".to_string());
    }
    if payload.len() > MAX_GIT_SIGN_PAYLOAD_BYTES {
        return Err("invalid_git_payload: payload exceeds size limit".to_string());
    }
    if payload.contains(&0) {
        return Err("invalid_git_payload: NUL byte forbidden".to_string());
    }

    let Some(sep) = payload.windows(2).position(|w| w == b"\n\n") else {
        return Err("invalid_git_payload: missing commit/tag header-body separator".to_string());
    };
    let header_str = std::str::from_utf8(&payload[..sep])
        .map_err(|_| "invalid_git_payload: header is not valid UTF-8".to_string())?;
    let lines: Vec<&str> = header_str.split('\n').collect();
    let Some(first) = lines.first().copied() else {
        return Err("invalid_git_payload: empty header".to_string());
    };

    if let Some(tree_oid) = first.strip_prefix("tree ") {
        if !is_valid_git_oid(tree_oid) {
            return Err("invalid_git_payload: invalid commit tree OID".to_string());
        }
        let mut author_count = 0usize;
        let mut committer_count = 0usize;
        let mut in_mergetag = false;
        for line in &lines[1..] {
            if line.starts_with(' ') {
                if in_mergetag {
                    continue;
                }
                return Err("invalid_git_payload: unexpected header continuation".to_string());
            }
            in_mergetag = false;
            if let Some(parent_oid) = line.strip_prefix("parent ") {
                if !is_valid_git_oid(parent_oid) {
                    return Err("invalid_git_payload: invalid commit parent OID".to_string());
                }
            } else if let Some(ident) = line.strip_prefix("author ") {
                if !is_valid_git_ident(ident) {
                    return Err("invalid_git_payload: invalid commit author".to_string());
                }
                author_count += 1;
            } else if let Some(ident) = line.strip_prefix("committer ") {
                if !is_valid_git_ident(ident) {
                    return Err("invalid_git_payload: invalid commit committer".to_string());
                }
                committer_count += 1;
            } else if let Some(enc) = line.strip_prefix("encoding ") {
                if enc.trim().is_empty() || enc.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return Err("invalid_git_payload: invalid commit encoding".to_string());
                }
            } else if line.starts_with("mergetag ") {
                in_mergetag = true;
            } else if line.starts_with("gpgsig ") || line.starts_with("gpgsig-sha256 ") {
                return Err("invalid_git_payload: pre-signed gpgsig header forbidden".to_string());
            } else {
                return Err("invalid_git_payload: unknown commit header".to_string());
            }
        }
        if author_count != 1 || committer_count != 1 {
            return Err(
                "invalid_git_payload: commit must contain exactly one author and one committer"
                    .to_string(),
            );
        }
        return Ok(ValidatedGitObject::Commit {
            tree_oid_prefix: tree_oid[..8].to_string(),
        });
    }

    if let Some(object_oid) = first.strip_prefix("object ") {
        if lines.len() != 4 {
            return Err("invalid_git_payload: tag header must have exactly 4 lines".to_string());
        }
        if !is_valid_git_oid(object_oid) {
            return Err("invalid_git_payload: invalid tag object OID".to_string());
        }
        let obj_type = lines[1]
            .strip_prefix("type ")
            .ok_or_else(|| "invalid_git_payload: tag missing type header".to_string())?;
        if !matches!(obj_type, "commit" | "tree" | "blob" | "tag") {
            return Err("invalid_git_payload: invalid tag object type".to_string());
        }
        let tag_name = lines[2]
            .strip_prefix("tag ")
            .ok_or_else(|| "invalid_git_payload: tag missing tag header".to_string())?;
        if tag_name.is_empty() || tag_name.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err("invalid_git_payload: invalid tag name".to_string());
        }
        let tagger = lines[3]
            .strip_prefix("tagger ")
            .ok_or_else(|| "invalid_git_payload: tag missing tagger header".to_string())?;
        if !is_valid_git_ident(tagger) {
            return Err("invalid_git_payload: invalid tagger identity".to_string());
        }
        return Ok(ValidatedGitObject::Tag {
            object_oid_prefix: object_oid[..8].to_string(),
        });
    }

    Err("invalid_git_payload: payload is neither a git commit nor tag object".to_string())
}

/// Expands a leading `~/` prefix using host `$HOME`.
fn expand_home_path(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty())
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

/// Sanitizes error strings for wire replies (single line, no control chars, bounded).
fn sanitize_reason(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c == '\r' || c == '\n' || c.is_control() {
                ' '
            } else {
                c
            }
        })
        .take(120)
        .collect();
    cleaned.trim().to_string()
}

/// Checks sliding-window rate limit, returning `false` when exceeded.
fn allow_rate_limit(timestamps: &Mutex<VecDeque<Instant>>) -> bool {
    let now = Instant::now();
    let window = Duration::from_secs(RATE_LIMIT_WINDOW_SECS);
    let Ok(mut q) = timestamps.lock() else {
        return false;
    };
    while let Some(&front) = q.front() {
        if now.duration_since(front) >= window {
            q.pop_front();
        } else {
            break;
        }
    }
    if q.len() >= RATE_LIMIT_MAX_PER_WINDOW {
        return false;
    }
    q.push_back(now);
    true
}

/// Tracks a spawned child PID in `active_children` and removes it on drop.
struct ChildPidGuard {
    pid: u32,
    registry: Arc<Mutex<Vec<u32>>>,
}

impl ChildPidGuard {
    fn new(pid: u32, registry: Arc<Mutex<Vec<u32>>>) -> Self {
        if let Ok(mut list) = registry.lock() {
            list.push(pid);
        }
        Self { pid, registry }
    }
}

impl Drop for ChildPidGuard {
    fn drop(&mut self) {
        if let Ok(mut list) = self.registry.lock() {
            list.retain(|&p| p != self.pid);
        }
    }
}

/// Reads all bytes from `stream` up to `limit` on a background thread.
fn read_bounded_pipe<R: Read + Send + 'static>(mut stream: R, limit: usize) -> JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let keep = limit.saturating_sub(out.len()).min(n);
                    if keep > 0 {
                        out.extend_from_slice(&buf[..keep]);
                    }
                }
                Err(_) => break,
            }
        }
        out
    })
}

/// Builds a `Command` with a cleared environment populated only from `ALLOWED_SIGNER_ENV_KEYS`.
fn build_signer_command(bin: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env_clear();
    for key in ALLOWED_SIGNER_ENV_KEYS {
        if let Some(val) = env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd
}

/// Waits for `child` up to `SIGN_CMD_TIMEOUT_SECS`, killing it on timeout.
fn wait_child_with_timeout(
    child: &mut std::process::Child,
    active_children: Arc<Mutex<Vec<u32>>>,
) -> Result<std::process::ExitStatus, String> {
    let _guard = ChildPidGuard::new(child.id(), active_children);
    let deadline = Instant::now() + Duration::from_secs(SIGN_CMD_TIMEOUT_SECS);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("signer_timeout".to_string());
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(err) => return Err(format!("signer_wait_failed: {err}")),
        }
    }
}

/// Signs `payload` on the host using OpenPGP (`gpg --status-fd=2 -bsa`).
fn sign_openpgp_on_host(
    cfg: &HostGitSignConfig,
    payload: &[u8],
    active_children: Arc<Mutex<Vec<u32>>>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let gpg_bin = cfg
        .gpg_bin
        .as_deref()
        .ok_or_else(|| "host_gpg_missing".to_string())?;
    let mut cmd = build_signer_command(gpg_bin);
    cmd.args(["--status-fd=2", "-bsa"]);
    if let Some(ref key) = cfg.signing_key {
        cmd.arg("-u").arg(key);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("gpg_spawn_failed: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let data = payload.to_vec();
        thread::spawn(move || {
            let _ = stdin.write_all(&data);
            let _ = stdin.flush();
        });
    }
    let stdout_t = child
        .stdout
        .take()
        .map(|s| read_bounded_pipe(s, MAX_SIGN_OUTPUT_BYTES));
    let stderr_t = child.stderr.take().map(|s| read_bounded_pipe(s, 64 * 1024));

    let status = wait_child_with_timeout(&mut child, active_children)?;
    let sig = stdout_t.and_then(|t| t.join().ok()).unwrap_or_default();
    let stderr_raw = stderr_t.and_then(|t| t.join().ok()).unwrap_or_default();
    if !status.success() {
        return Err("gpg_sign_failed".to_string());
    }
    let sig_str = String::from_utf8_lossy(&sig);
    if !sig_str.contains("-----BEGIN PGP SIGNATURE-----") {
        return Err("gpg_missing_signature".to_string());
    }
    let stderr_str = String::from_utf8_lossy(&stderr_raw);
    let mut filtered = String::new();
    let mut saw_sig_created = false;
    for line in stderr_str.lines() {
        if line.starts_with("[GNUPG:] ") {
            if line.starts_with("[GNUPG:] SIG_CREATED ") {
                saw_sig_created = true;
            }
            filtered.push_str(line);
            filtered.push('\n');
        }
    }
    if !saw_sig_created {
        return Err("gpg_missing_sig_created".to_string());
    }
    Ok((sig, filtered.into_bytes()))
}

/// Signs `payload` on the host using SSH (`ssh-keygen -Y sign -n git -f <key> <file>`).
fn sign_ssh_on_host(
    cfg: &HostGitSignConfig,
    payload: &[u8],
    active_children: Arc<Mutex<Vec<u32>>>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let ssh_bin = cfg
        .ssh_keygen_bin
        .as_deref()
        .ok_or_else(|| "host_ssh_keygen_missing".to_string())?;
    let raw_key = cfg
        .signing_key
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "host_ssh_signing_key_missing".to_string())?;

    let tmp_dir = env::temp_dir().join(format!(
        "gshell-gitsign-{}-{}",
        std::process::id(),
        crate::crypto::generate_capability_token().map_err(|e| format!("rng_failed: {e}"))?
    ));
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("tmpdir_failed: {e}"))?;
    fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("tmpdir_chmod_failed: {e}"))?;
    let _guard = TempDirGuard(tmp_dir.clone());

    let payload_path = tmp_dir.join("payload");
    fs::write(&payload_path, payload).map_err(|e| format!("payload_write_failed: {e}"))?;
    fs::set_permissions(&payload_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("payload_chmod_failed: {e}"))?;

    let key_path = if let Some(lit) = raw_key.strip_prefix("key::") {
        let lit_path = tmp_dir.join("signing.pub");
        let mut content = lit.to_string();
        if !content.ends_with('\n') {
            content.push('\n');
        }
        fs::write(&lit_path, content.as_bytes()).map_err(|e| format!("key_write_failed: {e}"))?;
        fs::set_permissions(&lit_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("key_chmod_failed: {e}"))?;
        lit_path
    } else {
        expand_home_path(raw_key)
    };

    let mut cmd = build_signer_command(ssh_bin);
    cmd.args(["-Y", "sign", "-n", "git", "-f"])
        .arg(&key_path)
        .arg(&payload_path);
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("ssh_keygen_spawn_failed: {e}"))?;

    let status = wait_child_with_timeout(&mut child, active_children)?;
    if !status.success() {
        return Err("ssh_keygen_sign_failed".to_string());
    }
    let sig_path = tmp_dir.join("payload.sig");
    let sig = fs::read(&sig_path).map_err(|_| "ssh_missing_signature".to_string())?;
    if !String::from_utf8_lossy(&sig).contains("-----BEGIN SSH SIGNATURE-----") {
        return Err("ssh_invalid_signature".to_string());
    }
    Ok((sig, Vec::new()))
}

/// Records a PII-free audit event and structured tracing log for one signing request.
fn record_git_sign_audit(
    audit_log: &Option<Arc<Mutex<Vec<AuditEvent>>>>,
    sandbox_id: &str,
    format: &str,
    matched_rule: Option<String>,
    allowed: bool,
    reason: &str,
) {
    if allowed {
        tracing::info!(
            sandbox_id = %sandbox_id,
            format = %format,
            rule = ?matched_rule,
            reason = %reason,
            "git-sign request allowed"
        );
    } else {
        tracing::warn!(
            sandbox_id = %sandbox_id,
            format = %format,
            rule = ?matched_rule,
            reason = %reason,
            "git-sign request denied"
        );
    }
    if let Some(log) = audit_log
        && let Ok(mut events) = log.lock()
    {
        events.push(AuditEvent {
            ts_secs: unix_time_secs(),
            sandbox_id: sandbox_id.to_string(),
            target_host: "git-sign".to_string(),
            target_port: 0,
            sni: None,
            resolved_ip: None,
            binary_path: Some(format.to_string()),
            allowed,
            matched_rule,
            reason: reason.to_string(),
        });
    }
}

/// Reads a newline-terminated header line bounded to `max_bytes`.
fn read_header_line<R: Read>(reader: &mut R, max_bytes: usize) -> Result<String, String> {
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(1) => {
                if byte[0] == b'\n' {
                    break;
                }
                if buf.len() >= max_bytes {
                    return Err("header_too_large".to_string());
                }
                buf.push(byte[0]);
            }
            Ok(_) => unreachable!(),
            Err(err) => return Err(format!("read_error: {err}")),
        }
    }
    String::from_utf8(buf).map_err(|_| "invalid_header_utf8".to_string())
}

/// Shared state passed to per-connection git-sign worker threads.
struct SharedGitSignState {
    sandbox_id: String,
    hmac_secret: String,
    max_concurrent: usize,
    active_count: AtomicUsize,
    active_children: Arc<Mutex<Vec<u32>>>,
    rate_window: Mutex<VecDeque<Instant>>,
    audit_log: Option<Arc<Mutex<Vec<AuditEvent>>>>,
}

/// Writes an `ERR <reason>\n` response and flushes the encrypted stream.
fn send_err<W: Write>(writer: &mut SecureWriter<W>, reason: &str) {
    let line = format!("ERR {}\n", sanitize_reason(reason));
    let _ = writer.write_all(line.as_bytes());
    let _ = writer.flush();
    let _ = writer.finish();
}

/// Handles a single authenticated `GSHELL_ENC_V1` (`ChannelPurpose::GitSign`) connection.
fn handle_git_sign_stream<S: Read + Write + Send + 'static>(
    raw_stream: S,
    state: Arc<SharedGitSignState>,
    try_clone_fn: impl Fn(&S) -> io::Result<S>,
) {
    let writer_raw = match try_clone_fn(&raw_stream) {
        Ok(w) => w,
        Err(_) => return,
    };
    let (mut reader, mut writer) = match server_handshake(
        raw_stream,
        writer_raw,
        &state.hmac_secret,
        ChannelPurpose::GitSign,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            record_git_sign_audit(
                &state.audit_log,
                &state.sandbox_id,
                "unknown",
                None,
                false,
                "handshake_failed",
            );
            tracing::warn!(sandbox_id = %state.sandbox_id, error = %err, "rejected git-sign handshake");
            return;
        }
    };

    let prev = state.active_count.fetch_add(1, Ordering::SeqCst);
    struct ActiveGuard<'a>(&'a AtomicUsize);
    impl Drop for ActiveGuard<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let _active_guard = ActiveGuard(&state.active_count);
    if prev >= state.max_concurrent {
        record_git_sign_audit(
            &state.audit_log,
            &state.sandbox_id,
            "unknown",
            None,
            false,
            "concurrency_limited",
        );
        send_err(&mut writer, "concurrency_limited");
        return;
    }

    if !allow_rate_limit(&state.rate_window) {
        record_git_sign_audit(
            &state.audit_log,
            &state.sandbox_id,
            "unknown",
            None,
            false,
            "rate_limited",
        );
        send_err(&mut writer, "rate_limited");
        return;
    }

    let header = match read_header_line(&mut reader, MAX_GIT_SIGN_HEADER_LINE_BYTES) {
        Ok(h) => h,
        Err(reason) => {
            record_git_sign_audit(
                &state.audit_log,
                &state.sandbox_id,
                "unknown",
                None,
                false,
                &reason,
            );
            send_err(&mut writer, &reason);
            return;
        }
    };
    let parts: Vec<&str> = header.split_whitespace().collect();
    if parts.len() != 3 || parts[0] != "GIT-SIGN-V1" {
        record_git_sign_audit(
            &state.audit_log,
            &state.sandbox_id,
            "unknown",
            None,
            false,
            "invalid_request_header",
        );
        send_err(&mut writer, "invalid_request_header");
        return;
    }
    let req_format = match GitSignFormat::parse(parts[1]) {
        Ok(f) => f,
        Err(_) => {
            record_git_sign_audit(
                &state.audit_log,
                &state.sandbox_id,
                parts[1],
                None,
                false,
                "invalid_format",
            );
            send_err(&mut writer, "invalid_format");
            return;
        }
    };
    let payload_len: usize = match parts[2].parse() {
        Ok(n) if n > 0 && n <= MAX_GIT_SIGN_PAYLOAD_BYTES => n,
        _ => {
            record_git_sign_audit(
                &state.audit_log,
                &state.sandbox_id,
                req_format.as_str(),
                None,
                false,
                "invalid_payload_length",
            );
            send_err(&mut writer, "invalid_payload_length");
            return;
        }
    };

    let mut payload = vec![0u8; payload_len];
    if reader.read_exact(&mut payload).is_err() {
        record_git_sign_audit(
            &state.audit_log,
            &state.sandbox_id,
            req_format.as_str(),
            None,
            false,
            "truncated_payload",
        );
        send_err(&mut writer, "truncated_payload");
        return;
    }

    let validated = match validate_git_sign_payload(&payload) {
        Ok(v) => v,
        Err(reason) => {
            record_git_sign_audit(
                &state.audit_log,
                &state.sandbox_id,
                req_format.as_str(),
                None,
                false,
                &reason,
            );
            send_err(&mut writer, &reason);
            return;
        }
    };
    let matched_rule = match &validated {
        ValidatedGitObject::Commit { .. } => "git-sign:commit".to_string(),
        ValidatedGitObject::Tag { .. } => "git-sign:tag".to_string(),
    };

    let host_cfg = discover_host_git_sign_config();
    if req_format != host_cfg.format {
        record_git_sign_audit(
            &state.audit_log,
            &state.sandbox_id,
            req_format.as_str(),
            Some(matched_rule),
            false,
            "format_mismatch",
        );
        send_err(&mut writer, "format_mismatch");
        return;
    }

    let sign_res = match req_format {
        GitSignFormat::OpenPgp => {
            sign_openpgp_on_host(&host_cfg, &payload, Arc::clone(&state.active_children))
        }
        GitSignFormat::Ssh => {
            sign_ssh_on_host(&host_cfg, &payload, Arc::clone(&state.active_children))
        }
    };

    let (sig_bytes, status_bytes) = match sign_res {
        Ok(pair) => pair,
        Err(reason) => {
            record_git_sign_audit(
                &state.audit_log,
                &state.sandbox_id,
                req_format.as_str(),
                Some(matched_rule),
                false,
                &reason,
            );
            send_err(&mut writer, &reason);
            return;
        }
    };

    record_git_sign_audit(
        &state.audit_log,
        &state.sandbox_id,
        req_format.as_str(),
        Some(matched_rule),
        true,
        "allowed",
    );

    let ok_hdr = format!("OK {} {}\n", sig_bytes.len(), status_bytes.len());
    let _ = writer.write_all(ok_hdr.as_bytes());
    let _ = writer.write_all(&sig_bytes);
    let _ = writer.write_all(&status_bytes);
    let _ = writer.flush();
    let _ = writer.finish();
    let _ = &mut (reader as SecureReader<S>);
    let _ = Shutdown::Both;
}

/// Starts a per-sandbox `0600` Unix domain socket git-sign bridge in a `0700` dir.
pub fn start_uds_git_sign_bridge(
    uds_path: &Path,
    cfg: GitSignBridgeConfig,
    shared_audit: Option<Arc<Mutex<Vec<AuditEvent>>>>,
) -> Result<GitSignHandle, String> {
    if cfg.hmac_secret.is_empty() {
        return Err("hmac_secret must not be empty".to_string());
    }
    if let Some(parent) = uds_path.parent() {
        ensure_user_scoped_dir(parent)?;
    }
    if uds_path.exists() {
        fs::remove_file(uds_path).map_err(|e| {
            format!(
                "failed to remove stale git-sign UDS {}: {e}",
                uds_path.display()
            )
        })?;
    }
    let listener = UnixListener::bind(uds_path)
        .map_err(|e| format!("failed to bind git-sign UDS {}: {e}", uds_path.display()))?;
    fs::set_permissions(uds_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        format!(
            "failed to chmod 0600 on git-sign UDS {}: {e}",
            uds_path.display()
        )
    })?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_loop = Arc::clone(&stop);
    let active_children = Arc::new(Mutex::new(Vec::new()));
    let state = Arc::new(SharedGitSignState {
        sandbox_id: cfg.sandbox_id,
        hmac_secret: cfg.hmac_secret,
        max_concurrent: if cfg.max_concurrent == 0 {
            DEFAULT_MAX_CONCURRENT
        } else {
            cfg.max_concurrent
        },
        active_count: AtomicUsize::new(0),
        active_children: Arc::clone(&active_children),
        rate_window: Mutex::new(VecDeque::new()),
        audit_log: shared_audit,
    });
    let path_owned = uds_path.to_path_buf();

    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_loop.load(Ordering::SeqCst) {
                break;
            }
            match incoming {
                Ok(stream) => {
                    if let Err(err) = verify_uds_peer_same_user(&stream) {
                        tracing::warn!(sandbox_id = %state.sandbox_id, error = %err, "rejected git-sign UDS peer UID mismatch");
                        continue;
                    }
                    let st = Arc::clone(&state);
                    thread::spawn(move || {
                        handle_git_sign_stream(stream, st, UnixStream::try_clone);
                    });
                }
                Err(err) => {
                    if !stop_loop.load(Ordering::SeqCst) {
                        tracing::warn!(error = %err, "git-sign UDS accept error");
                    }
                }
            }
        }
    });

    Ok(GitSignHandle {
        uds_path: Some(path_owned),
        tcp_addr: None,
        stop,
        active_children,
        thread: Mutex::new(Some(handle)),
    })
}

/// Starts a per-sandbox loopback TCP git-sign bridge (used on macOS `sentrydarwin`).
pub fn start_tcp_git_sign_bridge(
    bind_addr: SocketAddr,
    cfg: GitSignBridgeConfig,
    shared_audit: Option<Arc<Mutex<Vec<AuditEvent>>>>,
) -> Result<GitSignHandle, String> {
    if cfg.hmac_secret.is_empty() {
        return Err("hmac_secret must not be empty".to_string());
    }
    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("failed to bind git-sign TCP {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read git-sign local TCP addr: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_loop = Arc::clone(&stop);
    let active_children = Arc::new(Mutex::new(Vec::new()));
    let state = Arc::new(SharedGitSignState {
        sandbox_id: cfg.sandbox_id,
        hmac_secret: cfg.hmac_secret,
        max_concurrent: if cfg.max_concurrent == 0 {
            DEFAULT_MAX_CONCURRENT
        } else {
            cfg.max_concurrent
        },
        active_count: AtomicUsize::new(0),
        active_children: Arc::clone(&active_children),
        rate_window: Mutex::new(VecDeque::new()),
        audit_log: shared_audit,
    });

    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_loop.load(Ordering::SeqCst) {
                break;
            }
            match incoming {
                Ok(stream) => {
                    let st = Arc::clone(&state);
                    thread::spawn(move || {
                        handle_git_sign_stream(stream, st, TcpStream::try_clone);
                    });
                }
                Err(err) => {
                    if !stop_loop.load(Ordering::SeqCst) {
                        tracing::warn!(error = %err, "git-sign TCP accept error");
                    }
                }
            }
        }
    });

    Ok(GitSignHandle {
        uds_path: None,
        tcp_addr: Some(local_addr),
        stop,
        active_children,
        thread: Mutex::new(Some(handle)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_capability_token;
    use crate::secure_channel::client_handshake;

    fn sample_commit(oid: &str, with_parent: bool) -> Vec<u8> {
        let mut s = format!("tree {oid}\n");
        if with_parent {
            s.push_str(&format!("parent {oid}\n"));
        }
        s.push_str("encoding UTF-8\n");
        s.push_str("author Ada Lovelace <ada@example.org> 1700000000 +0000\n");
        s.push_str("committer Ada Lovelace <ada@example.org> 1700000000 +0000\n\n");
        s.push_str("feat: add signing proxy\n");
        s.into_bytes()
    }

    #[test]
    fn test_validate_git_sign_payload_commit_tag_and_rejections() {
        let sha1 = "0123456789abcdef0123456789abcdef01234567";
        let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        assert_eq!(
            validate_git_sign_payload(&sample_commit(sha1, false)).expect("sha1 root commit"),
            ValidatedGitObject::Commit {
                tree_oid_prefix: "01234567".to_string()
            }
        );
        assert_eq!(
            validate_git_sign_payload(&sample_commit(sha256, true)).expect("sha256 commit"),
            ValidatedGitObject::Commit {
                tree_oid_prefix: "01234567".to_string()
            }
        );

        let tag = format!(
            "object {sha1}\ntype commit\ntag v1.2.3\ntagger Ada <ada@example.org> 1700000000 -0500\n\nrelease v1.2.3\n"
        );
        assert_eq!(
            validate_git_sign_payload(tag.as_bytes()).expect("valid tag"),
            ValidatedGitObject::Tag {
                object_oid_prefix: "01234567".to_string()
            }
        );

        // Reject non-git, malformed, NUL, oversized, embedded gpgsig, and unknown headers.
        assert!(validate_git_sign_payload(b"").is_err());
        assert!(validate_git_sign_payload(b"arbitrary text\n\nnot a commit\n").is_err());
        assert!(validate_git_sign_payload(b"POST /admin HTTP/1.1\n\nbody").is_err());
        assert!(
            validate_git_sign_payload(
                b"tree not-an-oid\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nhi"
            )
            .is_err()
        );
        assert!(
            validate_git_sign_payload(
                b"tree 0123456789abcdef0123456789abcdef01234567\nauthor A <a@b> 1 +0000"
            )
            .is_err()
        );
        let with_nul = b"tree 0123456789abcdef0123456789abcdef01234567\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nhi\0";
        assert!(validate_git_sign_payload(with_nul).is_err());
        let with_gpgsig = format!(
            "tree {sha1}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\ngpgsig fake\n\nhi\n"
        );
        assert!(validate_git_sign_payload(with_gpgsig.as_bytes()).is_err());
        let with_unknown = format!(
            "tree {sha1}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\nx-evil yes\n\nhi\n"
        );
        assert!(validate_git_sign_payload(with_unknown.as_bytes()).is_err());
        let missing_committer = format!("tree {sha1}\nauthor A <a@b> 1 +0000\n\nhi\n");
        assert!(validate_git_sign_payload(missing_committer.as_bytes()).is_err());
        let mut oversized = sample_commit(sha1, false);
        oversized.resize(MAX_GIT_SIGN_PAYLOAD_BYTES + 1, b'a');
        assert!(validate_git_sign_payload(&oversized).is_err());
    }

    #[test]
    fn test_uds_git_sign_bridge_openpgp_ssh_rejections_and_audit() {
        use std::sync::OnceLock;
        static TEST_ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        let _lock = TEST_ENV_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let tok = generate_capability_token().expect("rand");
        let base = env::temp_dir().join(format!("gs-sign-{}", &tok[..12]));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("mkdir");
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).expect("chmod");

        let fake_gpg = base.join("fake-gpg");
        fs::write(
            &fake_gpg,
            "#!/bin/sh\ncat >/dev/null\nprintf '[GNUPG:] SIG_CREATED D 1 8 00 1700000000 0000000000000000\\n' >&2\nprintf -- '-----BEGIN PGP SIGNATURE-----\\n\\nMOCKPGP\\n-----END PGP SIGNATURE-----\\n'\n",
        )
        .expect("write fake gpg");
        fs::set_permissions(&fake_gpg, fs::Permissions::from_mode(0o755)).expect("chmod gpg");

        let fake_ssh = base.join("fake-ssh-keygen");
        fs::write(
            &fake_ssh,
            "#!/bin/sh\nfor last; do :; done\nprintf -- '-----BEGIN SSH SIGNATURE-----\\nMOCKSSH\\n-----END SSH SIGNATURE-----\\n' > \"${last}.sig\"\n",
        )
        .expect("write fake ssh");
        fs::set_permissions(&fake_ssh, fs::Permissions::from_mode(0o755)).expect("chmod ssh");

        let secret = generate_capability_token().expect("secret");
        let uds = base.join("git-sign.sock");
        let audit = Arc::new(Mutex::new(Vec::new()));
        let handle = start_uds_git_sign_bridge(
            &uds,
            GitSignBridgeConfig {
                sandbox_id: "gs-testsign".to_string(),
                hmac_secret: secret.clone(),
                max_concurrent: 2,
            },
            Some(Arc::clone(&audit)),
        )
        .expect("start git-sign bridge");

        let send_req = |psk: &str, format: &str, payload: &[u8]| -> (String, Vec<u8>, Vec<u8>) {
            let s = UnixStream::connect(&uds).expect("connect uds");
            let sw = s.try_clone().expect("clone uds");
            let (mut rd, mut wr) =
                client_handshake(s, sw, psk, ChannelPurpose::GitSign).expect("handshake");
            let hdr = format!("GIT-SIGN-V1 {format} {}\n", payload.len());
            wr.write_all(hdr.as_bytes()).expect("write hdr");
            wr.write_all(payload).expect("write payload");
            wr.flush().expect("flush");
            wr.finish().expect("finish");
            let line = read_header_line(&mut rd, 256).expect("read resp");
            if let Some(rest) = line.strip_prefix("OK ") {
                let mut parts = rest.split_whitespace();
                let slen: usize = parts.next().expect("slen").parse().expect("parse slen");
                let stlen: usize = parts.next().expect("stlen").parse().expect("parse stlen");
                let mut sig = vec![0u8; slen];
                rd.read_exact(&mut sig).expect("read sig");
                let mut st = vec![0u8; stlen];
                rd.read_exact(&mut st).expect("read status");
                (line, sig, st)
            } else {
                (line, Vec::new(), Vec::new())
            }
        };

        let commit = sample_commit("0123456789abcdef0123456789abcdef01234567", false);

        // (a) OpenPGP commit signing succeeds.
        #[allow(unsafe_code)] // Test-scoped env var setup in Rust 2024.
        unsafe {
            env::set_var("GSHELL_GIT_SIGN_FORMAT", "openpgp");
            env::set_var("GSHELL_GIT_SIGN_GPG_BIN", &fake_gpg);
            env::set_var("GSHELL_GIT_SIGN_SSH_KEYGEN_BIN", &fake_ssh);
            env::remove_var("GSHELL_GIT_SIGN_KEY");
        }
        let (line, sig, st) = send_req(&secret, "openpgp", &commit);
        assert!(line.starts_with("OK "), "unexpected line: {line}");
        assert!(String::from_utf8_lossy(&sig).contains("MOCKPGP"));
        assert!(String::from_utf8_lossy(&st).contains("[GNUPG:] SIG_CREATED "));

        // (b) Format mismatch fails closed.
        let (mismatch_line, _, _) = send_req(&secret, "ssh", &commit);
        assert_eq!(mismatch_line, "ERR format_mismatch");

        // (c) SSH commit signing succeeds with key:: literal.
        #[allow(unsafe_code)] // Test-scoped env var setup in Rust 2024.
        unsafe {
            env::set_var("GSHELL_GIT_SIGN_FORMAT", "ssh");
            env::set_var(
                "GSHELL_GIT_SIGN_KEY",
                "key::ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataOnly",
            );
        }
        let (ssh_line, ssh_sig, _) = send_req(&secret, "ssh", &commit);
        assert!(
            ssh_line.starts_with("OK "),
            "unexpected ssh line: {ssh_line}"
        );
        assert!(String::from_utf8_lossy(&ssh_sig).contains("MOCKSSH"));

        // (d) Forged non-git payload rejected.
        let (bad_line, _, _) = send_req(&secret, "ssh", b"not a git commit object");
        assert!(
            bad_line.starts_with("ERR invalid_git_payload"),
            "{bad_line}"
        );

        // (e) Wrong PSK rejected loudly.
        let bad_s = UnixStream::connect(&uds).expect("connect bad");
        let bad_sw = bad_s.try_clone().expect("clone bad");
        assert!(client_handshake(bad_s, bad_sw, "wrong-secret", ChannelPurpose::GitSign).is_err());

        // (f) Plaintext rejected without OK.
        let mut plain = UnixStream::connect(&uds).expect("connect plain");
        let _ = plain.write_all(b"GIT-SIGN-V1 openpgp 5\nhello");
        let mut plain_resp = Vec::new();
        let _ = plain.read_to_end(&mut plain_resp);
        assert!(!String::from_utf8_lossy(&plain_resp).contains("OK "));

        #[allow(unsafe_code)] // Restore test-scoped env vars in Rust 2024.
        unsafe {
            env::remove_var("GSHELL_GIT_SIGN_FORMAT");
            env::remove_var("GSHELL_GIT_SIGN_KEY");
            env::remove_var("GSHELL_GIT_SIGN_GPG_BIN");
            env::remove_var("GSHELL_GIT_SIGN_SSH_KEYGEN_BIN");
        }

        // Verify audit log captured allowed + denied events with zero email/PII leaked.
        let events = audit.lock().expect("audit lock");
        let allowed_count = events.iter().filter(|e| e.allowed).count();
        let denied_count = events.iter().filter(|e| !e.allowed).count();
        assert_eq!(allowed_count, 2, "events: {events:?}");
        assert!(denied_count >= 3, "events: {events:?}");
        let dumped = format!("{events:?}");
        assert!(
            !dumped.contains("ada@example.org"),
            "PII leaked in audit: {dumped}"
        );
        drop(events);

        handle.shutdown();
        let _ = fs::remove_dir_all(&base);
    }
}
