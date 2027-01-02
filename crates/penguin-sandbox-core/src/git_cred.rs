//! Host-side encrypted HTTPS git credential proxy over `GSHELL_ENC_V1`.
//!
//! Accepts `ChannelPurpose::GitCred` connections from `gshell-guest`, enforces
//! HTTPS-only `get` requests against `git_credentials` policy host patterns,
//! resolves fresh tokens on demand from the host keychain, `0600` OAuth token
//! files, `gh auth token`, or optional host `git credential fill`, rate-limits
//! and audit-logs every lookup without exposing secret values, and keeps
//! `GH_TOKEN`/`GITHUB_TOKEN` out of guest environments.

use crate::peer_cred::{ensure_user_scoped_dir, read_secret_file_0600, verify_uds_peer_same_user};
use crate::policy::GitCredentialPolicy;
use crate::proxy::AuditEvent;
use crate::secure_channel::{ChannelPurpose, server_handshake};
use crate::telemetry::unix_time_secs;
use crate::vault::{CredentialVault, SecretString, VaultConfig};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Maximum JSON request line length accepted by the git credential proxy.
pub const MAX_GIT_CRED_REQ_BYTES: usize = 4096;
/// Default maximum concurrent credential lookups per sandbox.
pub const DEFAULT_MAX_CONCURRENT: usize = 4;
/// Maximum credential lookup requests permitted per sandbox per window.
pub const RATE_LIMIT_MAX_PER_WINDOW: usize = 30;
/// Sliding window duration in seconds for per-sandbox rate limiting.
pub const RATE_LIMIT_WINDOW_SECS: u64 = 60;
/// Maximum wall-clock timeout in seconds for host `gh` or `git credential fill` subprocesses.
pub const HOST_CMD_TIMEOUT_SECS: u64 = 10;

const MAX_AUDIT_EVENTS: usize = 4096;
const MAX_CMD_OUTPUT_BYTES: usize = 16 * 1024;
const OAUTH_EXPIRY_SKEW_SECS: f64 = 30.0;

/// Curated host environment keys passed to host `gh` and `git credential fill` helpers.
const ALLOWED_GIT_CRED_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "GH_CONFIG_DIR",
    "GSHELL_CONFIG_DIR",
    "GSHELL_KEYCHAIN_SERVICE",
    "GSHELL_KEYS_FILE",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
];

/// Host-resolved HTTPS git credential with redacted `Debug` and zeroize-on-drop password.
#[derive(Clone)]
pub struct ResolvedGitCredential {
    /// Non-secret username (e.g. `"x-access-token"` or `"oauth2"`).
    pub username: String,
    /// Secret password or token wrapper zeroized on drop.
    pub password: SecretString,
}

impl std::fmt::Debug for ResolvedGitCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedGitCredential")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Optional callback overriding default host credential resolution (for unit tests).
pub type GitCredResolverFn =
    Arc<dyn Fn(&str, &GitCredentialPolicy) -> Result<ResolvedGitCredential, String> + Send + Sync>;

/// Configuration bound to a single sandbox git credential proxy listener.
#[derive(Clone)]
pub struct GitCredConfig {
    /// Sandbox identifier recorded in audit events and tracing spans.
    pub sandbox_id: String,
    /// Per-sandbox 256-bit HMAC secret shared with `gshell-guest`.
    pub hmac_secret: String,
    /// Live-reloadable `git_credentials` policy.
    pub policy: GitCredentialPolicy,
    /// Maximum concurrent connections allowed.
    pub max_concurrent: usize,
    /// Host vault configuration used when constructing fresh per-lookup vaults.
    pub vault_cfg: VaultConfig,
    /// Optional override for `gshell` config directory (`oauth-tokens/github.json`).
    pub config_dir_override: Option<PathBuf>,
    /// Optional override for host `gh` executable path.
    pub gh_bin_override: Option<PathBuf>,
    /// Optional override for host `git` executable path.
    pub git_bin_override: Option<PathBuf>,
    /// Optional test resolver overriding live host credential lookup.
    pub resolver_override: Option<GitCredResolverFn>,
}

impl GitCredConfig {
    /// Creates a standard production config reading live host stores.
    pub fn new(sandbox_id: String, hmac_secret: String, policy: GitCredentialPolicy) -> Self {
        Self {
            sandbox_id,
            hmac_secret,
            policy,
            max_concurrent: DEFAULT_MAX_CONCURRENT,
            vault_cfg: VaultConfig::from_env(),
            config_dir_override: None,
            gh_bin_override: None,
            git_bin_override: None,
            resolver_override: None,
        }
    }
}

/// Lifecycle handle for a running host-side git credential proxy listener.
pub struct GitCredHandle {
    uds_path: Option<PathBuf>,
    tcp_addr: Option<SocketAddr>,
    stop: Arc<AtomicBool>,
    policy_slot: Arc<RwLock<GitCredentialPolicy>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl GitCredHandle {
    /// Returns the bound Unix socket path if started on UDS.
    pub fn uds_path(&self) -> Option<&Path> {
        self.uds_path.as_deref()
    }

    /// Returns the bound loopback TCP address if started on TCP.
    pub fn local_tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp_addr
    }

    /// Hot-swaps the active [`GitCredentialPolicy`] without interrupting active connections.
    pub fn update_policy(&self, next: GitCredentialPolicy) {
        let mut guard = self.policy_slot.write().unwrap_or_else(|e| e.into_inner());
        *guard = next;
    }

    /// Signals the listener thread to stop, joins it, and removes any UDS file.
    pub fn shutdown(&self) {
        if !self.stop.swap(true, Ordering::SeqCst) {
            if let Some(ref uds) = self.uds_path {
                let _ = UnixStream::connect(uds);
            }
            if let Some(addr) = self.tcp_addr {
                let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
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

impl Drop for GitCredHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn default_gshell_config_dir(vault_cfg: &VaultConfig) -> PathBuf {
    if let Some(raw) = env::var_os("GSHELL_CONFIG_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(raw);
    }
    if let Some(raw) = env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(raw).join("gshell");
    }
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".config").join("gshell");
    }
    vault_cfg
        .keys_file
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/tmp/gshell"))
}

fn is_github_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("github.com") || host.eq_ignore_ascii_case("gist.github.com")
}

fn host_env_suffix(host: &str) -> String {
    host.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                (b as char).to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn non_empty_env(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let path_env = env::var_os("PATH")?;
    for dir in env::split_paths(&path_env) {
        let cand = dir.join(name);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

fn read_github_oauth_file_token(config_dir: &Path) -> Option<String> {
    let token_path = config_dir.join("oauth-tokens").join("github.json");
    if !token_path.is_file() {
        return None;
    }
    let raw = match read_secret_file_0600(&token_path) {
        Ok(text) => text,
        Err(err) => {
            tracing::warn!(
                path = %token_path.display(),
                error = %err,
                "ignoring insecure or unreadable github OAuth token file"
            );
            return None;
        }
    };
    let doc: Value = serde_json::from_str(&raw).ok()?;
    if let Some(exp) = doc.get("expires_at").and_then(Value::as_f64) {
        let now = unix_time_secs() as f64;
        if now >= exp - OAUTH_EXPIRY_SKEW_SECS {
            return None;
        }
    }
    doc.get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn run_command_with_timeout(
    mut cmd: Command,
    stdin_payload: Option<&[u8]>,
    timeout: Duration,
) -> Result<String, String> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());
    if stdin_payload.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning host credential helper: {e}"))?;

    if let Some(payload) = stdin_payload
        && let Some(mut stdin) = child.stdin.take()
    {
        let _ = stdin.write_all(payload);
        let _ = stdin.flush();
    }

    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("host credential helper stdout unavailable".to_string());
    };
    let reader_handle = thread::spawn(move || {
        let mut out = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let keep = (MAX_CMD_OUTPUT_BYTES).saturating_sub(out.len()).min(n);
                    if keep > 0 {
                        out.extend_from_slice(&chunk[..keep]);
                    }
                    if out.len() >= MAX_CMD_OUTPUT_BYTES {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        out
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader_handle.join();
                    return Err("host credential helper timed out".to_string());
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader_handle.join();
                return Err(format!("failed waiting on host credential helper: {err}"));
            }
        }
    };

    let out_bytes = reader_handle.join().unwrap_or_default();
    if !status.success() {
        return Err(format!(
            "host credential helper exited with status {:?}",
            status.code()
        ));
    }
    String::from_utf8(out_bytes)
        .map_err(|_| "host credential helper emitted non-UTF8 output".to_string())
}

fn run_gh_auth_token(gh_bin: &Path) -> Option<String> {
    let mut cmd = Command::new(gh_bin);
    cmd.args(["auth", "token", "--hostname", "github.com"]);
    cmd.env_clear();
    for key in ALLOWED_GIT_CRED_ENV_KEYS {
        if let Some(val) = env::var_os(key) {
            cmd.env(key, val);
        }
    }
    // Explicitly omit GH_TOKEN/GITHUB_TOKEN so gh reads its live host auth store.
    let out =
        run_command_with_timeout(cmd, None, Duration::from_secs(HOST_CMD_TIMEOUT_SECS)).ok()?;
    let tok = out.trim();
    if tok.is_empty() || tok.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        None
    } else {
        Some(tok.to_string())
    }
}

fn run_host_git_credential_fill(git_bin: &Path, host: &str) -> Option<ResolvedGitCredential> {
    let mut cmd = Command::new(git_bin);
    cmd.args(["credential", "fill"]);
    cmd.env_clear();
    for key in ALLOWED_GIT_CRED_ENV_KEYS {
        if let Some(val) = env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    let req = format!("protocol=https\nhost={host}\n\n");
    let out = run_command_with_timeout(
        cmd,
        Some(req.as_bytes()),
        Duration::from_secs(HOST_CMD_TIMEOUT_SECS),
    )
    .ok()?;
    let mut username: Option<String> = None;
    let mut password: Option<String> = None;
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("username=") {
            if !v.is_empty() {
                username = Some(v.to_string());
            }
        } else if let Some(v) = line.strip_prefix("password=")
            && !v.is_empty()
        {
            password = Some(v.to_string());
        }
    }
    Some(ResolvedGitCredential {
        username: username.unwrap_or_else(|| "oauth2".to_string()),
        password: SecretString::new(password?),
    })
}

/// Resolves a fresh host HTTPS git credential for `host` with optional config dir override.
pub fn resolve_host_git_credential_with_config_dir(
    host: &str,
    policy: &GitCredentialPolicy,
    vault_cfg: &VaultConfig,
    config_dir_override: Option<&Path>,
    gh_bin_override: Option<&Path>,
    git_bin_override: Option<&Path>,
) -> Result<ResolvedGitCredential, String> {
    let fresh_vault = CredentialVault::new(vault_cfg.clone());
    let config_dir = config_dir_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_gshell_config_dir(vault_cfg));

    if is_github_host(host) {
        if let Some(tok) = non_empty_env("GSHELL_GITHUB_MCP_TOKEN") {
            return Ok(ResolvedGitCredential {
                username: "x-access-token".to_string(),
                password: SecretString::new(tok),
            });
        }
        if let Ok(Some((sec, _src))) = fresh_vault.get_secret("GITHUB_OAUTH_TOKEN")
            && !sec.is_empty()
        {
            return Ok(ResolvedGitCredential {
                username: "x-access-token".to_string(),
                password: sec,
            });
        }
        if let Some(tok) = read_github_oauth_file_token(&config_dir) {
            return Ok(ResolvedGitCredential {
                username: "x-access-token".to_string(),
                password: SecretString::new(tok),
            });
        }
        if let Some(gh_bin) = gh_bin_override
            .map(Path::to_path_buf)
            .or_else(|| find_on_path("gh"))
            && let Some(tok) = run_gh_auth_token(&gh_bin)
        {
            return Ok(ResolvedGitCredential {
                username: "x-access-token".to_string(),
                password: SecretString::new(tok),
            });
        }
        for key in ["GITHUB_TOKEN", "GH_TOKEN"] {
            if let Ok(Some((sec, _src))) = fresh_vault.get_secret(key)
                && !sec.is_empty()
            {
                return Ok(ResolvedGitCredential {
                    username: "x-access-token".to_string(),
                    password: sec,
                });
            }
        }
        for key in ["GH_TOKEN", "GITHUB_TOKEN"] {
            if let Some(tok) = non_empty_env(key) {
                return Ok(ResolvedGitCredential {
                    username: "x-access-token".to_string(),
                    password: SecretString::new(tok),
                });
            }
        }
        return Err(format!(
            "no host git credential available for '{host}'; run 'gh auth login --web' or 'gshell-mcp-bridge --login github' on the host"
        ));
    }

    let suffix = host_env_suffix(host);
    let pass_key = format!("GIT_CREDENTIAL_{suffix}");
    let user_key = format!("GIT_CREDENTIAL_USER_{suffix}");
    if let Ok(Some((sec, _src))) = fresh_vault.get_secret(&pass_key)
        && !sec.is_empty()
    {
        let username = fresh_vault
            .get_secret(&user_key)
            .ok()
            .flatten()
            .map(|(s, _)| s.expose().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "oauth2".to_string());
        return Ok(ResolvedGitCredential {
            username,
            password: sec,
        });
    }

    if policy.allow_host_git_credential_fill
        && let Some(git_bin) = git_bin_override
            .map(Path::to_path_buf)
            .or_else(|| find_on_path("git"))
        && let Some(cred) = run_host_git_credential_fill(&git_bin, host)
    {
        return Ok(cred);
    }

    Err(format!(
        "no host git credential available for '{host}'; run 'gh auth login --web' or 'gshell-mcp-bridge --login github' on the host"
    ))
}

/// Resolves a fresh host HTTPS git credential for `host` using live host stores.
pub fn resolve_host_git_credential(
    host: &str,
    policy: &GitCredentialPolicy,
    vault_cfg: &VaultConfig,
    gh_bin_override: Option<&Path>,
    git_bin_override: Option<&Path>,
) -> Result<ResolvedGitCredential, String> {
    resolve_host_git_credential_with_config_dir(
        host,
        policy,
        vault_cfg,
        None,
        gh_bin_override,
        git_bin_override,
    )
}

#[derive(Debug, Deserialize)]
struct GitCredRequest {
    action: String,
    protocol: String,
    host: String,
    #[serde(default)]
    #[allow(dead_code)]
    path: Option<String>,
}

fn read_line_bounded<R: Read>(reader: &mut R, max_bytes: usize) -> io::Result<Option<String>> {
    let mut out = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => {
                if out.is_empty() {
                    return Ok(None);
                }
                break;
            }
            Ok(1) => {
                if byte[0] == b'\n' {
                    break;
                }
                if out.len() >= max_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("line exceeded {max_bytes} bytes"),
                    ));
                }
                out.push(byte[0]);
            }
            Ok(_) => unreachable!(),
            Err(err) => return Err(err),
        }
    }
    String::from_utf8(out)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 line"))
}

fn write_cred_err<W: Write>(writer: &mut W, code: &str, message: &str) {
    let payload = json!({
        "ok": false,
        "code": code,
        "message": message,
    });
    if let Ok(mut bytes) = serde_json::to_vec(&payload) {
        bytes.push(b'\n');
        let _ = writer.write_all(&bytes);
        let _ = writer.flush();
    }
}

fn record_audit(audit_log: &Option<Arc<Mutex<Vec<AuditEvent>>>>, event: AuditEvent) {
    if let Some(log) = audit_log
        && let Ok(mut guard) = log.lock()
    {
        if guard.len() >= MAX_AUDIT_EVENTS {
            let drop_n = guard.len() + 1 - MAX_AUDIT_EVENTS;
            guard.drain(0..drop_n);
        }
        guard.push(event);
    }
}

fn check_rate_limit(window: &Arc<Mutex<VecDeque<u64>>>) -> bool {
    let now = unix_time_secs();
    let Ok(mut guard) = window.lock() else {
        return false;
    };
    while guard
        .front()
        .is_some_and(|ts| now.saturating_sub(*ts) >= RATE_LIMIT_WINDOW_SECS)
    {
        guard.pop_front();
    }
    if guard.len() >= RATE_LIMIT_MAX_PER_WINDOW {
        return false;
    }
    guard.push_back(now);
    true
}

trait StreamClone: Read + Write + Send + 'static {
    fn try_clone_raw(&self) -> io::Result<Self>
    where
        Self: Sized;
}

impl StreamClone for UnixStream {
    fn try_clone_raw(&self) -> io::Result<Self> {
        self.try_clone()
    }
}

impl StreamClone for TcpStream {
    fn try_clone_raw(&self) -> io::Result<Self> {
        self.try_clone()
    }
}

struct ConnContext {
    sandbox_id: String,
    hmac_secret: String,
    policy_slot: Arc<RwLock<GitCredentialPolicy>>,
    vault_cfg: VaultConfig,
    config_dir_override: Option<PathBuf>,
    gh_bin_override: Option<PathBuf>,
    git_bin_override: Option<PathBuf>,
    resolver_override: Option<GitCredResolverFn>,
    rate_window: Arc<Mutex<VecDeque<u64>>>,
    audit_log: Option<Arc<Mutex<Vec<AuditEvent>>>>,
}

fn handle_git_cred_conn<S: StreamClone>(stream: S, ctx: &ConnContext) {
    let Ok(wr_stream) = stream.try_clone_raw() else {
        return;
    };
    let (mut client_rd, mut client_wr) = match server_handshake(
        stream,
        wr_stream,
        &ctx.hmac_secret,
        ChannelPurpose::GitCred,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            tracing::warn!(sandbox_id = %ctx.sandbox_id, error = %err, "git-cred handshake failed");
            return;
        }
    };

    if !check_rate_limit(&ctx.rate_window) {
        tracing::warn!(sandbox_id = %ctx.sandbox_id, "git-cred rate limit exceeded");
        record_audit(
            &ctx.audit_log,
            AuditEvent {
                ts_secs: unix_time_secs(),
                sandbox_id: ctx.sandbox_id.clone(),
                target_host: "git-cred".to_string(),
                target_port: 443,
                sni: None,
                resolved_ip: None,
                binary_path: None,
                allowed: false,
                matched_rule: None,
                reason: "rate_limit_exceeded".to_string(),
            },
        );
        write_cred_err(
            &mut client_wr,
            "rate_limited",
            "git-cred rate limit exceeded",
        );
        let _ = client_wr.finish();
        return;
    }

    let req_line = match read_line_bounded(&mut client_rd, MAX_GIT_CRED_REQ_BYTES) {
        Ok(Some(line)) => line,
        Ok(None) => {
            let _ = client_wr.finish();
            return;
        }
        Err(err) => {
            write_cred_err(
                &mut client_wr,
                "invalid_request",
                &format!("invalid request line: {err}"),
            );
            let _ = client_wr.finish();
            return;
        }
    };

    let req: GitCredRequest = match serde_json::from_str(req_line.trim()) {
        Ok(parsed) => parsed,
        Err(err) => {
            write_cred_err(
                &mut client_wr,
                "invalid_request",
                &format!("invalid JSON request: {err}"),
            );
            let _ = client_wr.finish();
            return;
        }
    };

    if req.action != "get" {
        write_cred_err(
            &mut client_wr,
            "action_denied",
            "only 'get' action is permitted",
        );
        let _ = client_wr.finish();
        return;
    }
    if !req.protocol.eq_ignore_ascii_case("https") {
        write_cred_err(
            &mut client_wr,
            "protocol_denied",
            "only 'https' protocol is permitted",
        );
        let _ = client_wr.finish();
        return;
    }

    let host = req.host.trim().to_ascii_lowercase();
    let policy = ctx
        .policy_slot
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if !policy.is_host_allowed(&host) {
        tracing::warn!(sandbox_id = %ctx.sandbox_id, host = %host, "git-cred denied host");
        record_audit(
            &ctx.audit_log,
            AuditEvent {
                ts_secs: unix_time_secs(),
                sandbox_id: ctx.sandbox_id.clone(),
                target_host: format!("git-cred:{host}"),
                target_port: 443,
                sni: None,
                resolved_ip: None,
                binary_path: None,
                allowed: false,
                matched_rule: None,
                reason: "git_cred_host_denied".to_string(),
            },
        );
        write_cred_err(
            &mut client_wr,
            "host_denied",
            &format!("git credential proxy denied host '{host}'"),
        );
        let _ = client_wr.finish();
        return;
    }

    let resolved = if let Some(ref resolver) = ctx.resolver_override {
        resolver(&host, &policy)
    } else {
        resolve_host_git_credential_with_config_dir(
            &host,
            &policy,
            &ctx.vault_cfg,
            ctx.config_dir_override.as_deref(),
            ctx.gh_bin_override.as_deref(),
            ctx.git_bin_override.as_deref(),
        )
    };

    match resolved {
        Ok(cred) => {
            tracing::info!(sandbox_id = %ctx.sandbox_id, host = %host, "git-cred resolved host credential");
            record_audit(
                &ctx.audit_log,
                AuditEvent {
                    ts_secs: unix_time_secs(),
                    sandbox_id: ctx.sandbox_id.clone(),
                    target_host: format!("git-cred:{host}"),
                    target_port: 443,
                    sni: None,
                    resolved_ip: None,
                    binary_path: None,
                    allowed: true,
                    matched_rule: Some("git_credentials".to_string()),
                    reason: "allowed".to_string(),
                },
            );
            let payload = json!({
                "ok": true,
                "username": cred.username,
                "password": cred.password.expose(),
            });
            if let Ok(mut bytes) = serde_json::to_vec(&payload) {
                bytes.push(b'\n');
                let _ = client_wr.write_all(&bytes);
                let _ = client_wr.flush();
            }
        }
        Err(msg) => {
            tracing::warn!(sandbox_id = %ctx.sandbox_id, host = %host, "git-cred unavailable on host");
            record_audit(
                &ctx.audit_log,
                AuditEvent {
                    ts_secs: unix_time_secs(),
                    sandbox_id: ctx.sandbox_id.clone(),
                    target_host: format!("git-cred:{host}"),
                    target_port: 443,
                    sni: None,
                    resolved_ip: None,
                    binary_path: None,
                    allowed: false,
                    matched_rule: None,
                    reason: "credential_unavailable".to_string(),
                },
            );
            write_cred_err(&mut client_wr, "unavailable", &msg);
        }
    }
    let _ = client_wr.finish();
}

/// Starts a per-sandbox `0600` UDS git credential proxy listener in a `0700` dir.
pub fn start_uds_git_cred_bridge(
    uds_path: &Path,
    cfg: GitCredConfig,
    audit_log: Option<Arc<Mutex<Vec<AuditEvent>>>>,
) -> Result<GitCredHandle, String> {
    let parent = uds_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .ok_or_else(|| {
            format!(
                "git-cred UDS {} missing parent directory",
                uds_path.display()
            )
        })?;
    ensure_user_scoped_dir(parent)?;
    let _ = fs::remove_file(uds_path);
    let listener = UnixListener::bind(uds_path)
        .map_err(|e| format!("failed binding {}: {e}", uds_path.display()))?;
    fs::set_permissions(uds_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("failed chmod 0600 {}: {e}", uds_path.display()))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_t = Arc::clone(&stop);
    let policy_slot = Arc::new(RwLock::new(cfg.policy));
    let rate_window = Arc::new(Mutex::new(VecDeque::new()));
    let active = Arc::new(AtomicUsize::new(0));
    let max_conc = cfg.max_concurrent.max(1);
    let uds_owned = uds_path.to_path_buf();
    let shared = Arc::new(ConnContext {
        sandbox_id: cfg.sandbox_id,
        hmac_secret: cfg.hmac_secret,
        policy_slot: Arc::clone(&policy_slot),
        vault_cfg: cfg.vault_cfg,
        config_dir_override: cfg.config_dir_override,
        gh_bin_override: cfg.gh_bin_override,
        git_bin_override: cfg.git_bin_override,
        resolver_override: cfg.resolver_override,
        rate_window,
        audit_log,
    });

    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_t.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = incoming else {
                continue;
            };
            if let Err(err) = verify_uds_peer_same_user(&stream) {
                tracing::warn!(sandbox_id = %shared.sandbox_id, error = %err, "rejected git-cred UDS peer");
                continue;
            }
            if active.fetch_add(1, Ordering::SeqCst) >= max_conc {
                active.fetch_sub(1, Ordering::SeqCst);
                tracing::warn!(sandbox_id = %shared.sandbox_id, "git-cred concurrency limit reached");
                continue;
            }
            let active_c = Arc::clone(&active);
            let ctx_c = Arc::clone(&shared);
            thread::spawn(move || {
                handle_git_cred_conn(stream, &ctx_c);
                active_c.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    Ok(GitCredHandle {
        uds_path: Some(uds_owned),
        tcp_addr: None,
        stop,
        policy_slot,
        thread: Mutex::new(Some(handle)),
    })
}

/// Starts a per-sandbox loopback TCP git credential proxy listener (for macOS/HVF).
pub fn start_tcp_git_cred_bridge(
    bind_addr: SocketAddr,
    cfg: GitCredConfig,
    audit_log: Option<Arc<Mutex<Vec<AuditEvent>>>>,
) -> Result<GitCredHandle, String> {
    let listener =
        TcpListener::bind(bind_addr).map_err(|e| format!("failed binding TCP {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed querying local addr: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_t = Arc::clone(&stop);
    let policy_slot = Arc::new(RwLock::new(cfg.policy));
    let rate_window = Arc::new(Mutex::new(VecDeque::new()));
    let active = Arc::new(AtomicUsize::new(0));
    let max_conc = cfg.max_concurrent.max(1);
    let shared = Arc::new(ConnContext {
        sandbox_id: cfg.sandbox_id,
        hmac_secret: cfg.hmac_secret,
        policy_slot: Arc::clone(&policy_slot),
        vault_cfg: cfg.vault_cfg,
        config_dir_override: cfg.config_dir_override,
        gh_bin_override: cfg.gh_bin_override,
        git_bin_override: cfg.git_bin_override,
        resolver_override: cfg.resolver_override,
        rate_window,
        audit_log,
    });

    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_t.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = incoming else {
                continue;
            };
            if active.fetch_add(1, Ordering::SeqCst) >= max_conc {
                active.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let active_c = Arc::clone(&active);
            let ctx_c = Arc::clone(&shared);
            thread::spawn(move || {
                handle_git_cred_conn(stream, &ctx_c);
                active_c.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    Ok(GitCredHandle {
        uds_path: None,
        tcp_addr: Some(local_addr),
        stop,
        policy_slot,
        thread: Mutex::new(Some(handle)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_channel::client_handshake;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn short_tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let dir = PathBuf::from(format!("/tmp/gc-{tag}-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        dir
    }

    fn send_req(sock: &Path, secret: &str, req: Value) -> Value {
        let c_rd = UnixStream::connect(sock).expect("connect");
        let c_wr = c_rd.try_clone().expect("clone");
        let (mut rd, mut wr) =
            client_handshake(c_rd, c_wr, secret, ChannelPurpose::GitCred).expect("handshake");
        let mut line = serde_json::to_vec(&req).expect("ser");
        line.push(b'\n');
        wr.write_all(&line).expect("write");
        wr.flush().expect("flush");
        let resp_raw = read_line_bounded(&mut rd, 4096)
            .expect("read")
            .expect("response line");
        let _ = wr.finish();
        serde_json::from_str(&resp_raw).expect("parse resp")
    }

    #[test]
    fn test_git_cred_proxy_refresh_denies_audit_and_live_reload() {
        let dir = short_tmp_dir("p");
        let sock = dir.join("c.sock");
        let tok_file = dir.join("tok");
        fs::write(&tok_file, "tok-v1-secret").expect("write tok v1");
        let gh_script = dir.join("mock-gh");
        fs::write(
            &gh_script,
            format!("#!/bin/sh\ncat '{}'\n", tok_file.display()),
        )
        .expect("write mock gh");
        fs::set_permissions(&gh_script, fs::Permissions::from_mode(0o755)).expect("chmod");

        let secret = "ef".repeat(32);
        let audit = Arc::new(Mutex::new(Vec::new()));
        let policy = GitCredentialPolicy {
            enabled: true,
            allow_hosts: vec!["github.com".to_string()],
            deny_hosts: vec![],
            allow_host_git_credential_fill: false,
        };
        let cfg = GitCredConfig {
            sandbox_id: "sbx-gc".to_string(),
            hmac_secret: secret.clone(),
            policy: policy.clone(),
            max_concurrent: 4,
            vault_cfg: VaultConfig {
                service: "gshell-test-nonexistent-service".to_string(),
                keys_file: dir.join("no-keys.env"),
                allow_env_fallback: false,
                keychain_bin_override: Some(dir.join("no-kc")),
            },
            config_dir_override: Some(dir.join("cfg")),
            gh_bin_override: Some(gh_script),
            git_bin_override: None,
            resolver_override: None,
        };
        let handle = start_uds_git_cred_bridge(&sock, cfg, Some(Arc::clone(&audit)))
            .expect("start git-cred bridge");

        // Note: if GSHELL_GITHUB_MCP_TOKEN/GH_TOKEN are set in test env, use isolated resolver test below
        // or test directly through mock resolver when env overrides exist.
        if non_empty_env("GSHELL_GITHUB_MCP_TOKEN").is_none() {
            let r1 = send_req(
                &sock,
                &secret,
                json!({"action":"get","protocol":"https","host":"github.com"}),
            );
            assert_eq!(r1["ok"], true, "{r1}");
            assert_eq!(r1["username"], "x-access-token");
            assert_eq!(r1["password"], "tok-v1-secret");

            // Rotate host token without restarting proxy or sandbox.
            fs::write(&tok_file, "tok-v2-rotated").expect("write tok v2");
            let r2 = send_req(
                &sock,
                &secret,
                json!({"action":"get","protocol":"https","host":"github.com"}),
            );
            assert_eq!(r2["ok"], true, "{r2}");
            assert_eq!(r2["password"], "tok-v2-rotated");
        }

        // Denied host, non-HTTPS protocol, and non-get action.
        let r_host = send_req(
            &sock,
            &secret,
            json!({"action":"get","protocol":"https","host":"evil.example.com"}),
        );
        assert_eq!(r_host["ok"], false);
        assert_eq!(r_host["code"], "host_denied");

        let r_http = send_req(
            &sock,
            &secret,
            json!({"action":"get","protocol":"http","host":"github.com"}),
        );
        assert_eq!(r_http["ok"], false);
        assert_eq!(r_http["code"], "protocol_denied");

        let r_store = send_req(
            &sock,
            &secret,
            json!({"action":"store","protocol":"https","host":"github.com"}),
        );
        assert_eq!(r_store["ok"], false);
        assert_eq!(r_store["code"], "action_denied");

        // Live policy reload enables a new host (git.corp.example) via keys.env.
        let keys_file = dir.join("keys.env");
        fs::write(&keys_file, "GIT_CREDENTIAL_GIT_CORP_EXAMPLE=corp-tok-9\n").expect("keys");
        fs::set_permissions(&keys_file, fs::Permissions::from_mode(0o600)).expect("chmod keys");
        let mut next_policy = policy;
        next_policy.allow_hosts.push("git.corp.example".to_string());
        handle.update_policy(next_policy);

        // New listener with keys_file verifies live host lookup for corp host.
        let sock2 = dir.join("c2.sock");
        let cfg2 = GitCredConfig {
            sandbox_id: "sbx-gc2".to_string(),
            hmac_secret: secret.clone(),
            policy: GitCredentialPolicy {
                enabled: true,
                allow_hosts: vec!["github.com".to_string()],
                deny_hosts: vec![],
                allow_host_git_credential_fill: false,
            },
            max_concurrent: 4,
            vault_cfg: VaultConfig {
                service: "gshell-test-nonexistent-service".to_string(),
                keys_file,
                allow_env_fallback: false,
                keychain_bin_override: Some(dir.join("no-kc")),
            },
            config_dir_override: Some(dir.join("cfg")),
            gh_bin_override: None,
            git_bin_override: None,
            resolver_override: None,
        };
        let handle2 = start_uds_git_cred_bridge(&sock2, cfg2, Some(Arc::clone(&audit)))
            .expect("start bridge2");
        let denied_before = send_req(
            &sock2,
            &secret,
            json!({"action":"get","protocol":"https","host":"git.corp.example"}),
        );
        assert_eq!(denied_before["ok"], false);
        handle2.update_policy(GitCredentialPolicy {
            enabled: true,
            allow_hosts: vec!["git.corp.example".to_string()],
            deny_hosts: vec![],
            allow_host_git_credential_fill: false,
        });
        let allowed_after = send_req(
            &sock2,
            &secret,
            json!({"action":"get","protocol":"https","host":"git.corp.example"}),
        );
        assert_eq!(allowed_after["ok"], true, "{allowed_after}");
        assert_eq!(allowed_after["username"], "oauth2");
        assert_eq!(allowed_after["password"], "corp-tok-9");

        // Audit logs must never contain raw secret strings.
        let audit_dump = serde_json::to_string(&*audit.lock().unwrap()).expect("ser audit");
        assert!(!audit_dump.contains("tok-v1-secret"));
        assert!(!audit_dump.contains("tok-v2-rotated"));
        assert!(!audit_dump.contains("corp-tok-9"));

        handle2.shutdown();
        handle.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_oauth_token_file_0600_and_expiry() {
        let dir = short_tmp_dir("oa");
        let oauth_dir = dir.join("oauth-tokens");
        fs::create_dir_all(&oauth_dir).expect("mkdir");
        let path = oauth_dir.join("github.json");

        // Valid unexpired 0600 token file.
        let future = unix_time_secs() + 3600;
        fs::write(
            &path,
            json!({"access_token": "gho_fresh_123", "expires_at": future}).to_string(),
        )
        .expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        assert_eq!(
            read_github_oauth_file_token(&dir).as_deref(),
            Some("gho_fresh_123")
        );

        // Expired token file skipped.
        let past = unix_time_secs().saturating_sub(120);
        fs::write(
            &path,
            json!({"access_token": "gho_old", "expires_at": past}).to_string(),
        )
        .expect("write expired");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        assert_eq!(read_github_oauth_file_token(&dir), None);

        // Insecure 0644 token file rejected.
        fs::write(
            &path,
            json!({"access_token": "gho_open", "expires_at": future}).to_string(),
        )
        .expect("write open");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        assert_eq!(read_github_oauth_file_token(&dir), None);

        let _ = fs::remove_dir_all(&dir);
    }
}
