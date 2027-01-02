//! Host-side `penguintech-safe-fetch` MCP bridge over `GSHELL_ENC_V1`.
//!
//! Accepts encrypted `GSHELL_ENC_V1` stdio streams (mutual HMAC + ChaCha20-Poly1305)
//! from `gshell-guest` (`ChannelPurpose::McpSafeFetch`), spawns the host-side
//! `gshell-safe-fetch-mcp` binary with a scrubbed environment (`env_clear` +
//! allowlist, `GSHELL_SAFE_FETCH_DISABLE_RUN=1`, `GSHELL_SANDBOX=0`), and
//! relays JSON-RPC 2.0 traffic bidirectionally without exposing host secrets.

use crate::mcp_isolation::{compile_mcp_os_isolation_plan, mcp_tool_allowed};
use crate::peer_cred::{ensure_user_scoped_dir, verify_uds_peer_same_user};
use crate::policy::{
    McpIsolationMode, McpServerRule, expand_mcp_tilde_path, is_valid_mcp_server_name,
    resolve_host_home_dir,
};
use crate::secure_channel::{ChannelPurpose, server_handshake};
use std::collections::{BTreeMap, VecDeque};
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const DEFAULT_MAX_CONCURRENT: usize = 8;
const DEFAULT_GATEWAY_MAX_CONCURRENT: usize = 16;
const MAX_SELECT_LINE_BYTES: usize = 256;
const MAX_JSONRPC_LINE_BYTES: usize = 16 * 1024 * 1024;
const MAX_PENDING_LIST_IDS: usize = 256;
const STREAM_BUF_SIZE: usize = 8192;

/// Host environment variables forwarded to the generic HTTP/OAuth2 MCP bridge (`gshell-mcp-bridge`).
///
/// Explicitly excludes provider API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
/// `GEMINI_API_KEY`) and gshell control/HMAC secrets.
const ALLOWED_GATEWAY_HTTP_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "GSHELL_CONFIG_DIR",
    "GSHELL_KEYCHAIN_SERVICE",
    "GSHELL_KEYS_FILE",
    "GSHELL_GITHUB_MCP_URL",
    "GSHELL_GITHUB_MCP_READONLY",
    "GSHELL_GITHUB_MCP_TOOLSETS",
    "GSHELL_GITHUB_MCP_TOKEN",
    "GSHELL_GITHUB_OAUTH_CLIENT_ID",
    "GSHELL_GOOGLE_OAUTH_CLIENT_ID",
    "GSHELL_GOOGLE_OAUTH_CLIENT_SECRET",
    "GSHELL_GOOGLE_MCP_TOKEN",
    "GSHELL_GOOGLE_QUOTA_PROJECT",
    "GSHELL_GOOGLE_MCP_SELF_MODE",
    "GSHELL_OAUTH_REDIRECT_PORT",
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_CLOUD_QUOTA_PROJECT",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "CLOUDSDK_CONFIG",
];

/// Baseline host environment variables forwarded to declarative `stdio` MCP children.
const ALLOWED_GATEWAY_STDIO_BASE_KEYS: &[&str] = &["PATH", "LANG", "LC_ALL", "TZ", "TMPDIR"];

/// Host environment variables permitted through to the sandboxed `safe-fetch` MCP server.
const ALLOWED_MCP_ENV_KEYS: &[&str] = &[
    "PATH",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
    "GSHELL_SAFE_FETCH_SEARXNG_URL",
    "GSHELL_SEARXNG_URL",
    "SAFE_FETCH_SEARXNG_URL",
    "OPENSHELL_SAFE_FETCH_SEARXNG_URL",
    "OPENSHELL_SEARXNG_URL",
    "GSHELL_SAFE_FETCH_DENY_DOMAINS",
    "SAFE_FETCH_DENY_DOMAINS",
    "OPENSHELL_SAFE_FETCH_DENY_DOMAINS",
    "GSHELL_SAFE_FETCH_SKIP_REPUTATION",
    "SAFE_FETCH_SKIP_REPUTATION",
    "OPENSHELL_SAFE_FETCH_SKIP_REPUTATION",
    "GSHELL_SAFE_FETCH_URLHAUS",
    "SAFE_FETCH_URLHAUS",
    "OPENSHELL_SAFE_FETCH_URLHAUS",
    "GSHELL_SAFE_FETCH_CLOUDFLARE_DNS",
    "SAFE_FETCH_CLOUDFLARE_DNS",
    "OPENSHELL_SAFE_FETCH_CLOUDFLARE_DNS",
    "GSHELL_SAFE_FETCH_FIRECRAWL_URL",
    "SAFE_FETCH_FIRECRAWL_URL",
    "GSHELL_SAFE_FETCH_FIRECRAWL_API_KEY",
    "SAFE_FETCH_FIRECRAWL_API_KEY",
];

/// Configuration for a per-sandbox host-side `penguintech-safe-fetch` MCP bridge.
#[derive(Debug, Clone)]
pub struct McpBridgeConfig {
    /// Sandbox identifier owning this MCP listener.
    pub sandbox_id: String,
    /// Per-sandbox 256-bit hex HMAC secret shared with `gshell-guest`.
    pub hmac_secret: String,
    /// Absolute path to the host `gshell-safe-fetch-mcp` executable.
    pub mcp_binary: PathBuf,
    /// Maximum concurrent MCP client sessions (`0` defaults to `8`).
    pub max_concurrent: usize,
}

/// Lifecycle handle for a running host-side MCP bridge listener thread.
///
/// Shuts down the accept loop, terminates active child processes, joins the
/// thread, and removes any UDS socket file on [`shutdown`](Self::shutdown) or [`Drop`].
pub struct McpBridgeHandle {
    uds_path: Option<PathBuf>,
    tcp_addr: Option<SocketAddr>,
    mcp_servers: Option<Arc<RwLock<BTreeMap<String, McpServerRule>>>>,
    stop: Arc<AtomicBool>,
    active_children: Arc<Mutex<Vec<u32>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl McpBridgeHandle {
    /// Returns the bound Unix domain socket path when started via [`start_uds_mcp_bridge`].
    pub fn uds_path(&self) -> Option<&Path> {
        self.uds_path.as_deref()
    }

    /// Returns the bound local TCP socket address when started via [`start_tcp_mcp_bridge`].
    pub fn local_tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp_addr
    }

    /// Hot-swaps the declarative MCP server table served by this gateway handle.
    ///
    /// Existing in-flight MCP sessions finish uninterrupted; subsequent `MCP-SELECT`
    /// connections immediately resolve against `next`.
    pub fn update_mcp_servers(&self, next: BTreeMap<String, McpServerRule>) {
        if let Some(ref servers) = self.mcp_servers
            && let Ok(mut guard) = servers.write()
        {
            *guard = next;
        }
    }

    /// Stops accepting connections, terminates tracked MCP child PIDs, and cleans up sockets.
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
                        // Sends SIGTERM to tracked MCP child PIDs on shutdown.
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

impl Drop for McpBridgeHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Resolves the host `gshell-safe-fetch-mcp` executable path when installed.
///
/// Checks `GSHELL_SAFE_FETCH_MCP_BIN`, a sibling binary beside `current_exe()`,
/// and finally `PATH`.
pub fn find_host_safe_fetch_mcp() -> Option<PathBuf> {
    if let Some(explicit) = env::var_os("GSHELL_SAFE_FETCH_MCP_BIN").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(fs::canonicalize(&p).unwrap_or(p));
        }
    }
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("gshell-safe-fetch-mcp");
        if sibling.is_file() {
            return Some(fs::canonicalize(&sibling).unwrap_or(sibling));
        }
    }
    if let Some(path_env) = env::var_os("PATH") {
        for dir in env::split_paths(&path_env) {
            let candidate = dir.join("gshell-safe-fetch-mcp");
            if candidate.is_file() {
                return Some(fs::canonicalize(&candidate).unwrap_or(candidate));
            }
        }
    }
    None
}

/// Resolves the host `gshell-mcp-bridge` executable path when installed.
///
/// Checks `GSHELL_MCP_HTTP_BRIDGE_BIN`, a sibling binary beside `current_exe()`,
/// and finally `PATH`.
pub fn find_host_mcp_http_bridge() -> Option<PathBuf> {
    if let Some(explicit) = env::var_os("GSHELL_MCP_HTTP_BRIDGE_BIN").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(fs::canonicalize(&p).unwrap_or(p));
        }
    }
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("gshell-mcp-bridge");
        if sibling.is_file() {
            return Some(fs::canonicalize(&sibling).unwrap_or(sibling));
        }
    }
    if let Some(path_env) = env::var_os("PATH") {
        for dir in env::split_paths(&path_env) {
            let candidate = dir.join("gshell-mcp-bridge");
            if candidate.is_file() {
                return Some(fs::canonicalize(&candidate).unwrap_or(candidate));
            }
        }
    }
    None
}

/// Probes host auth status for one HTTP MCP server (bounded to 3s, never returns raw tokens).
pub fn probe_host_mcp_server_status(
    bridge_bin: &Path,
    name: &str,
    rule: &McpServerRule,
) -> Option<serde_json::Value> {
    let spec_json = serde_json::to_string(rule).ok()?;
    let mut child = Command::new(bridge_bin)
        .arg("--status")
        .arg("--json")
        .arg("--server")
        .arg(name)
        .arg("--spec-json")
        .arg(&spec_json)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(25));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    let mut stdout = child.stdout.take()?;
    let mut buf = String::new();
    stdout.read_to_string(&mut buf).ok()?;
    serde_json::from_str(buf.trim()).ok()
}

/// Configuration for the multiplexed host MCP gateway serving declarative `mcp_servers:`.
#[derive(Debug, Clone)]
pub struct McpGatewayConfig {
    /// Sandbox identifier owning this gateway listener.
    pub sandbox_id: String,
    /// Per-sandbox 256-bit hex HMAC secret shared with `gshell-guest`.
    pub hmac_secret: String,
    /// Enabled declarative MCP server definitions scoped for this sandbox.
    pub servers: BTreeMap<String, McpServerRule>,
    /// Optional host `gshell-mcp-bridge` executable for `transport: "http"` servers.
    pub http_bridge_binary: Option<PathBuf>,
    /// Maximum concurrent MCP gateway client sessions (`0` defaults to `16`).
    pub max_concurrent: usize,
}

/// Reads a single `\n`-terminated line up to `max_bytes` from an encrypted reader.
fn read_bounded_line<R: Read>(reader: &mut R, max_bytes: usize) -> io::Result<String> {
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte)? {
            0 => break,
            1 => {
                if byte[0] == b'\n' {
                    break;
                }
                if buf.len() >= max_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "MCP-SELECT line exceeded maximum length",
                    ));
                }
                buf.push(byte[0]);
            }
            _ => unreachable!(),
        }
    }
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Relays encrypted stdio bytes bidirectionally against a spawned MCP child process.
fn relay_encrypted_stdio_child<S: McpRawStream>(
    sandbox_id: &str,
    mut client_rd: crate::secure_channel::SecureReader<S>,
    mut client_wr: crate::secure_channel::SecureWriter<S>,
    mut child: Child,
    active_children: Arc<Mutex<Vec<u32>>>,
    label: &str,
) {
    let child_pid = child.id();
    if let Ok(mut guard) = active_children.lock() {
        guard.push(child_pid);
    }
    let _pid_guard = ChildPidGuard {
        pid: child_pid,
        list: Arc::clone(&active_children),
    };

    let Some(mut child_stdin) = child.stdin.take() else {
        reap_mcp_child(&mut child);
        return;
    };
    let Some(mut child_stdout) = child.stdout.take() else {
        drop(child_stdin);
        reap_mcp_child(&mut child);
        return;
    };

    tracing::debug!(sandbox_id = %sandbox_id, child_pid, server = %label, "started host MCP session");

    let reader_sock = client_rd.inner_mut().try_clone_raw().ok();
    let c2s = thread::spawn(move || {
        let mut buf = [0u8; STREAM_BUF_SIZE];
        loop {
            match client_rd.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if child_stdin.write_all(&buf[..n]).is_err() || child_stdin.flush().is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        drop(child_stdin);
    });

    let mut buf = [0u8; STREAM_BUF_SIZE];
    loop {
        match child_stdout.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if client_wr.write_all(&buf[..n]).is_err() || client_wr.flush().is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = client_wr.finish();
    let _ = client_wr.inner_mut().shutdown_raw(Shutdown::Write);
    if let Some(sock) = reader_sock {
        let _ = sock.shutdown_raw(Shutdown::Read);
    }
    let _ = c2s.join();
    reap_mcp_child(&mut child);
    tracing::debug!(sandbox_id = %sandbox_id, child_pid, server = %label, "closed host MCP session");
}

/// Builds a deduplicated `PATH` prepending `<home>/.local/bin` and `/usr/local/bin`.
///
/// Ensures `stdio` MCP children launched under `systemd --user` or `launchd`
/// still find user-installed CLIs such as `~/.local/bin/codex` and `/usr/local/bin/agy`.
fn resolve_stdio_path(home_dir: Option<&Path>) -> std::ffi::OsString {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !p.as_os_str().is_empty() && !dirs.iter().any(|existing| existing == &p) {
            dirs.push(p);
        }
    };
    if let Some(home) = home_dir {
        push_unique(home.join(".local").join("bin"));
    }
    push_unique(PathBuf::from("/opt/homebrew/bin"));
    push_unique(PathBuf::from("/usr/local/bin"));
    let existing = env::var_os("PATH")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| std::ffi::OsString::from("/usr/bin:/bin"));
    for entry in env::split_paths(&existing) {
        push_unique(entry);
    }
    env::join_paths(dirs).unwrap_or(existing)
}

/// Reads a single `\n`-terminated JSON-RPC line bounded by `max_bytes`.
///
/// Returns `Ok(None)` at clean EOF before any bytes are read.
fn read_bounded_jsonl_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return if out.is_empty() {
                Ok(None)
            } else {
                Ok(Some(out))
            };
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            if out.len() + pos + 1 > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "JSON-RPC line exceeded maximum allowed size",
                ));
            }
            out.extend_from_slice(&buf[..=pos]);
            reader.consume(pos + 1);
            return Ok(Some(out));
        }
        let n = buf.len();
        if out.len() + n > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "JSON-RPC line exceeded maximum allowed size",
            ));
        }
        out.extend_from_slice(buf);
        reader.consume(n);
    }
}

/// Inserts a canonical JSON-RPC `tools/list` request ID into a bounded FIFO queue.
fn record_pending_list_id(queue: &Arc<Mutex<VecDeque<String>>>, id: &serde_json::Value) {
    if id.is_null() {
        return;
    }
    let key = id.to_string();
    if let Ok(mut guard) = queue.lock() {
        if guard.len() >= MAX_PENDING_LIST_IDS {
            guard.pop_front();
        }
        if !guard.iter().any(|existing| existing == &key) {
            guard.push_back(key);
        }
    }
}

/// Removes and returns `true` when `id` matches an in-flight `tools/list` request.
fn take_pending_list_id(queue: &Arc<Mutex<VecDeque<String>>>, id: &serde_json::Value) -> bool {
    if id.is_null() {
        return false;
    }
    let key = id.to_string();
    if let Ok(mut guard) = queue.lock()
        && let Some(pos) = guard.iter().position(|existing| existing == &key)
    {
        guard.remove(pos);
        return true;
    }
    false
}

/// Builds a JSON-RPC `-32003` policy denial response for a blocked `tools/call`.
fn denied_tool_call_response(id: serde_json::Value, tool_name: &str) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32003,
            "message": format!("MCP tool '{tool_name}' denied by gshell policy"),
        }
    })
}

/// Filters a single client->server JSON-RPC object, returning an optional error reply if blocked.
fn inspect_client_rpc_item(
    sandbox_id: &str,
    server: &str,
    item: &serde_json::Value,
    allow_tools: &[String],
    deny_tools: &[String],
    pending_list_ids: &Arc<Mutex<VecDeque<String>>>,
) -> (bool, Option<serde_json::Value>) {
    let Some(obj) = item.as_object() else {
        return (true, None);
    };
    let method = obj.get("method").and_then(|v| v.as_str()).unwrap_or("");
    if method == "tools/list" {
        if let Some(id) = obj.get("id") {
            record_pending_list_id(pending_list_ids, id);
        }
        return (true, None);
    }
    if method == "tools/call" {
        let tool_name = obj
            .get("params")
            .and_then(|p| p.as_object())
            .and_then(|p| p.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !tool_name.is_empty() && !mcp_tool_allowed(tool_name, allow_tools, deny_tools) {
            tracing::warn!(
                sandbox_id = %sandbox_id,
                server = %server,
                tool = %tool_name,
                "blocked MCP tool call by policy"
            );
            let err_reply = obj
                .get("id")
                .filter(|id| !id.is_null())
                .map(|id| denied_tool_call_response(id.clone(), tool_name));
            return (false, err_reply);
        }
    }
    (true, None)
}

/// Filters a single server->client JSON-RPC response when matching a `tools/list` request ID.
fn filter_server_rpc_item(
    item: &mut serde_json::Value,
    allow_tools: &[String],
    deny_tools: &[String],
    pending_list_ids: &Arc<Mutex<VecDeque<String>>>,
) -> bool {
    let Some(obj) = item.as_object_mut() else {
        return false;
    };
    if obj.contains_key("method") {
        return false;
    }
    let Some(id) = obj.get("id") else {
        return false;
    };
    if !take_pending_list_id(pending_list_ids, id) {
        return false;
    }
    let Some(tools) = obj
        .get_mut("result")
        .and_then(|r| r.as_object_mut())
        .and_then(|r| r.get_mut("tools"))
        .and_then(|t| t.as_array_mut())
    else {
        return false;
    };
    let before = tools.len();
    tools.retain(|entry| {
        entry
            .as_object()
            .and_then(|m| m.get("name"))
            .and_then(|v| v.as_str())
            .map(|name| mcp_tool_allowed(name, allow_tools, deny_tools))
            .unwrap_or(true)
    });
    tools.len() != before
}

/// Relays encrypted JSON-RPC stdio traffic with inline `allow_tools` / `deny_tools` gating.
#[allow(clippy::too_many_arguments)]
fn relay_filtered_jsonrpc_child<S: McpRawStream>(
    sandbox_id: &str,
    client_rd: crate::secure_channel::SecureReader<S>,
    client_wr: crate::secure_channel::SecureWriter<S>,
    mut child: Child,
    active_children: Arc<Mutex<Vec<u32>>>,
    label: &str,
    allow_tools: Vec<String>,
    deny_tools: Vec<String>,
) {
    let child_pid = child.id();
    if let Ok(mut guard) = active_children.lock() {
        guard.push(child_pid);
    }
    let _pid_guard = ChildPidGuard {
        pid: child_pid,
        list: Arc::clone(&active_children),
    };

    let Some(mut child_stdin) = child.stdin.take() else {
        reap_mcp_child(&mut child);
        return;
    };
    let Some(child_stdout) = child.stdout.take() else {
        drop(child_stdin);
        reap_mcp_child(&mut child);
        return;
    };

    tracing::debug!(
        sandbox_id = %sandbox_id,
        child_pid,
        server = %label,
        allow_count = allow_tools.len(),
        deny_count = deny_tools.len(),
        "started tool-filtered host MCP session"
    );

    let shared_wr = Arc::new(Mutex::new(client_wr));
    let pending_list_ids: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::new()));

    let mut reader_rd = client_rd;
    let reader_sock = reader_rd.inner_mut().try_clone_raw().ok();
    let c2s_wr = Arc::clone(&shared_wr);
    let c2s_pending = Arc::clone(&pending_list_ids);
    let c2s_sandbox = sandbox_id.to_string();
    let c2s_label = label.to_string();
    let c2s_allow = allow_tools.clone();
    let c2s_deny = deny_tools.clone();

    let c2s = thread::spawn(move || {
        let mut reader = BufReader::new(reader_rd);
        loop {
            let line = match read_bounded_jsonl_line(&mut reader, MAX_JSONRPC_LINE_BYTES) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => break,
                Err(err) => {
                    tracing::warn!(sandbox_id = %c2s_sandbox, server = %c2s_label, error = %err, "stopping MCP client reader");
                    break;
                }
            };
            let trimmed = String::from_utf8_lossy(&line);
            let stripped = trimmed.trim();
            if stripped.is_empty() {
                if child_stdin.write_all(&line).is_err() || child_stdin.flush().is_err() {
                    break;
                }
                continue;
            }
            let Ok(parsed) = serde_json::from_str::<serde_json::Value>(stripped) else {
                if child_stdin.write_all(&line).is_err() || child_stdin.flush().is_err() {
                    break;
                }
                continue;
            };
            match parsed {
                serde_json::Value::Array(items) => {
                    let mut forward = Vec::with_capacity(items.len());
                    let mut errors = Vec::new();
                    for item in items {
                        let (keep, err_opt) = inspect_client_rpc_item(
                            &c2s_sandbox,
                            &c2s_label,
                            &item,
                            &c2s_allow,
                            &c2s_deny,
                            &c2s_pending,
                        );
                        if keep {
                            forward.push(item);
                        } else if let Some(err_val) = err_opt {
                            errors.push(err_val);
                        }
                    }
                    if !errors.is_empty()
                        && let Ok(mut encoded) = serde_json::to_vec(&errors)
                    {
                        encoded.push(b'\n');
                        if let Ok(mut wr) = c2s_wr.lock()
                            && (wr.write_all(&encoded).is_err() || wr.flush().is_err())
                        {
                            break;
                        }
                    }
                    if !forward.is_empty()
                        && let Ok(mut encoded) = serde_json::to_vec(&forward)
                    {
                        encoded.push(b'\n');
                        if child_stdin.write_all(&encoded).is_err() || child_stdin.flush().is_err()
                        {
                            break;
                        }
                    }
                }
                other => {
                    let (keep, err_opt) = inspect_client_rpc_item(
                        &c2s_sandbox,
                        &c2s_label,
                        &other,
                        &c2s_allow,
                        &c2s_deny,
                        &c2s_pending,
                    );
                    if keep {
                        if child_stdin.write_all(&line).is_err() || child_stdin.flush().is_err() {
                            break;
                        }
                    } else if let Some(err_val) = err_opt
                        && let Ok(mut encoded) = serde_json::to_vec(&err_val)
                    {
                        encoded.push(b'\n');
                        if let Ok(mut wr) = c2s_wr.lock()
                            && (wr.write_all(&encoded).is_err() || wr.flush().is_err())
                        {
                            break;
                        }
                    }
                }
            }
        }
        drop(child_stdin);
    });

    let mut srv_reader = BufReader::new(child_stdout);
    loop {
        let line = match read_bounded_jsonl_line(&mut srv_reader, MAX_JSONRPC_LINE_BYTES) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => break,
            Err(err) => {
                tracing::warn!(sandbox_id = %sandbox_id, server = %label, error = %err, "stopping MCP server reader");
                break;
            }
        };
        let mut out_bytes = line;
        if let Ok(stripped) = std::str::from_utf8(&out_bytes).map(str::trim)
            && !stripped.is_empty()
            && let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(stripped)
        {
            let changed = match &mut parsed {
                serde_json::Value::Array(items) => {
                    let mut any = false;
                    for item in items {
                        if filter_server_rpc_item(
                            item,
                            &allow_tools,
                            &deny_tools,
                            &pending_list_ids,
                        ) {
                            any = true;
                        }
                    }
                    any
                }
                other => {
                    filter_server_rpc_item(other, &allow_tools, &deny_tools, &pending_list_ids)
                }
            };
            if changed && let Ok(mut encoded) = serde_json::to_vec(&parsed) {
                encoded.push(b'\n');
                out_bytes = encoded;
            }
        }
        let write_ok = if let Ok(mut wr) = shared_wr.lock() {
            wr.write_all(&out_bytes).is_ok() && wr.flush().is_ok()
        } else {
            false
        };
        if !write_ok {
            break;
        }
    }

    if let Ok(mut wr) = shared_wr.lock() {
        let _ = wr.finish();
        let _ = wr.inner_mut().shutdown_raw(Shutdown::Write);
    }
    if let Some(sock) = reader_sock {
        let _ = sock.shutdown_raw(Shutdown::Read);
    }
    let _ = c2s.join();
    reap_mcp_child(&mut child);
    tracing::debug!(sandbox_id = %sandbox_id, child_pid, server = %label, "closed tool-filtered host MCP session");
}

/// Applies optional OS-native Landlock (Linux) or Seatbelt (macOS) confinement to an MCP command.
fn spawn_with_optional_os_isolation(
    server_name: &str,
    rule: &McpServerRule,
    target_exe: &Path,
    target_args: &[String],
    home_dir: Option<&Path>,
    mut cmd: Command,
) -> Result<Child, &'static str> {
    let flags = crate::flags::FeatureFlags::load();
    let plan = if rule.isolation.mode == McpIsolationMode::Os {
        Some(
            compile_mcp_os_isolation_plan(
                rule,
                target_exe,
                home_dir,
                &env::temp_dir(),
                &flags,
            )
            .map_err(|err| {
                tracing::warn!(server = %server_name, error = %err, "failed compiling MCP OS isolation plan");
                "mcp_isolation_failed"
            })?,
        )
    } else {
        None
    };

    #[cfg(target_os = "linux")]
    let mut _ll_guard: Option<crate::landlock::OwnedLandlockRuleset> = None;

    #[cfg(target_os = "linux")]
    if let Some(ref iso_plan) = plan
        && iso_plan.effective_enforced
        && let Some(ref ll_plan) = iso_plan.linux_landlock
    {
        match crate::landlock::prepare_landlock_ruleset(ll_plan) {
            Ok(crate::landlock::PreparedLandlock::Ready(ruleset)) => {
                let fd = ruleset.raw_fd();
                #[allow(unsafe_code)]
                // CommandExt::pre_exec runs async-signal-safe Landlock restrict_self.
                unsafe {
                    cmd.pre_exec(move || crate::landlock::enforce_ruleset_fd_pre_exec(fd));
                }
                _ll_guard = Some(ruleset);
            }
            Ok(crate::landlock::PreparedLandlock::Disabled)
            | Ok(crate::landlock::PreparedLandlock::Skipped) => {}
            Err(err) => {
                tracing::warn!(
                    server = %server_name,
                    compatibility = %rule.isolation.compatibility,
                    error = %err,
                    "MCP Linux Landlock setup failed"
                );
                if ll_plan.mode == crate::landlock::LandlockMode::HardRequirement {
                    return Err("mcp_isolation_failed");
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    let mut mac_wrapped_cmd: Option<Command> = None;
    #[cfg(target_os = "macos")]
    if let Some(ref iso_plan) = plan {
        if iso_plan.effective_enforced {
            if let Some(ref sbpl) = iso_plan.macos_seatbelt_profile {
                let sandbox_exec = Path::new("/usr/bin/sandbox-exec");
                if sandbox_exec.is_file() {
                    let mut wrapped = Command::new(sandbox_exec);
                    wrapped.arg("-p").arg(sbpl).arg("--").arg(target_exe);
                    wrapped.args(target_args);
                    wrapped.env_clear();
                    for (k, v) in cmd.get_envs() {
                        if let Some(val) = v {
                            wrapped.env(k, val);
                        }
                    }
                    wrapped
                        .current_dir(env::temp_dir())
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null());
                    mac_wrapped_cmd = Some(wrapped);
                } else {
                    tracing::warn!(
                        server = %server_name,
                        compatibility = %rule.isolation.compatibility,
                        "macOS /usr/bin/sandbox-exec unavailable for MCP OS isolation"
                    );
                    if rule.isolation.compatibility == "hard_requirement" {
                        return Err("mcp_isolation_unavailable");
                    }
                }
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = target_args;

    let enforced = plan.as_ref().map(|p| p.effective_enforced).unwrap_or(false);
    tracing::debug!(
        server = %server_name,
        isolation = %rule.isolation.mode.as_str(),
        enforced,
        "spawning host MCP target"
    );

    #[cfg(target_os = "macos")]
    let spawn_res = match mac_wrapped_cmd {
        Some(mut wrapped) => wrapped.spawn(),
        None => cmd.spawn(),
    };
    #[cfg(not(target_os = "macos"))]
    let spawn_res = cmd.spawn();

    spawn_res.map_err(|err| {
        tracing::warn!(server = %server_name, error = %err, "failed spawning MCP server");
        "spawn_failed"
    })
}

/// Spawns either the host HTTP MCP bridge or a host `stdio` MCP child for `rule`.
fn spawn_gateway_target(
    server_name: &str,
    rule: &McpServerRule,
    http_bridge_binary: Option<&Path>,
) -> Result<Child, &'static str> {
    let home_dir = resolve_host_home_dir();
    match rule.transport.as_str() {
        "http" => {
            let Some(bridge_bin) = http_bridge_binary else {
                return Err("http_bridge_missing");
            };
            let Ok(spec_json) = serde_json::to_string(rule) else {
                return Err("invalid_server_spec");
            };
            let target_args = vec![
                "--server".to_string(),
                server_name.to_string(),
                "--spec-env".to_string(),
                "GSHELL_MCP_SERVER_SPEC".to_string(),
            ];
            let mut cmd = Command::new(bridge_bin);
            cmd.args(&target_args).env_clear();
            for &key in ALLOWED_GATEWAY_HTTP_ENV_KEYS {
                if let Some(val) = env::var_os(key) {
                    cmd.env(key, val);
                }
            }
            if let Some(ref sk) = rule.auth.secret_key {
                let trimmed = sk.trim();
                if !trimmed.is_empty()
                    && !matches!(
                        trimmed,
                        "ANTHROPIC_API_KEY"
                            | "OPENAI_API_KEY"
                            | "GEMINI_API_KEY"
                            | "GSHELL_HMAC_SECRET"
                            | "GSHELL_CONTROL_TOKEN"
                    )
                    && let Some(val) = env::var_os(trimmed)
                {
                    cmd.env(trimmed, val);
                }
            }
            cmd.env("GSHELL_MCP_SERVER_SPEC", spec_json)
                .env("GSHELL_SANDBOX", "0")
                .env("PYTHONUNBUFFERED", "1")
                .current_dir(env::temp_dir())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            spawn_with_optional_os_isolation(
                server_name,
                rule,
                bridge_bin,
                &target_args,
                home_dir.as_deref(),
                cmd,
            )
        }
        "stdio" => {
            let Some(ref command) = rule.command else {
                return Err("invalid_server_spec");
            };
            let expanded_cmd = expand_mcp_tilde_path(command, home_dir.as_deref());
            let mut target_args = Vec::with_capacity(rule.args.len());
            for arg in &rule.args {
                if arg.starts_with("~/") {
                    target_args.push(
                        expand_mcp_tilde_path(arg, home_dir.as_deref())
                            .to_string_lossy()
                            .into_owned(),
                    );
                } else {
                    target_args.push(arg.clone());
                }
            }
            let mut cmd = Command::new(&expanded_cmd);
            cmd.args(&target_args).env_clear();
            for &key in ALLOWED_GATEWAY_STDIO_BASE_KEYS {
                if key == "PATH" {
                    continue;
                }
                if let Some(val) = env::var_os(key) {
                    cmd.env(key, val);
                }
            }
            cmd.env("PATH", resolve_stdio_path(home_dir.as_deref()));
            for key in &rule.env_pass_through {
                if let Some(val) = env::var_os(key) {
                    cmd.env(key, val);
                } else if key == "HOME"
                    && let Some(ref h) = home_dir
                {
                    cmd.env("HOME", h);
                }
            }
            cmd.env("GSHELL_SANDBOX", "0")
                .current_dir(env::temp_dir())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            spawn_with_optional_os_isolation(
                server_name,
                rule,
                &expanded_cmd,
                &target_args,
                home_dir.as_deref(),
                cmd,
            )
        }
        _ => Err("unsupported_transport"),
    }
}

/// Handles one encrypted multiplexed MCP gateway connection (`ChannelPurpose::McpGateway`).
fn handle_gateway_connection<S: McpRawStream>(
    stream: S,
    cfg: &McpGatewayConfig,
    servers: &Arc<RwLock<BTreeMap<String, McpServerRule>>>,
    active_children: Arc<Mutex<Vec<u32>>>,
    in_flight: Arc<AtomicUsize>,
) {
    let limit = if cfg.max_concurrent == 0 {
        DEFAULT_GATEWAY_MAX_CONCURRENT
    } else {
        cfg.max_concurrent
    };
    let Some(_slot) = try_acquire_slot(&in_flight, limit) else {
        tracing::warn!(
            sandbox_id = %cfg.sandbox_id,
            max_concurrent = limit,
            "dropping MCP gateway connection: concurrency limit reached"
        );
        let _ = stream.shutdown_raw(Shutdown::Both);
        return;
    };

    let _ = stream.set_read_timeout_raw(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout_raw(Some(Duration::from_secs(10)));
    let Ok(writer_raw) = stream.try_clone_raw() else {
        return;
    };
    let (mut client_rd, mut client_wr) = match server_handshake(
        stream,
        writer_raw,
        &cfg.hmac_secret,
        ChannelPurpose::McpGateway,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            tracing::warn!(
                sandbox_id = %cfg.sandbox_id,
                error = %err,
                "rejected MCP gateway GSHELL_ENC_V1 handshake"
            );
            return;
        }
    };

    let select_line = match read_bounded_line(&mut client_rd, MAX_SELECT_LINE_BYTES) {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(sandbox_id = %cfg.sandbox_id, error = %err, "invalid MCP-SELECT header");
            let _ = client_wr.write_all(b"ERR invalid_select\n");
            let _ = client_wr.finish();
            let _ = client_wr.inner_mut().shutdown_raw(Shutdown::Both);
            return;
        }
    };
    let Some(raw_name) = select_line.trim().strip_prefix("MCP-SELECT ") else {
        let _ = client_wr.write_all(b"ERR invalid_select\n");
        let _ = client_wr.finish();
        let _ = client_wr.inner_mut().shutdown_raw(Shutdown::Both);
        return;
    };
    let server_name = raw_name.trim();
    if !is_valid_mcp_server_name(server_name) {
        let _ = client_wr.write_all(b"ERR invalid_server_name\n");
        let _ = client_wr.finish();
        let _ = client_wr.inner_mut().shutdown_raw(Shutdown::Both);
        return;
    }
    let rule = match servers.read() {
        Ok(guard) => guard.get(server_name).filter(|r| r.enabled).cloned(),
        Err(_) => {
            let _ = client_wr.write_all(b"ERR gateway_lock_poisoned\n");
            let _ = client_wr.finish();
            let _ = client_wr.inner_mut().shutdown_raw(Shutdown::Both);
            return;
        }
    };
    let Some(rule) = rule else {
        let _ = client_wr.write_all(b"ERR unknown_mcp_server\n");
        let _ = client_wr.finish();
        let _ = client_wr.inner_mut().shutdown_raw(Shutdown::Both);
        return;
    };

    let _ = client_rd.inner_mut().set_read_timeout_raw(None);
    let _ = client_wr.inner_mut().set_write_timeout_raw(None);

    let child = match spawn_gateway_target(server_name, &rule, cfg.http_bridge_binary.as_deref()) {
        Ok(c) => c,
        Err(code) => {
            let msg = format!("ERR {code}\n");
            let _ = client_wr.write_all(msg.as_bytes());
            let _ = client_wr.finish();
            let _ = client_wr.inner_mut().shutdown_raw(Shutdown::Both);
            return;
        }
    };

    if client_wr.write_all(b"OK\n").is_err() || client_wr.flush().is_err() {
        let mut c = child;
        reap_mcp_child(&mut c);
        return;
    }

    if rule.allow_tools.is_empty() && rule.deny_tools.is_empty() {
        relay_encrypted_stdio_child(
            &cfg.sandbox_id,
            client_rd,
            client_wr,
            child,
            active_children,
            server_name,
        );
    } else {
        relay_filtered_jsonrpc_child(
            &cfg.sandbox_id,
            client_rd,
            client_wr,
            child,
            active_children,
            server_name,
            rule.allow_tools,
            rule.deny_tools,
        );
    }
}

/// Starts a user-scoped Unix domain socket multiplexed MCP gateway at `uds_path`.
pub fn start_uds_mcp_gateway(
    uds_path: &Path,
    cfg: McpGatewayConfig,
) -> Result<McpBridgeHandle, String> {
    if let Some(parent) = uds_path.parent() {
        ensure_user_scoped_dir(parent)?;
    }
    if uds_path.exists() {
        fs::remove_file(uds_path).map_err(|e| {
            format!(
                "failed to remove stale MCP gateway socket {}: {e}",
                uds_path.display()
            )
        })?;
    }
    let listener = UnixListener::bind(uds_path)
        .map_err(|e| format!("failed to bind MCP gateway UDS {}: {e}", uds_path.display()))?;
    fs::set_permissions(uds_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        format!(
            "failed to chmod 0600 on MCP gateway socket {}: {e}",
            uds_path.display()
        )
    })?;

    let servers_lock = Arc::new(RwLock::new(cfg.servers.clone()));
    let servers_loop = Arc::clone(&servers_lock);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_loop = Arc::clone(&stop);
    let active_children = Arc::new(Mutex::new(Vec::new()));
    let children_loop = Arc::clone(&active_children);
    let in_flight = Arc::new(AtomicUsize::new(0));
    let path_owned = uds_path.to_path_buf();

    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_loop.load(Ordering::SeqCst) {
                break;
            }
            match incoming {
                Ok(stream) => {
                    if let Err(err) = verify_uds_peer_same_user(&stream) {
                        tracing::warn!(
                            sandbox_id = %cfg.sandbox_id,
                            error = %err,
                            "rejected MCP gateway UDS peer UID mismatch"
                        );
                        continue;
                    }
                    let cfg_conn = cfg.clone();
                    let servers_conn = Arc::clone(&servers_loop);
                    let children_conn = Arc::clone(&children_loop);
                    let flight_conn = Arc::clone(&in_flight);
                    thread::spawn(move || {
                        handle_gateway_connection(
                            stream,
                            &cfg_conn,
                            &servers_conn,
                            children_conn,
                            flight_conn,
                        );
                    });
                }
                Err(err) => {
                    if !stop_loop.load(Ordering::SeqCst) {
                        tracing::warn!(error = %err, "MCP gateway UDS accept error");
                    }
                }
            }
        }
    });

    Ok(McpBridgeHandle {
        uds_path: Some(path_owned),
        tcp_addr: None,
        mcp_servers: Some(servers_lock),
        stop,
        active_children,
        thread: Mutex::new(Some(handle)),
    })
}

/// Starts a loopback TCP multiplexed MCP gateway bound to `bind_addr` (macOS `sentrydarwin`).
pub fn start_tcp_mcp_gateway(
    bind_addr: SocketAddr,
    cfg: McpGatewayConfig,
) -> Result<McpBridgeHandle, String> {
    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("failed to bind TCP MCP gateway at {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to inspect local TCP MCP gateway address: {e}"))?;

    let servers_lock = Arc::new(RwLock::new(cfg.servers.clone()));
    let servers_loop = Arc::clone(&servers_lock);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_loop = Arc::clone(&stop);
    let active_children = Arc::new(Mutex::new(Vec::new()));
    let children_loop = Arc::clone(&active_children);
    let in_flight = Arc::new(AtomicUsize::new(0));

    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_loop.load(Ordering::SeqCst) {
                break;
            }
            match incoming {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    let cfg_conn = cfg.clone();
                    let servers_conn = Arc::clone(&servers_loop);
                    let children_conn = Arc::clone(&children_loop);
                    let flight_conn = Arc::clone(&in_flight);
                    thread::spawn(move || {
                        handle_gateway_connection(
                            stream,
                            &cfg_conn,
                            &servers_conn,
                            children_conn,
                            flight_conn,
                        );
                    });
                }
                Err(err) => {
                    if !stop_loop.load(Ordering::SeqCst) {
                        tracing::warn!(error = %err, "MCP gateway TCP accept error");
                    }
                }
            }
        }
    });

    Ok(McpBridgeHandle {
        uds_path: None,
        tcp_addr: Some(local_addr),
        mcp_servers: Some(servers_lock),
        stop,
        active_children,
        thread: Mutex::new(Some(handle)),
    })
}

/// Resolves the host-side SearXNG endpoint URL using `GSHELL_*` precedence.
pub fn resolve_host_searxng_url() -> String {
    for key in [
        "GSHELL_SAFE_FETCH_SEARXNG_URL",
        "GSHELL_SEARXNG_URL",
        "SAFE_FETCH_SEARXNG_URL",
        "OPENSHELL_SAFE_FETCH_SEARXNG_URL",
        "OPENSHELL_SEARXNG_URL",
    ] {
        if let Ok(val) = env::var(key) {
            let trimmed = val.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "http://127.0.0.1:18888".to_string()
}

/// Checks whether a loopback SearXNG `http://host:port` endpoint accepts TCP connections.
///
/// Rejects non-HTTP schemes and non-loopback hosts so probes never trigger outbound traffic.
pub fn probe_searxng_reachable(url: &str) -> bool {
    let Some(rest) = url.trim().strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    if authority.is_empty() {
        return false;
    }
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return false;
        };
        let port = if tail.is_empty() {
            80
        } else if let Some(port_str) = tail.strip_prefix(':') {
            let Ok(p) = port_str.parse::<u16>() else {
                return false;
            };
            p
        } else {
            return false;
        };
        (ipv6, port)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return false;
        }
        let Ok(p) = port_str.parse::<u16>() else {
            return false;
        };
        (h, p)
    } else {
        (authority, 80)
    };
    if port == 0 {
        return false;
    }
    if !matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1"
    ) {
        return false;
    }
    let Ok(addrs) = (host, port).to_socket_addrs() else {
        return false;
    };
    for addr in addrs {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok() {
            return true;
        }
    }
    false
}

/// Abstract stream trait unifying `UnixStream` and `TcpStream` for MCP bridging.
trait McpRawStream: Read + Write + Send + Sized + 'static {
    fn try_clone_raw(&self) -> io::Result<Self>;
    fn set_read_timeout_raw(&self, dur: Option<Duration>) -> io::Result<()>;
    fn set_write_timeout_raw(&self, dur: Option<Duration>) -> io::Result<()>;
    fn shutdown_raw(&self, how: Shutdown) -> io::Result<()>;
}

impl McpRawStream for UnixStream {
    fn try_clone_raw(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn set_read_timeout_raw(&self, dur: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(dur)
    }
    fn set_write_timeout_raw(&self, dur: Option<Duration>) -> io::Result<()> {
        self.set_write_timeout(dur)
    }
    fn shutdown_raw(&self, how: Shutdown) -> io::Result<()> {
        self.shutdown(how)
    }
}

impl McpRawStream for TcpStream {
    fn try_clone_raw(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn set_read_timeout_raw(&self, dur: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(dur)
    }
    fn set_write_timeout_raw(&self, dur: Option<Duration>) -> io::Result<()> {
        self.set_write_timeout(dur)
    }
    fn shutdown_raw(&self, how: Shutdown) -> io::Result<()> {
        self.shutdown(how)
    }
}

struct InFlightGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

struct ChildPidGuard {
    pid: u32,
    list: Arc<Mutex<Vec<u32>>>,
}

impl Drop for ChildPidGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.list.lock()
            && let Some(pos) = guard.iter().position(|&p| p == self.pid)
        {
            guard.remove(pos);
        }
    }
}

/// Starts a user-scoped Unix domain socket MCP bridge at `uds_path`.
///
/// Enforces `0700` parent permissions, `0600` socket mode, kernel peer UID
/// verification, and `GSHELL_ENC_V1` mutual auth (`ChannelPurpose::McpSafeFetch`).
pub fn start_uds_mcp_bridge(
    uds_path: &Path,
    cfg: McpBridgeConfig,
) -> Result<McpBridgeHandle, String> {
    if let Some(parent) = uds_path.parent() {
        ensure_user_scoped_dir(parent)?;
    }
    if uds_path.exists() {
        fs::remove_file(uds_path).map_err(|e| {
            format!(
                "failed to remove stale MCP socket {}: {e}",
                uds_path.display()
            )
        })?;
    }
    let listener = UnixListener::bind(uds_path)
        .map_err(|e| format!("failed to bind MCP UDS {}: {e}", uds_path.display()))?;
    fs::set_permissions(uds_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        format!(
            "failed to chmod 0600 on MCP socket {}: {e}",
            uds_path.display()
        )
    })?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_loop = Arc::clone(&stop);
    let active_children = Arc::new(Mutex::new(Vec::new()));
    let children_loop = Arc::clone(&active_children);
    let in_flight = Arc::new(AtomicUsize::new(0));
    let path_owned = uds_path.to_path_buf();

    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_loop.load(Ordering::SeqCst) {
                break;
            }
            match incoming {
                Ok(stream) => {
                    if let Err(err) = verify_uds_peer_same_user(&stream) {
                        tracing::warn!(
                            sandbox_id = %cfg.sandbox_id,
                            error = %err,
                            "rejected MCP UDS peer UID mismatch"
                        );
                        continue;
                    }
                    let cfg_conn = cfg.clone();
                    let children_conn = Arc::clone(&children_loop);
                    let flight_conn = Arc::clone(&in_flight);
                    thread::spawn(move || {
                        handle_mcp_connection(stream, &cfg_conn, children_conn, flight_conn);
                    });
                }
                Err(err) => {
                    if !stop_loop.load(Ordering::SeqCst) {
                        tracing::warn!(error = %err, "MCP UDS accept error");
                    }
                }
            }
        }
    });

    Ok(McpBridgeHandle {
        uds_path: Some(path_owned),
        tcp_addr: None,
        mcp_servers: None,
        stop,
        active_children,
        thread: Mutex::new(Some(handle)),
    })
}

/// Starts a loopback TCP MCP bridge bound to `bind_addr` (macOS `sentrydarwin`).
pub fn start_tcp_mcp_bridge(
    bind_addr: SocketAddr,
    cfg: McpBridgeConfig,
) -> Result<McpBridgeHandle, String> {
    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("failed to bind TCP MCP bridge at {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to inspect local TCP MCP bridge address: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_loop = Arc::clone(&stop);
    let active_children = Arc::new(Mutex::new(Vec::new()));
    let children_loop = Arc::clone(&active_children);
    let in_flight = Arc::new(AtomicUsize::new(0));

    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_loop.load(Ordering::SeqCst) {
                break;
            }
            match incoming {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    let cfg_conn = cfg.clone();
                    let children_conn = Arc::clone(&children_loop);
                    let flight_conn = Arc::clone(&in_flight);
                    thread::spawn(move || {
                        handle_mcp_connection(stream, &cfg_conn, children_conn, flight_conn);
                    });
                }
                Err(err) => {
                    if !stop_loop.load(Ordering::SeqCst) {
                        tracing::warn!(error = %err, "MCP TCP accept error");
                    }
                }
            }
        }
    });

    Ok(McpBridgeHandle {
        uds_path: None,
        tcp_addr: Some(local_addr),
        mcp_servers: None,
        stop,
        active_children,
        thread: Mutex::new(Some(handle)),
    })
}

/// Acquires a concurrency slot or returns `None` when saturated.
fn try_acquire_slot(in_flight: &Arc<AtomicUsize>, limit: usize) -> Option<InFlightGuard> {
    loop {
        let cur = in_flight.load(Ordering::SeqCst);
        if cur >= limit {
            return None;
        }
        if in_flight
            .compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return Some(InFlightGuard {
                counter: Arc::clone(in_flight),
            });
        }
    }
}

/// Spawns `mcp_binary` with a scrubbed host environment and `safe_exec` `run` disabled.
fn spawn_scrubbed_mcp_child(mcp_binary: &Path) -> Result<Child, String> {
    let mut cmd = Command::new(mcp_binary);
    cmd.env_clear();
    for &key in ALLOWED_MCP_ENV_KEYS {
        if let Some(val) = env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd.env("GSHELL_SAFE_FETCH_DISABLE_RUN", "1")
        .env("GSHELL_SANDBOX", "0")
        .env("PYTHONUNBUFFERED", "1")
        .current_dir(env::temp_dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    cmd.spawn()
        .map_err(|e| format!("failed to spawn MCP server {}: {e}", mcp_binary.display()))
}

/// Reaps a spawned MCP child process promptly without leaving zombies or orphans.
fn reap_mcp_child(child: &mut Child) {
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
        }
    }
}

/// Handles one encrypted MCP session stream end-to-end against a fresh host child process.
fn handle_mcp_connection<S: McpRawStream>(
    stream: S,
    cfg: &McpBridgeConfig,
    active_children: Arc<Mutex<Vec<u32>>>,
    in_flight: Arc<AtomicUsize>,
) {
    let limit = if cfg.max_concurrent == 0 {
        DEFAULT_MAX_CONCURRENT
    } else {
        cfg.max_concurrent
    };
    let Some(_slot) = try_acquire_slot(&in_flight, limit) else {
        tracing::warn!(
            sandbox_id = %cfg.sandbox_id,
            max_concurrent = limit,
            "dropping MCP connection: concurrency limit reached"
        );
        let _ = stream.shutdown_raw(Shutdown::Both);
        return;
    };

    let _ = stream.set_read_timeout_raw(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout_raw(Some(Duration::from_secs(10)));
    let Ok(writer_raw) = stream.try_clone_raw() else {
        return;
    };

    let (mut client_rd, mut client_wr) = match server_handshake(
        stream,
        writer_raw,
        &cfg.hmac_secret,
        ChannelPurpose::McpSafeFetch,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            tracing::warn!(
                sandbox_id = %cfg.sandbox_id,
                error = %err,
                "rejected MCP GSHELL_ENC_V1 handshake"
            );
            return;
        }
    };

    let _ = client_rd.inner_mut().set_read_timeout_raw(None);
    let _ = client_wr.inner_mut().set_write_timeout_raw(None);

    let mut child = match spawn_scrubbed_mcp_child(&cfg.mcp_binary) {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(
                sandbox_id = %cfg.sandbox_id,
                error = %err,
                "failed starting host safe-fetch MCP server"
            );
            let _ = client_wr.finish();
            let _ = client_wr.inner_mut().shutdown_raw(Shutdown::Both);
            return;
        }
    };

    let child_pid = child.id();
    if let Ok(mut guard) = active_children.lock() {
        guard.push(child_pid);
    }
    let _pid_guard = ChildPidGuard {
        pid: child_pid,
        list: Arc::clone(&active_children),
    };

    let Some(mut child_stdin) = child.stdin.take() else {
        reap_mcp_child(&mut child);
        return;
    };
    let Some(mut child_stdout) = child.stdout.take() else {
        drop(child_stdin);
        reap_mcp_child(&mut child);
        return;
    };

    tracing::debug!(
        sandbox_id = %cfg.sandbox_id,
        child_pid,
        "started host safe-fetch MCP session"
    );

    let reader_sock = client_rd.inner_mut().try_clone_raw().ok();
    let c2s = thread::spawn(move || {
        let mut buf = [0u8; STREAM_BUF_SIZE];
        loop {
            match client_rd.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if child_stdin.write_all(&buf[..n]).is_err() || child_stdin.flush().is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        drop(child_stdin);
    });

    let mut buf = [0u8; STREAM_BUF_SIZE];
    loop {
        match child_stdout.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if client_wr.write_all(&buf[..n]).is_err() || client_wr.flush().is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = client_wr.finish();
    let _ = client_wr.inner_mut().shutdown_raw(Shutdown::Write);
    if let Some(sock) = reader_sock {
        let _ = sock.shutdown_raw(Shutdown::Read);
    }
    let _ = c2s.join();
    reap_mcp_child(&mut child);
    tracing::debug!(
        sandbox_id = %cfg.sandbox_id,
        child_pid,
        "closed host safe-fetch MCP session"
    );
}

#[cfg(test)]
#[allow(unsafe_code)] // Tests serialize env var overrides and bind a non-listening loopback socket via libc.
mod tests {
    use super::*;
    use crate::crypto::generate_capability_token;
    use crate::secure_channel::client_handshake;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn test_mcp_bridge_uds_roundtrip_env_scrub_and_auth_rejections() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = env::temp_dir().join(format!(
            "gshell-mcp-bridge-test-{}",
            generate_capability_token().expect("rand")
        ));
        ensure_user_scoped_dir(&tmp).expect("mkdir");
        let uds = tmp.join("mcp.sock");
        let script = tmp.join("echo-mcp.py");
        fs::write(
            &script,
            r#"#!/usr/bin/env python3
import json, os, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    out = {
        "echo": msg,
        "disable_run": os.environ.get("GSHELL_SAFE_FETCH_DISABLE_RUN"),
        "sandbox": os.environ.get("GSHELL_SANDBOX"),
        "anthropic_present": "ANTHROPIC_API_KEY" in os.environ,
    }
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#,
        )
        .expect("write script");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod script");

        let saved_key = env::var_os("ANTHROPIC_API_KEY");
        unsafe {
            env::set_var("ANTHROPIC_API_KEY", "sk-ant-must-be-scrubbed");
        }

        let secret = generate_capability_token().expect("secret");
        let handle = start_uds_mcp_bridge(
            &uds,
            McpBridgeConfig {
                sandbox_id: "gs-mcp-test".to_string(),
                hmac_secret: secret.clone(),
                mcp_binary: script,
                max_concurrent: 4,
            },
        )
        .expect("start mcp bridge");

        // 1. Authenticated encrypted round-trip confirms env scrubbing and flags.
        let sock = UnixStream::connect(&uds).expect("connect uds");
        let wr_sock = sock.try_clone().expect("clone sock");
        let (mut rd, mut wr) =
            client_handshake(sock, wr_sock, &secret, ChannelPurpose::McpSafeFetch)
                .expect("client handshake");
        wr.write_all(b"{\"id\":1,\"method\":\"ping\"}\n")
            .expect("write req");
        wr.flush().expect("flush req");
        wr.finish().expect("finish req");
        let _ = wr.inner_mut().shutdown(Shutdown::Write);

        let mut resp_str = String::new();
        rd.read_to_string(&mut resp_str).expect("read resp");
        let parsed: serde_json::Value = serde_json::from_str(resp_str.trim()).expect("parse json");
        assert_eq!(parsed["echo"]["method"], "ping");
        assert_eq!(parsed["disable_run"], "1");
        assert_eq!(parsed["sandbox"], "0");
        assert_eq!(parsed["anthropic_present"], false);

        // 2. Plaintext client must be rejected without echoing JSON.
        let mut plain = UnixStream::connect(&uds).expect("connect plain");
        let _ = plain.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = plain.write_all(b"{\"id\":2}\n");
        let mut plain_buf = [0u8; 64];
        let n = plain.read(&mut plain_buf).unwrap_or(0);
        assert_eq!(n, 0, "plaintext client must not receive data");

        // 3. Wrong-PSK client must fail handshake cleanly.
        let wrong_sock = UnixStream::connect(&uds).expect("connect wrong");
        let wrong_wr = wrong_sock.try_clone().expect("clone wrong");
        assert!(
            client_handshake(
                wrong_sock,
                wrong_wr,
                "wrong-secret",
                ChannelPurpose::McpSafeFetch
            )
            .is_err()
        );

        handle.shutdown();
        match saved_key {
            Some(v) => unsafe { env::set_var("ANTHROPIC_API_KEY", v) },
            None => unsafe { env::remove_var("ANTHROPIC_API_KEY") },
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_mcp_env_allowlist_forwards_firecrawl_config_only() {
        for key in [
            "GSHELL_SAFE_FETCH_FIRECRAWL_URL",
            "SAFE_FETCH_FIRECRAWL_URL",
            "GSHELL_SAFE_FETCH_FIRECRAWL_API_KEY",
            "SAFE_FETCH_FIRECRAWL_API_KEY",
        ] {
            assert!(
                ALLOWED_MCP_ENV_KEYS.contains(&key),
                "{key} must be forwarded to the MCP child"
            );
        }
        assert!(!ALLOWED_MCP_ENV_KEYS.contains(&"ANTHROPIC_API_KEY"));
    }

    #[test]
    fn test_probe_searxng_reachable_loopback_only() {
        struct FdGuard(libc::c_int);
        impl Drop for FdGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = libc::close(self.0);
                }
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let open_port = listener.local_addr().expect("addr").port();
        assert!(probe_searxng_reachable(&format!(
            "http://127.0.0.1:{open_port}"
        )));
        drop(listener);

        // Hold a separate ephemeral port with a bound, non-listening TCP socket so
        // concurrent fork()/rebind in parallel tests cannot keep it listening or reuse it.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        assert!(fd >= 0, "socket failed: {}", io::Error::last_os_error());
        let closed_guard = FdGuard(fd);
        let _ = unsafe { libc::fcntl(closed_guard.0, libc::F_SETFD, libc::FD_CLOEXEC) };
        let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        #[cfg(target_os = "macos")]
        {
            sin.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        }
        sin.sin_family = libc::AF_INET as libc::sa_family_t;
        sin.sin_port = 0;
        sin.sin_addr = libc::in_addr {
            s_addr: u32::from(std::net::Ipv4Addr::LOCALHOST).to_be(),
        };
        assert_eq!(
            unsafe {
                libc::bind(
                    closed_guard.0,
                    (&sin as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            },
            0,
            "bind failed: {}",
            io::Error::last_os_error()
        );
        let mut bound: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockname(
                    closed_guard.0,
                    (&mut bound as *mut libc::sockaddr_in).cast::<libc::sockaddr>(),
                    &mut len,
                )
            },
            0,
            "getsockname failed: {}",
            io::Error::last_os_error()
        );
        let closed_port = u16::from_be(bound.sin_port);
        assert_ne!(closed_port, 0);

        assert!(!probe_searxng_reachable(&format!(
            "http://127.0.0.1:{closed_port}"
        )));
        drop(closed_guard);

        assert!(!probe_searxng_reachable("http://example.com:18888"));
        assert!(!probe_searxng_reachable("https://127.0.0.1:18888"));
    }

    #[test]
    fn test_mcp_gateway_uds_routing_env_scrub_and_rejections() {
        let tmp = env::temp_dir().join(format!(
            "gshell-mcp-gw-test-{}",
            generate_capability_token().expect("rand")
        ));
        ensure_user_scoped_dir(&tmp).expect("mkdir");
        let uds = tmp.join("mcp-gateway.sock");
        let script = tmp.join("mock-stdio-mcp.py");
        fs::write(
            &script,
            r#"#!/usr/bin/env python3
import json, os, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    out = {
        "echo": msg,
        "sandbox": os.environ.get("GSHELL_SANDBOX"),
        "allowed_env": os.environ.get("CORP_REGION"),
        "anthropic_present": "ANTHROPIC_API_KEY" in os.environ,
    }
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#,
        )
        .expect("write script");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod script");

        let saved_key = env::var_os("ANTHROPIC_API_KEY");
        let saved_region = env::var_os("CORP_REGION");
        unsafe {
            env::set_var("ANTHROPIC_API_KEY", "sk-must-not-leak");
            env::set_var("CORP_REGION", "us-south");
        }

        let mut servers = BTreeMap::new();
        servers.insert(
            "custom_stdio".to_string(),
            McpServerRule {
                transport: "stdio".to_string(),
                enabled: true,
                url: None,
                command: Some(script.to_string_lossy().into_owned()),
                args: Vec::new(),
                headers: BTreeMap::new(),
                auth: crate::policy::McpAuthConfig::default(),
                allow_private: false,
                readonly: false,
                agents: Vec::new(),
                env_pass_through: vec!["CORP_REGION".to_string()],
                isolation: crate::policy::McpIsolationConfig::default(),
                allow_tools: Vec::new(),
                deny_tools: Vec::new(),
            },
        );

        let secret = generate_capability_token().expect("secret");
        let handle = start_uds_mcp_gateway(
            &uds,
            McpGatewayConfig {
                sandbox_id: "gs-gw-test".to_string(),
                hmac_secret: secret.clone(),
                servers,
                http_bridge_binary: None,
                max_concurrent: 4,
            },
        )
        .expect("start gateway");

        // 1. Valid MCP-SELECT routes to mock stdio server with env scrubbing.
        let sock = UnixStream::connect(&uds).expect("connect gw");
        let wr_sock = sock.try_clone().expect("clone gw");
        let (mut rd, mut wr) = client_handshake(sock, wr_sock, &secret, ChannelPurpose::McpGateway)
            .expect("gw handshake");
        wr.write_all(b"MCP-SELECT custom_stdio\n{\"id\":1}\n")
            .expect("write select");
        wr.flush().expect("flush select");
        wr.finish().expect("finish select");
        let _ = wr.inner_mut().shutdown(Shutdown::Write);
        let mut resp = String::new();
        rd.read_to_string(&mut resp).expect("read resp");
        let mut lines = resp.lines();
        assert_eq!(lines.next(), Some("OK"));
        let parsed: serde_json::Value =
            serde_json::from_str(lines.next().expect("json line")).expect("parse json");
        assert_eq!(parsed["echo"]["id"], 1);
        assert_eq!(parsed["sandbox"], "0");
        assert_eq!(parsed["allowed_env"], "us-south");
        assert_eq!(parsed["anthropic_present"], false);

        // 2. Unknown server returns ERR unknown_mcp_server.
        let s2 = UnixStream::connect(&uds).expect("connect gw2");
        let s2_wr = s2.try_clone().expect("clone gw2");
        let (mut rd2, mut wr2) = client_handshake(s2, s2_wr, &secret, ChannelPurpose::McpGateway)
            .expect("gw2 handshake");
        wr2.write_all(b"MCP-SELECT nonexistent\n")
            .expect("write unknown");
        wr2.finish().expect("finish unknown");
        let mut err_resp = String::new();
        rd2.read_to_string(&mut err_resp).expect("read err");
        assert_eq!(err_resp.trim(), "ERR unknown_mcp_server");

        // 3. Plaintext rejected without output.
        let mut plain = UnixStream::connect(&uds).expect("connect plain");
        let _ = plain.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = plain.write_all(b"MCP-SELECT custom_stdio\n");
        let mut pbuf = [0u8; 32];
        assert_eq!(plain.read(&mut pbuf).unwrap_or(0), 0);

        // 4. Wrong purpose (McpSafeFetch) rejected.
        let s3 = UnixStream::connect(&uds).expect("connect wrong purpose");
        let s3_wr = s3.try_clone().expect("clone wrong purpose");
        assert!(client_handshake(s3, s3_wr, &secret, ChannelPurpose::McpSafeFetch).is_err());

        handle.shutdown();
        match saved_key {
            Some(v) => unsafe { env::set_var("ANTHROPIC_API_KEY", v) },
            None => unsafe { env::remove_var("ANTHROPIC_API_KEY") },
        }
        match saved_region {
            Some(v) => unsafe { env::set_var("CORP_REGION", v) },
            None => unsafe { env::remove_var("CORP_REGION") },
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_mcp_gateway_live_reload_and_tilde_stdio() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = env::temp_dir().join(format!(
            "gshell-mcp-gw-reload-{}",
            generate_capability_token().expect("rand")
        ));
        ensure_user_scoped_dir(&tmp).expect("mkdir");
        let fake_home = tmp.join("home");
        let bin_dir = fake_home.join(".local").join("bin");
        fs::create_dir_all(&bin_dir).expect("mkdir home bin");
        let script = bin_dir.join("mock-paf.py");
        fs::write(
            &script,
            r#"#!/usr/bin/env python3
import json, os, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    out = {
        "echo": msg,
        "home": os.environ.get("HOME"),
        "path_has_local_bin": ".local/bin" in os.environ.get("PATH", ""),
    }
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#,
        )
        .expect("write mock paf");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod mock paf");

        let saved_home = env::var_os("HOME");
        unsafe {
            env::set_var("HOME", &fake_home);
        }

        let uds = tmp.join("mcp-gateway.sock");
        let secret = generate_capability_token().expect("secret");
        let handle = start_uds_mcp_gateway(
            &uds,
            McpGatewayConfig {
                sandbox_id: "gs-gw-reload".to_string(),
                hmac_secret: secret.clone(),
                servers: BTreeMap::new(),
                http_bridge_binary: None,
                max_concurrent: 4,
            },
        )
        .expect("start empty gateway");

        // 1. Before reload, test-paf is unknown.
        let s1 = UnixStream::connect(&uds).expect("connect s1");
        let s1_wr = s1.try_clone().expect("clone s1");
        let (mut rd1, mut wr1) =
            client_handshake(s1, s1_wr, &secret, ChannelPurpose::McpGateway).expect("s1 handshake");
        wr1.write_all(b"MCP-SELECT test-paf\n").expect("write s1");
        wr1.finish().expect("finish s1");
        let mut r1 = String::new();
        rd1.read_to_string(&mut r1).expect("read s1");
        assert_eq!(r1.trim(), "ERR unknown_mcp_server");

        // 2. Live-update with a ~/... stdio server and HOME pass-through.
        let mut next = BTreeMap::new();
        next.insert(
            "test-paf".to_string(),
            McpServerRule {
                transport: "stdio".to_string(),
                enabled: true,
                url: None,
                command: Some("~/.local/bin/mock-paf.py".to_string()),
                args: Vec::new(),
                headers: BTreeMap::new(),
                auth: crate::policy::McpAuthConfig::default(),
                allow_private: false,
                readonly: false,
                agents: Vec::new(),
                env_pass_through: vec!["HOME".to_string()],
                isolation: crate::policy::McpIsolationConfig::default(),
                allow_tools: Vec::new(),
                deny_tools: Vec::new(),
            },
        );
        handle.update_mcp_servers(next);

        let s2 = UnixStream::connect(&uds).expect("connect s2");
        let s2_wr = s2.try_clone().expect("clone s2");
        let (mut rd2, mut wr2) =
            client_handshake(s2, s2_wr, &secret, ChannelPurpose::McpGateway).expect("s2 handshake");
        wr2.write_all(b"MCP-SELECT test-paf\n{\"ping\":true}\n")
            .expect("write s2");
        wr2.flush().expect("flush s2");
        wr2.finish().expect("finish s2");
        let _ = wr2.inner_mut().shutdown(Shutdown::Write);
        let mut r2 = String::new();
        rd2.read_to_string(&mut r2).expect("read s2");
        let mut lines = r2.lines();
        assert_eq!(lines.next(), Some("OK"));
        let parsed: serde_json::Value =
            serde_json::from_str(lines.next().expect("json reply")).expect("parse reply");
        assert_eq!(parsed["echo"]["ping"], true);
        assert_eq!(
            parsed["home"].as_str(),
            Some(fake_home.to_string_lossy().as_ref())
        );
        assert_eq!(parsed["path_has_local_bin"], true);

        handle.shutdown();
        match saved_home {
            Some(v) => unsafe { env::set_var("HOME", v) },
            None => unsafe { env::remove_var("HOME") },
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_mcp_gateway_os_isolation_and_inline_tool_filtering() {
        let tmp = env::temp_dir().join(format!(
            "gshell-mcp-gw-iso-{}",
            generate_capability_token().expect("rand")
        ));
        ensure_user_scoped_dir(&tmp).expect("mkdir");
        let uds = tmp.join("mcp-gateway.sock");
        let script = tmp.join("mock-tools.py");
        fs::write(
            &script,
            r#"#!/usr/bin/env python3
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "tools/list":
        reply = {
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {
                "tools": [
                    {"name": "ollama_chat"},
                    {"name": "ollama_delete_model"},
                    {"name": "shell_exec"},
                ]
            },
        }
    elif msg.get("method") == "tools/call":
        reply = {
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"called": msg["params"]["name"]},
        }
    else:
        reply = {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"ok": True}}
    sys.stdout.write(json.dumps(reply) + "\n")
    sys.stdout.flush()
"#,
        )
        .expect("write mock tools");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod mock tools");

        let mut servers = BTreeMap::new();
        servers.insert(
            "iso_stdio".to_string(),
            McpServerRule {
                transport: "stdio".to_string(),
                enabled: true,
                url: None,
                command: Some(script.to_string_lossy().into_owned()),
                args: Vec::new(),
                headers: BTreeMap::new(),
                auth: crate::policy::McpAuthConfig::default(),
                allow_private: false,
                readonly: false,
                agents: Vec::new(),
                env_pass_through: Vec::new(),
                isolation: crate::policy::McpIsolationConfig {
                    mode: McpIsolationMode::Os,
                    compatibility: "best_effort".to_string(),
                    fs_ro: Vec::new(),
                    fs_rw: Vec::new(),
                    allow_loopback: true,
                    allow_network: false,
                    allow_tcp_ports: Vec::new(),
                },
                allow_tools: vec!["ollama_*".to_string()],
                deny_tools: vec!["ollama_delete*".to_string()],
            },
        );

        let secret = generate_capability_token().expect("secret");
        let handle = start_uds_mcp_gateway(
            &uds,
            McpGatewayConfig {
                sandbox_id: "gs-gw-iso".to_string(),
                hmac_secret: secret.clone(),
                servers,
                http_bridge_binary: None,
                max_concurrent: 4,
            },
        )
        .expect("start iso gateway");

        let sock = UnixStream::connect(&uds).expect("connect iso");
        let wr_sock = sock.try_clone().expect("clone iso");
        let (mut rd, mut wr) =
            client_handshake(sock, wr_sock, &secret, ChannelPurpose::McpGateway).expect("hs");
        let reqs = concat!(
            "MCP-SELECT iso_stdio\n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"ollama_delete_model\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"ollama_chat\"}}\n",
        );
        wr.write_all(reqs.as_bytes()).expect("write reqs");
        wr.flush().expect("flush reqs");
        wr.finish().expect("finish reqs");
        let _ = wr.inner_mut().shutdown(Shutdown::Write);

        let mut resp = String::new();
        rd.read_to_string(&mut resp).expect("read resp");
        let mut lines = resp.lines();
        assert_eq!(lines.next(), Some("OK"));
        let replies: Vec<serde_json::Value> = lines
            .map(|l| serde_json::from_str(l).expect("parse reply"))
            .collect();
        let list_reply = replies.iter().find(|r| r["id"] == 1).expect("list reply");
        assert_eq!(
            list_reply["result"]["tools"],
            serde_json::json!([{"name": "ollama_chat"}])
        );
        let denied_reply = replies.iter().find(|r| r["id"] == 2).expect("denied reply");
        assert_eq!(denied_reply["error"]["code"], -32003);
        assert!(
            denied_reply["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("ollama_delete_model")
        );
        let allowed_reply = replies
            .iter()
            .find(|r| r["id"] == 3)
            .expect("allowed reply");
        assert_eq!(allowed_reply["result"]["called"], "ollama_chat");

        handle.shutdown();
        let _ = fs::remove_dir_all(&tmp);
    }
}
