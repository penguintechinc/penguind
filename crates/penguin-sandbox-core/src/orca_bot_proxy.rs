//! Host-side Orca bot runtime RPC proxy and MCP execution bridge over `GSHELL_ENC_V1`.
//!
//! Activates strictly for Orca bot sessions. Keeps host `orca-runtime.json`
//! (`authToken`), `ORCA_BOT_TOOLS_TOKEN`, and `ORCA_MCP_TOKEN` off the guest
//! while forwarding policy-allowlisted connector RPCs and executing `orca mcp
//! connect`/`exec` on the host.

use crate::peer_cred::{ensure_user_scoped_dir, verify_uds_peer_same_user};
use crate::policy::OrcaBotPolicy;
use crate::proxy::AuditEvent;
use crate::secure_channel::{ChannelPurpose, server_handshake};
use crate::telemetry::unix_time_secs;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const DEFAULT_MAX_RPC_CONCURRENT: usize = 32;
const DEFAULT_MAX_MCP_CONCURRENT: usize = 16;
const MAX_RPC_LINE_BYTES: usize = 16 * 1024 * 1024;
const MAX_MCP_REQ_BYTES: usize = 16 * 1024;
const STREAM_BUF_SIZE: usize = 8192;
const MAX_AUDIT_EVENTS: usize = 4096;

/// Curated host environment keys passed to host-executed `orca mcp connect`/`exec`.
const ALLOWED_MCP_HOST_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "XDG_RUNTIME_DIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
    "NODE_EXTRA_CA_CERTS",
];

/// Host-only Orca bot session context passed to `gshelld` over control IPC.
///
/// Secret token fields (`bot_tools_token`, `mcp_token`, `session_tool_token`)
/// remain strictly on the host and must never enter `SandboxRecord`, audit logs,
/// or guest environment variables.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrcaBotSessionContext {
    /// Host Orca configuration directory containing `orca-runtime.json`.
    pub user_data_path: String,
    /// Optional explicit host path to the Orca CLI binary (`orca-ide`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub real_cli_path: Option<String>,
    /// Host workspace directory used as `cwd` for host-executed `orca mcp` commands.
    pub workdir: String,
    /// Optional Orca workspace identifier (`ORCA_WORKSPACE_ID`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Optional Orca agent session identifier (`ORCA_AGENT_SESSION_ID`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_session_id: Option<String>,
    /// Host-only `ORCA_BOT_TOOLS_TOKEN`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_tools_token: Option<String>,
    /// Host-only `ORCA_MCP_TOKEN`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_token: Option<String>,
    /// Host-only `ORCA_AGENT_SESSION_TOOL_TOKEN`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_tool_token: Option<String>,
    /// Optional `ORCA_RUNTIME_SOURCE_ID`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_source_id: Option<String>,
    /// Optional `ORCA_RUNTIME_SOURCE_INCARNATION`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_source_incarnation: Option<String>,
    /// Optional `ORCA_RUNTIME_SOURCE_PROFILE_PATH`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_source_profile_path: Option<String>,
}

/// Host Orca daemon metadata parsed from `<user_data_path>/orca-runtime.json`.
#[derive(Clone, PartialEq, Eq)]
pub struct HostOrcaRuntime {
    /// Active Orca runtime instance identifier.
    pub runtime_id: String,
    /// Host-only daemon authentication token (never logged or forwarded to guest).
    pub auth_token: String,
    /// Local Unix socket endpoint exposed by the host Orca daemon.
    pub unix_endpoint: PathBuf,
}

/// Reads `<user_data_path>/orca-runtime.json` without logging sensitive tokens.
pub fn read_host_orca_runtime(user_data_path: &Path) -> Result<HostOrcaRuntime, String> {
    let runtime_file = user_data_path.join("orca-runtime.json");
    let raw = fs::read_to_string(&runtime_file)
        .map_err(|e| format!("failed reading {}: {e}", runtime_file.display()))?;
    let doc: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("failed parsing {}: {e}", runtime_file.display()))?;
    let runtime_id = doc
        .get("runtimeId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "orca-runtime.json missing runtimeId".to_string())?
        .to_string();
    let auth_token = doc
        .get("authToken")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "orca-runtime.json missing authToken".to_string())?
        .to_string();

    let mut endpoint: Option<String> = None;
    if let Some(arr) = doc.get("transports").and_then(Value::as_array) {
        for item in arr {
            if item.get("kind").and_then(Value::as_str) == Some("unix")
                && let Some(ep) = item.get("endpoint").and_then(Value::as_str)
                && !ep.trim().is_empty()
            {
                endpoint = Some(ep.trim().to_string());
                break;
            }
        }
    }
    if endpoint.is_none()
        && let Some(t) = doc.get("transport").and_then(Value::as_object)
        && t.get("kind").and_then(Value::as_str) == Some("unix")
        && let Some(ep) = t.get("endpoint").and_then(Value::as_str)
        && !ep.trim().is_empty()
    {
        endpoint = Some(ep.trim().to_string());
    }
    let ep =
        endpoint.ok_or_else(|| "orca-runtime.json missing unix transport endpoint".to_string())?;
    Ok(HostOrcaRuntime {
        runtime_id,
        auth_token,
        unix_endpoint: PathBuf::from(ep),
    })
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
}

/// Resolves the host Orca CLI executable (`orca-ide` or explicit shim path).
pub fn find_host_orca_cli(
    explicit: Option<&str>,
    user_data_path: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if is_executable_file(&p) {
            return Some(p);
        }
    }
    for fixed in [
        "/opt/Orca/resources/bin/orca-ide",
        "/Applications/Orca.app/Contents/Resources/bin/orca-ide",
    ] {
        let p = PathBuf::from(fixed);
        if is_executable_file(&p) {
            return Some(p);
        }
    }
    if let Some(udp) = user_data_path {
        let shim = udp.join("linux-orca-cli-shim").join("orca");
        if is_executable_file(&shim) {
            return Some(shim);
        }
    }
    if let Some(path_env) = env::var_os("PATH") {
        for dir in env::split_paths(&path_env) {
            let cand = dir.join("orca-ide");
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

fn is_valid_bot_mcp_token(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && !raw.starts_with('-')
        && !raw.contains("..")
        && raw
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
}

/// Validates a bot MCP server identifier passed to host `orca mcp connect`/`exec`.
pub fn is_valid_bot_mcp_id(id: &str) -> bool {
    is_valid_bot_mcp_token(id)
}

/// Validates an agent name passed to host `orca mcp connect`/`exec --agent`.
pub fn is_valid_bot_mcp_agent(agent: &str) -> bool {
    is_valid_bot_mcp_token(agent)
}

/// Validates an optional workspace identifier passed to host `orca mcp connect`/`exec --workspace`.
pub fn is_valid_bot_mcp_workspace(ws: &str) -> bool {
    is_valid_bot_mcp_token(ws)
}

trait StreamCloneShutdown: Read + Write + Send + 'static {
    fn try_clone_raw(&self) -> io::Result<Self>
    where
        Self: Sized;
    fn shutdown_raw(&self, how: Shutdown) -> io::Result<()>;
}

impl StreamCloneShutdown for UnixStream {
    fn try_clone_raw(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn shutdown_raw(&self, how: Shutdown) -> io::Result<()> {
        self.shutdown(how)
    }
}

impl StreamCloneShutdown for TcpStream {
    fn try_clone_raw(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn shutdown_raw(&self, how: Shutdown) -> io::Result<()> {
        self.shutdown(how)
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

fn read_line_bounded<R: Read>(reader: &mut R, max_bytes: usize) -> io::Result<Option<String>> {
    let mut out = Vec::with_capacity(256);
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

fn redact_secrets(mut text: String, secrets: &[&str]) -> String {
    for secret in secrets {
        if !secret.is_empty() {
            text = text.replace(secret, "[REDACTED]");
        }
    }
    text
}

/// Configuration for the host-side Orca bot runtime RPC proxy listener.
#[derive(Clone)]
pub struct OrcaBotRpcConfig {
    /// Sandbox identifier recorded in audit logs and tracing spans.
    pub sandbox_id: String,
    /// Shared per-sandbox HMAC secret for `GSHELL_ENC_V1`.
    pub hmac_secret: String,
    /// Live-reloadable Orca bot policy rules.
    pub policy: OrcaBotPolicy,
    /// Host Orca config directory containing `orca-runtime.json`.
    pub user_data_path: PathBuf,
    /// Initial `runtimeId` advertised to the sandbox (normalized across host Orca restarts).
    pub initial_runtime_id: String,
}

/// Lifecycle handle for a running Orca bot RPC proxy listener.
pub struct OrcaBotRpcHandle {
    uds_path: Option<PathBuf>,
    tcp_addr: Option<SocketAddr>,
    stop: Arc<AtomicBool>,
    policy_slot: Arc<RwLock<OrcaBotPolicy>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl OrcaBotRpcHandle {
    /// Returns the bound Unix socket path if started on UDS.
    pub fn uds_path(&self) -> Option<&Path> {
        self.uds_path.as_deref()
    }

    /// Returns the bound loopback TCP address if started on TCP.
    pub fn local_tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp_addr
    }

    /// Hot-swaps the active [`OrcaBotPolicy`] without interrupting active connections.
    pub fn update_policy(&self, next: OrcaBotPolicy) {
        let mut guard = self.policy_slot.write().unwrap_or_else(|e| e.into_inner());
        *guard = next;
    }

    /// Stops accepting new RPC connections and joins the listener thread.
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

impl Drop for OrcaBotRpcHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn write_rpc_error<W: Write>(
    writer: &mut W,
    id: &str,
    code: &str,
    message: &str,
    runtime_id: &str,
) -> io::Result<()> {
    let payload = json!({
        "id": id,
        "ok": false,
        "error": {
            "code": code,
            "message": message,
        },
        "_meta": {
            "runtimeId": runtime_id,
        }
    });
    let mut line = serde_json::to_vec(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    line.push(b'\n');
    writer.write_all(&line)?;
    writer.flush()
}

fn handle_orca_bot_rpc_conn<S: StreamCloneShutdown>(
    stream: S,
    sandbox_id: String,
    hmac_secret: String,
    policy_slot: Arc<RwLock<OrcaBotPolicy>>,
    user_data_path: PathBuf,
    initial_runtime_id: String,
    audit_log: Option<Arc<Mutex<Vec<AuditEvent>>>>,
) {
    let Ok(wr_stream) = stream.try_clone_raw() else {
        return;
    };
    let (mut client_rd, mut client_wr) = match server_handshake(
        stream,
        wr_stream,
        &hmac_secret,
        ChannelPurpose::OrcaBotRpc,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            tracing::warn!(sandbox_id = %sandbox_id, error = %err, "orca-bot RPC handshake failed");
            return;
        }
    };

    let mut upstream_ep: Option<PathBuf> = None;
    let mut upstream_rd: Option<BufReader<UnixStream>> = None;
    let mut upstream_wr: Option<UnixStream> = None;

    while let Ok(Some(raw_line)) = read_line_bounded(&mut client_rd, MAX_RPC_LINE_BYTES) {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut req_val: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let _ = write_rpc_error(
                    &mut client_wr,
                    "",
                    "invalid_request",
                    &format!("invalid JSON request: {err}"),
                    &initial_runtime_id,
                );
                continue;
            }
        };
        let Some(req_obj) = req_val.as_object_mut() else {
            let _ = write_rpc_error(
                &mut client_wr,
                "",
                "invalid_request",
                "RPC request must be a JSON object",
                &initial_runtime_id,
            );
            continue;
        };
        let req_id = req_obj
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let method = req_obj
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let allowed = policy_slot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_method_allowed(&method);
        if !allowed {
            let msg = format!("gshell orca-bot proxy denied RPC method '{method}'");
            tracing::warn!(sandbox_id = %sandbox_id, method = %method, "orca-bot RPC denied by policy");
            record_audit(
                &audit_log,
                AuditEvent {
                    ts_secs: unix_time_secs(),
                    sandbox_id: sandbox_id.clone(),
                    target_host: format!("orca-bot:{method}"),
                    target_port: 0,
                    sni: None,
                    resolved_ip: None,
                    binary_path: None,
                    allowed: false,
                    matched_rule: None,
                    reason: "orca_bot_method_denied".to_string(),
                },
            );
            if write_rpc_error(
                &mut client_wr,
                &req_id,
                "permission_denied",
                &msg,
                &initial_runtime_id,
            )
            .is_err()
            {
                break;
            }
            continue;
        }

        let runtime = match read_host_orca_runtime(&user_data_path) {
            Ok(rt) => rt,
            Err(err) => {
                tracing::warn!(sandbox_id = %sandbox_id, method = %method, error = %err, "orca-bot runtime unavailable");
                record_audit(
                    &audit_log,
                    AuditEvent {
                        ts_secs: unix_time_secs(),
                        sandbox_id: sandbox_id.clone(),
                        target_host: format!("orca-bot:{method}"),
                        target_port: 0,
                        sni: None,
                        resolved_ip: None,
                        binary_path: None,
                        allowed: false,
                        matched_rule: None,
                        reason: "runtime_unavailable".to_string(),
                    },
                );
                if write_rpc_error(
                    &mut client_wr,
                    &req_id,
                    "runtime_unavailable",
                    &err,
                    &initial_runtime_id,
                )
                .is_err()
                {
                    break;
                }
                continue;
            }
        };

        req_obj.insert(
            "authToken".to_string(),
            Value::String(runtime.auth_token.clone()),
        );
        let mut out_bytes = match serde_json::to_vec(&req_val) {
            Ok(b) => b,
            Err(err) => {
                if write_rpc_error(
                    &mut client_wr,
                    &req_id,
                    "internal_error",
                    &format!("failed serializing RPC request: {err}"),
                    &initial_runtime_id,
                )
                .is_err()
                {
                    break;
                }
                continue;
            }
        };
        out_bytes.push(b'\n');

        let mut sent = false;
        let mut last_err = String::new();
        for attempt in 0..2 {
            let need_connect = attempt > 0
                || upstream_rd.is_none()
                || upstream_wr.is_none()
                || upstream_ep.as_deref() != Some(runtime.unix_endpoint.as_path());
            if need_connect {
                match UnixStream::connect(&runtime.unix_endpoint) {
                    Ok(sock) => {
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(60)));
                        let _ = sock.set_write_timeout(Some(Duration::from_secs(15)));
                        match sock.try_clone() {
                            Ok(wr) => {
                                upstream_rd = Some(BufReader::new(sock));
                                upstream_wr = Some(wr);
                                upstream_ep = Some(runtime.unix_endpoint.clone());
                            }
                            Err(err) => {
                                last_err = format!("failed cloning Orca daemon socket: {err}");
                                break;
                            }
                        }
                    }
                    Err(err) => {
                        last_err = format!(
                            "failed connecting to Orca daemon socket {}: {err}",
                            runtime.unix_endpoint.display()
                        );
                        break;
                    }
                }
            }
            if let Some(wr) = upstream_wr.as_mut() {
                if let Err(err) = wr.write_all(&out_bytes).and_then(|()| wr.flush()) {
                    last_err = format!("failed writing to Orca daemon: {err}");
                    upstream_rd = None;
                    upstream_wr = None;
                    continue;
                }
                sent = true;
                break;
            }
        }

        if !sent {
            if write_rpc_error(
                &mut client_wr,
                &req_id,
                "runtime_unavailable",
                &last_err,
                &initial_runtime_id,
            )
            .is_err()
            {
                break;
            }
            continue;
        }

        tracing::info!(sandbox_id = %sandbox_id, method = %method, "orca-bot RPC allowed");
        record_audit(
            &audit_log,
            AuditEvent {
                ts_secs: unix_time_secs(),
                sandbox_id: sandbox_id.clone(),
                target_host: format!("orca-bot:{method}"),
                target_port: 0,
                sni: None,
                resolved_ip: None,
                binary_path: None,
                allowed: true,
                matched_rule: Some("orca_bot".to_string()),
                reason: "allowed".to_string(),
            },
        );

        let mut got_response = false;
        let mut client_write_failed = false;
        if let Some(rd) = upstream_rd.as_mut() {
            loop {
                match read_line_bounded(rd, MAX_RPC_LINE_BYTES) {
                    Ok(Some(resp_line)) => {
                        let resp_trim = resp_line.trim();
                        if resp_trim.is_empty() {
                            continue;
                        }
                        if let Ok(mut resp_val) = serde_json::from_str::<Value>(resp_trim) {
                            let is_keepalive = resp_val
                                .get("_keepalive")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            if is_keepalive {
                                let mut frame = resp_trim.as_bytes().to_vec();
                                frame.push(b'\n');
                                if client_wr.write_all(&frame).is_err()
                                    || client_wr.flush().is_err()
                                {
                                    client_write_failed = true;
                                    break;
                                }
                                continue;
                            }
                            if !initial_runtime_id.is_empty()
                                && let Some(meta) =
                                    resp_val.get_mut("_meta").and_then(Value::as_object_mut)
                                && meta.get("runtimeId").and_then(Value::as_str)
                                    != Some(initial_runtime_id.as_str())
                            {
                                meta.insert(
                                    "runtimeId".to_string(),
                                    Value::String(initial_runtime_id.clone()),
                                );
                            }
                            let resp_id = resp_val.get("id").and_then(Value::as_str).unwrap_or("");
                            let mut frame = match serde_json::to_vec(&resp_val) {
                                Ok(b) => b,
                                Err(_) => resp_trim.as_bytes().to_vec(),
                            };
                            frame.push(b'\n');
                            if client_wr.write_all(&frame).is_err() || client_wr.flush().is_err() {
                                client_write_failed = true;
                                break;
                            }
                            if req_id.is_empty() || resp_id == req_id {
                                got_response = true;
                                break;
                            }
                        } else {
                            let mut frame = resp_trim.as_bytes().to_vec();
                            frame.push(b'\n');
                            if client_wr.write_all(&frame).is_err() || client_wr.flush().is_err() {
                                client_write_failed = true;
                                break;
                            }
                            got_response = true;
                            break;
                        }
                    }
                    Ok(None) | Err(_) => {
                        upstream_rd = None;
                        upstream_wr = None;
                        break;
                    }
                }
            }
        }
        if client_write_failed {
            break;
        }
        if !got_response
            && write_rpc_error(
                &mut client_wr,
                &req_id,
                "runtime_unavailable",
                "Orca daemon closed connection before replying",
                &initial_runtime_id,
            )
            .is_err()
        {
            break;
        }
    }

    let _ = client_wr.finish();
}

/// Starts a per-sandbox `0600` UDS Orca bot RPC proxy listener in a `0700` dir.
pub fn start_uds_orca_bot_rpc_bridge(
    uds_path: &Path,
    cfg: OrcaBotRpcConfig,
    audit_log: Option<Arc<Mutex<Vec<AuditEvent>>>>,
) -> Result<OrcaBotRpcHandle, String> {
    let parent = uds_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .ok_or_else(|| {
            format!(
                "orca-bot RPC UDS {} missing parent directory",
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
    let policy_t = Arc::clone(&policy_slot);
    let active = Arc::new(AtomicUsize::new(0));
    let uds_owned = uds_path.to_path_buf();

    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_t.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = incoming else {
                continue;
            };
            if let Err(err) = verify_uds_peer_same_user(&stream) {
                tracing::warn!(sandbox_id = %cfg.sandbox_id, error = %err, "rejected orca-bot RPC UDS peer");
                continue;
            }
            if active.fetch_add(1, Ordering::SeqCst) >= DEFAULT_MAX_RPC_CONCURRENT {
                active.fetch_sub(1, Ordering::SeqCst);
                tracing::warn!(sandbox_id = %cfg.sandbox_id, "orca-bot RPC concurrency limit reached");
                continue;
            }
            let active_c = Arc::clone(&active);
            let sid = cfg.sandbox_id.clone();
            let secret = cfg.hmac_secret.clone();
            let pol = Arc::clone(&policy_t);
            let udp = cfg.user_data_path.clone();
            let init_rt = cfg.initial_runtime_id.clone();
            let audit_c = audit_log.clone();
            thread::spawn(move || {
                handle_orca_bot_rpc_conn(stream, sid, secret, pol, udp, init_rt, audit_c);
                active_c.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    Ok(OrcaBotRpcHandle {
        uds_path: Some(uds_owned),
        tcp_addr: None,
        stop,
        policy_slot,
        thread: Mutex::new(Some(handle)),
    })
}

/// Starts a per-sandbox loopback TCP Orca bot RPC proxy listener (for macOS/HVF).
pub fn start_tcp_orca_bot_rpc_bridge(
    bind_addr: SocketAddr,
    cfg: OrcaBotRpcConfig,
    audit_log: Option<Arc<Mutex<Vec<AuditEvent>>>>,
) -> Result<OrcaBotRpcHandle, String> {
    let listener =
        TcpListener::bind(bind_addr).map_err(|e| format!("failed binding TCP {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed querying local addr: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_t = Arc::clone(&stop);
    let policy_slot = Arc::new(RwLock::new(cfg.policy));
    let policy_t = Arc::clone(&policy_slot);
    let active = Arc::new(AtomicUsize::new(0));

    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_t.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = incoming else {
                continue;
            };
            if active.fetch_add(1, Ordering::SeqCst) >= DEFAULT_MAX_RPC_CONCURRENT {
                active.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let active_c = Arc::clone(&active);
            let sid = cfg.sandbox_id.clone();
            let secret = cfg.hmac_secret.clone();
            let pol = Arc::clone(&policy_t);
            let udp = cfg.user_data_path.clone();
            let init_rt = cfg.initial_runtime_id.clone();
            let audit_c = audit_log.clone();
            thread::spawn(move || {
                handle_orca_bot_rpc_conn(stream, sid, secret, pol, udp, init_rt, audit_c);
                active_c.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    Ok(OrcaBotRpcHandle {
        uds_path: None,
        tcp_addr: Some(local_addr),
        stop,
        policy_slot,
        thread: Mutex::new(Some(handle)),
    })
}

/// Configuration for the host-side Orca bot MCP execution bridge.
#[derive(Clone)]
pub struct OrcaBotMcpConfig {
    /// Sandbox identifier recorded in audit logs and tracing spans.
    pub sandbox_id: String,
    /// Shared per-sandbox HMAC secret for `GSHELL_ENC_V1`.
    pub hmac_secret: String,
    /// Live-reloadable Orca bot policy rules.
    pub policy: OrcaBotPolicy,
    /// Host-only Orca bot session context containing tokens and workdir.
    pub context: OrcaBotSessionContext,
    /// Resolved host Orca CLI executable (`orca-ide`).
    pub real_cli_path: Option<PathBuf>,
}

/// Lifecycle handle for a running Orca bot MCP execution bridge listener.
pub struct OrcaBotMcpHandle {
    uds_path: Option<PathBuf>,
    tcp_addr: Option<SocketAddr>,
    stop: Arc<AtomicBool>,
    policy_slot: Arc<RwLock<OrcaBotPolicy>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl OrcaBotMcpHandle {
    /// Returns the bound Unix socket path if started on UDS.
    pub fn uds_path(&self) -> Option<&Path> {
        self.uds_path.as_deref()
    }

    /// Returns the bound loopback TCP address if started on TCP.
    pub fn local_tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp_addr
    }

    /// Hot-swaps the active [`OrcaBotPolicy`] without interrupting active MCP streams.
    pub fn update_policy(&self, next: OrcaBotPolicy) {
        let mut guard = self.policy_slot.write().unwrap_or_else(|e| e.into_inner());
        *guard = next;
    }

    /// Stops accepting new MCP connections and joins the listener thread.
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

impl Drop for OrcaBotMcpHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Debug, Deserialize)]
struct OrcaBotMcpRequest {
    #[serde(default)]
    mode: Option<String>,
    id: String,
    agent: String,
    #[serde(default)]
    workspace: Option<String>,
    #[serde(default)]
    outside_workspace: bool,
}

fn write_mcp_err<W: Write>(writer: &mut W, msg: &str) {
    let clean = msg.replace(['\r', '\n'], " ");
    let _ = writer.write_all(format!("ERR {clean}\n").as_bytes());
    let _ = writer.flush();
}

fn handle_orca_bot_mcp_conn<S: StreamCloneShutdown>(
    stream: S,
    sandbox_id: String,
    hmac_secret: String,
    policy_slot: Arc<RwLock<OrcaBotPolicy>>,
    context: OrcaBotSessionContext,
    real_cli_path: Option<PathBuf>,
    audit_log: Option<Arc<Mutex<Vec<AuditEvent>>>>,
) {
    let Ok(wr_stream) = stream.try_clone_raw() else {
        return;
    };
    let (mut client_rd, mut client_wr) = match server_handshake(
        stream,
        wr_stream,
        &hmac_secret,
        ChannelPurpose::OrcaBotMcp,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            tracing::warn!(sandbox_id = %sandbox_id, error = %err, "orca-bot MCP handshake failed");
            return;
        }
    };

    let req_line = match read_line_bounded(&mut client_rd, MAX_MCP_REQ_BYTES) {
        Ok(Some(line)) => line,
        Ok(None) => {
            let _ = client_wr.finish();
            return;
        }
        Err(err) => {
            write_mcp_err(&mut client_wr, &format!("invalid request header: {err}"));
            let _ = client_wr.finish();
            return;
        }
    };

    let req: OrcaBotMcpRequest = match serde_json::from_str(req_line.trim()) {
        Ok(parsed) => parsed,
        Err(err) => {
            write_mcp_err(&mut client_wr, &format!("invalid JSON request: {err}"));
            let _ = client_wr.finish();
            return;
        }
    };

    let mode = req.mode.as_deref().unwrap_or("connect");
    if mode != "connect" && mode != "exec" {
        write_mcp_err(&mut client_wr, "mode must be 'connect' or 'exec'");
        let _ = client_wr.finish();
        return;
    }
    if !is_valid_bot_mcp_id(&req.id) {
        write_mcp_err(&mut client_wr, "invalid MCP server id");
        let _ = client_wr.finish();
        return;
    }
    if !is_valid_bot_mcp_agent(&req.agent) {
        write_mcp_err(&mut client_wr, "invalid agent name");
        let _ = client_wr.finish();
        return;
    }
    if let Some(ref ws) = req.workspace
        && !is_valid_bot_mcp_workspace(ws)
    {
        write_mcp_err(&mut client_wr, "invalid workspace id");
        let _ = client_wr.finish();
        return;
    }

    let allowed = policy_slot
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .is_mcp_id_allowed(&req.id);
    if !allowed {
        tracing::warn!(sandbox_id = %sandbox_id, mcp_id = %req.id, "orca-bot MCP denied by policy");
        record_audit(
            &audit_log,
            AuditEvent {
                ts_secs: unix_time_secs(),
                sandbox_id: sandbox_id.clone(),
                target_host: format!("orca-bot-mcp:{}", req.id),
                target_port: 0,
                sni: None,
                resolved_ip: None,
                binary_path: None,
                allowed: false,
                matched_rule: None,
                reason: "orca_bot_mcp_denied".to_string(),
            },
        );
        write_mcp_err(
            &mut client_wr,
            &format!("gshell orca-bot policy denied MCP server '{}'", req.id),
        );
        let _ = client_wr.finish();
        return;
    }

    let cli_path = match real_cli_path.or_else(|| {
        find_host_orca_cli(
            context.real_cli_path.as_deref(),
            Some(Path::new(&context.user_data_path)),
        )
    }) {
        Some(p) => p,
        None => {
            write_mcp_err(&mut client_wr, "host Orca CLI binary not found");
            let _ = client_wr.finish();
            return;
        }
    };

    let mut cmd = Command::new(&cli_path);
    cmd.arg("mcp")
        .arg(mode)
        .arg("--id")
        .arg(&req.id)
        .arg("--agent")
        .arg(&req.agent);
    if let Some(ref ws) = req.workspace {
        cmd.arg("--workspace").arg(ws);
    } else if req.outside_workspace {
        cmd.arg("--outside-workspace");
    }

    let workdir_path = Path::new(&context.workdir);
    if workdir_path.is_dir() {
        cmd.current_dir(workdir_path);
    }

    cmd.env_clear();
    for key in ALLOWED_MCP_HOST_ENV_KEYS {
        if let Some(val) = env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd.env("ORCA_USER_DATA_PATH", &context.user_data_path);
    cmd.env("ORCA_CLI_HANDOFF", &cli_path);
    if let Some(ref ws_id) = context.workspace_id {
        cmd.env("ORCA_WORKSPACE_ID", ws_id);
    }
    if let Some(ref v) = context.bot_tools_token {
        cmd.env("ORCA_BOT_TOOLS_TOKEN", v);
    }
    if let Some(ref v) = context.mcp_token {
        cmd.env("ORCA_MCP_TOKEN", v);
    }
    if let Some(ref v) = context.agent_session_id {
        cmd.env("ORCA_AGENT_SESSION_ID", v);
    }
    if let Some(ref v) = context.session_tool_token {
        cmd.env("ORCA_AGENT_SESSION_TOOL_TOKEN", v);
    }
    if let Some(ref v) = context.runtime_source_id {
        cmd.env("ORCA_RUNTIME_SOURCE_ID", v);
    }
    if let Some(ref v) = context.runtime_source_incarnation {
        cmd.env("ORCA_RUNTIME_SOURCE_INCARNATION", v);
    }
    if let Some(ref v) = context.runtime_source_profile_path {
        cmd.env("ORCA_RUNTIME_SOURCE_PROFILE_PATH", v);
    }

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            write_mcp_err(
                &mut client_wr,
                &format!("failed spawning host orca mcp {mode}: {err}"),
            );
            let _ = client_wr.finish();
            return;
        }
    };

    tracing::info!(sandbox_id = %sandbox_id, mcp_id = %req.id, mode = %mode, agent = %req.agent, "orca-bot MCP started");
    record_audit(
        &audit_log,
        AuditEvent {
            ts_secs: unix_time_secs(),
            sandbox_id: sandbox_id.clone(),
            target_host: format!("orca-bot-mcp:{}", req.id),
            target_port: 0,
            sni: None,
            resolved_ip: None,
            binary_path: None,
            allowed: true,
            matched_rule: Some("orca_bot_mcp".to_string()),
            reason: "allowed".to_string(),
        },
    );

    if client_wr.write_all(b"OK\n").is_err() || client_wr.flush().is_err() {
        let _ = child.kill();
        let _ = child.wait();
        let _ = client_wr.finish();
        return;
    }

    let Some(mut child_stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        let _ = client_wr.finish();
        return;
    };
    let Some(mut child_stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        let _ = client_wr.finish();
        return;
    };
    let child_stderr = child.stderr.take();

    let mut secret_list: Vec<String> = Vec::new();
    for s in [
        &context.bot_tools_token,
        &context.mcp_token,
        &context.session_tool_token,
    ]
    .into_iter()
    .flatten()
    {
        if !s.is_empty() {
            secret_list.push(s.clone());
        }
    }
    let sid_err = sandbox_id.clone();
    let mcp_err_id = req.id.clone();
    let stderr_thread = child_stderr.map(|stderr| {
        thread::spawn(move || {
            let reader = BufReader::new(stderr);
            let refs: Vec<&str> = secret_list.iter().map(String::as_str).collect();
            for line in reader.lines().map_while(Result::ok) {
                let safe = redact_secrets(line, &refs);
                tracing::debug!(sandbox_id = %sid_err, mcp_id = %mcp_err_id, stderr = %safe, "orca-bot MCP stderr");
            }
        })
    });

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
    let _ = child.kill();
    let _ = child.wait();
    let _ = c2s.join();
    if let Some(t) = stderr_thread {
        let _ = t.join();
    }
}

/// Starts a per-sandbox `0600` UDS Orca bot MCP execution bridge listener in a `0700` dir.
pub fn start_uds_orca_bot_mcp_bridge(
    uds_path: &Path,
    cfg: OrcaBotMcpConfig,
    audit_log: Option<Arc<Mutex<Vec<AuditEvent>>>>,
) -> Result<OrcaBotMcpHandle, String> {
    let parent = uds_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .ok_or_else(|| {
            format!(
                "orca-bot MCP UDS {} missing parent directory",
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
    let policy_t = Arc::clone(&policy_slot);
    let active = Arc::new(AtomicUsize::new(0));
    let uds_owned = uds_path.to_path_buf();

    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_t.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = incoming else {
                continue;
            };
            if let Err(err) = verify_uds_peer_same_user(&stream) {
                tracing::warn!(sandbox_id = %cfg.sandbox_id, error = %err, "rejected orca-bot MCP UDS peer");
                continue;
            }
            if active.fetch_add(1, Ordering::SeqCst) >= DEFAULT_MAX_MCP_CONCURRENT {
                active.fetch_sub(1, Ordering::SeqCst);
                tracing::warn!(sandbox_id = %cfg.sandbox_id, "orca-bot MCP concurrency limit reached");
                continue;
            }
            let active_c = Arc::clone(&active);
            let sid = cfg.sandbox_id.clone();
            let secret = cfg.hmac_secret.clone();
            let pol = Arc::clone(&policy_t);
            let ctx = cfg.context.clone();
            let cli = cfg.real_cli_path.clone();
            let audit_c = audit_log.clone();
            thread::spawn(move || {
                handle_orca_bot_mcp_conn(stream, sid, secret, pol, ctx, cli, audit_c);
                active_c.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    Ok(OrcaBotMcpHandle {
        uds_path: Some(uds_owned),
        tcp_addr: None,
        stop,
        policy_slot,
        thread: Mutex::new(Some(handle)),
    })
}

/// Starts a per-sandbox loopback TCP Orca bot MCP execution bridge listener (for macOS/HVF).
pub fn start_tcp_orca_bot_mcp_bridge(
    bind_addr: SocketAddr,
    cfg: OrcaBotMcpConfig,
    audit_log: Option<Arc<Mutex<Vec<AuditEvent>>>>,
) -> Result<OrcaBotMcpHandle, String> {
    let listener =
        TcpListener::bind(bind_addr).map_err(|e| format!("failed binding TCP {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed querying local addr: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_t = Arc::clone(&stop);
    let policy_slot = Arc::new(RwLock::new(cfg.policy));
    let policy_t = Arc::clone(&policy_slot);
    let active = Arc::new(AtomicUsize::new(0));

    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_t.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = incoming else {
                continue;
            };
            if active.fetch_add(1, Ordering::SeqCst) >= DEFAULT_MAX_MCP_CONCURRENT {
                active.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let active_c = Arc::clone(&active);
            let sid = cfg.sandbox_id.clone();
            let secret = cfg.hmac_secret.clone();
            let pol = Arc::clone(&policy_t);
            let ctx = cfg.context.clone();
            let cli = cfg.real_cli_path.clone();
            let audit_c = audit_log.clone();
            thread::spawn(move || {
                handle_orca_bot_mcp_conn(stream, sid, secret, pol, ctx, cli, audit_c);
                active_c.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    Ok(OrcaBotMcpHandle {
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
        let dir = PathBuf::from(format!("/tmp/gb-{tag}-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        dir
    }

    #[test]
    fn test_read_host_orca_runtime_and_validators() {
        let dir = short_tmp_dir("rt");
        let sock = dir.join("d.sock");
        fs::write(
            dir.join("orca-runtime.json"),
            json!({
                "runtimeId": "rt-123",
                "authToken": "host-secret-tok",
                "transports": [{"kind": "unix", "endpoint": sock.to_string_lossy()}]
            })
            .to_string(),
        )
        .expect("write runtime json");
        let rt = read_host_orca_runtime(&dir).expect("read runtime");
        assert_eq!(rt.runtime_id, "rt-123");
        assert_eq!(rt.auth_token, "host-secret-tok");
        assert_eq!(rt.unix_endpoint, sock);

        assert!(is_valid_bot_mcp_id("slack-mcp_1"));
        assert!(!is_valid_bot_mcp_id("../bad"));
        assert!(!is_valid_bot_mcp_id("-flag"));
        assert!(!is_valid_bot_mcp_id("bad id"));
        assert!(is_valid_bot_mcp_agent("claude"));
        assert!(!is_valid_bot_mcp_agent("bad\nagent"));
        assert!(is_valid_bot_mcp_workspace("ws_123"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_rpc_proxy_multireq_auth_injection_keepalive_deny_and_live_reload() {
        let dir = short_tmp_dir("rpc");
        let upstream_sock = dir.join("u.sock");
        let proxy_sock = dir.join("p.sock");
        fs::write(
            dir.join("orca-runtime.json"),
            json!({
                "runtimeId": "rt-live-2",
                "authToken": "real-host-token",
                "transports": [{"kind": "unix", "endpoint": upstream_sock.to_string_lossy()}]
            })
            .to_string(),
        )
        .expect("write rt");

        let listener = UnixListener::bind(&upstream_sock).expect("bind mock orca");
        let seen_methods: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_t = Arc::clone(&seen_methods);
        let mock_thread = thread::spawn(move || {
            let (sock, _) = listener.accept().expect("accept");
            let mut wr = sock.try_clone().expect("clone");
            let mut rd = BufReader::new(sock);
            let mut line = String::new();
            while rd.read_line(&mut line).expect("read") > 0 {
                let req: Value = serde_json::from_str(line.trim()).expect("parse req");
                let id = req["id"].as_str().unwrap_or("").to_string();
                let method = req["method"].as_str().unwrap_or("").to_string();
                let tok = req["authToken"].as_str().unwrap_or("").to_string();
                seen_t.lock().unwrap().push((method.clone(), tok));
                if method == "bots.connectors" {
                    wr.write_all(b"{\"_keepalive\":true}\n").expect("ka");
                    wr.flush().expect("flush ka");
                }
                let resp = json!({
                    "id": id,
                    "ok": true,
                    "result": { "echoMethod": method },
                    "_meta": { "runtimeId": "rt-live-2" }
                });
                let mut b = serde_json::to_vec(&resp).expect("ser");
                b.push(b'\n');
                wr.write_all(&b).expect("write resp");
                wr.flush().expect("flush resp");
                line.clear();
            }
        });

        let secret = "ab".repeat(32);
        let audit = Arc::new(Mutex::new(Vec::new()));
        let policy = OrcaBotPolicy {
            enabled: true,
            allow_bot_mcps: true,
            allow_methods: vec!["status.get".to_string(), "bots.*".to_string()],
            deny_methods: vec!["terminal.*".to_string(), "mcpServers.connect".to_string()],
            allow_mcp_ids: vec![],
            deny_mcp_ids: vec![],
        };
        let handle = start_uds_orca_bot_rpc_bridge(
            &proxy_sock,
            OrcaBotRpcConfig {
                sandbox_id: "sbx-1".to_string(),
                hmac_secret: secret.clone(),
                policy: policy.clone(),
                user_data_path: dir.clone(),
                initial_runtime_id: "rt-init-1".to_string(),
            },
            Some(Arc::clone(&audit)),
        )
        .expect("start rpc proxy");

        let c_rd = UnixStream::connect(&proxy_sock).expect("connect proxy");
        let c_wr = c_rd.try_clone().expect("clone");
        let (mut rd, mut wr) =
            client_handshake(c_rd, c_wr, &secret, ChannelPurpose::OrcaBotRpc).expect("handshake");

        // 1. status.get (allowed, dummy token replaced)
        wr.write_all(b"{\"id\":\"1\",\"authToken\":\"dummy\",\"method\":\"status.get\"}\n")
            .expect("send 1");
        wr.flush().expect("flush 1");
        let r1: Value =
            serde_json::from_str(&read_line_bounded(&mut rd, 4096).unwrap().unwrap()).unwrap();
        assert_eq!(r1["ok"], true);
        assert_eq!(r1["result"]["echoMethod"], "status.get");
        assert_eq!(r1["_meta"]["runtimeId"], "rt-init-1");

        // 2. bots.connectors on SAME connection with keepalive
        wr.write_all(b"{\"id\":\"2\",\"authToken\":\"dummy\",\"method\":\"bots.connectors\"}\n")
            .expect("send 2");
        wr.flush().expect("flush 2");
        let ka: Value =
            serde_json::from_str(&read_line_bounded(&mut rd, 4096).unwrap().unwrap()).unwrap();
        assert_eq!(ka["_keepalive"], true);
        let r2: Value =
            serde_json::from_str(&read_line_bounded(&mut rd, 4096).unwrap().unwrap()).unwrap();
        assert_eq!(r2["ok"], true);
        assert_eq!(r2["result"]["echoMethod"], "bots.connectors");

        // 3. Denied methods never hit upstream
        wr.write_all(b"{\"id\":\"3\",\"authToken\":\"dummy\",\"method\":\"terminal.create\"}\n")
            .expect("send 3");
        wr.flush().expect("flush 3");
        let r3: Value =
            serde_json::from_str(&read_line_bounded(&mut rd, 4096).unwrap().unwrap()).unwrap();
        assert_eq!(r3["ok"], false);
        assert_eq!(r3["error"]["code"], "permission_denied");

        wr.write_all(b"{\"id\":\"4\",\"authToken\":\"dummy\",\"method\":\"mcpServers.connect\"}\n")
            .expect("send 4");
        wr.flush().expect("flush 4");
        let r4: Value =
            serde_json::from_str(&read_line_bounded(&mut rd, 4096).unwrap().unwrap()).unwrap();
        assert_eq!(r4["ok"], false);
        assert_eq!(r4["error"]["code"], "permission_denied");

        // 4. Live policy reload enables slack.* without restart
        let mut next_policy = policy;
        next_policy.allow_methods.push("slack.*".to_string());
        handle.update_policy(next_policy);
        wr.write_all(b"{\"id\":\"5\",\"authToken\":\"dummy\",\"method\":\"slack.post\"}\n")
            .expect("send 5");
        wr.flush().expect("flush 5");
        let r5: Value =
            serde_json::from_str(&read_line_bounded(&mut rd, 4096).unwrap().unwrap()).unwrap();
        assert_eq!(r5["ok"], true);
        assert_eq!(r5["result"]["echoMethod"], "slack.post");

        let _ = wr.finish();
        drop(rd);
        handle.shutdown();
        mock_thread.join().expect("mock join");

        let seen = seen_methods.lock().unwrap();
        assert_eq!(
            *seen,
            vec![
                ("status.get".to_string(), "real-host-token".to_string()),
                ("bots.connectors".to_string(), "real-host-token".to_string()),
                ("slack.post".to_string(), "real-host-token".to_string()),
            ]
        );
        assert_eq!(audit.lock().unwrap().len(), 5);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_mcp_bridge_connect_exec_env_and_denial() {
        let dir = short_tmp_dir("mcp");
        let sock = dir.join("m.sock");
        let cli = dir.join("mock-orca");
        fs::write(
            &cli,
            "#!/bin/sh\necho \"ARGV:$* TOKEN:${ORCA_BOT_TOOLS_TOKEN:-} HANDOFF:${ORCA_CLI_HANDOFF:-} WSID:${ORCA_WORKSPACE_ID:-}\"\ncat\n",
        )
        .expect("write mock cli");
        fs::set_permissions(&cli, fs::Permissions::from_mode(0o755)).expect("chmod");

        let secret = "cd".repeat(32);
        let policy = OrcaBotPolicy {
            enabled: true,
            allow_bot_mcps: true,
            allow_methods: vec![],
            deny_methods: vec![],
            allow_mcp_ids: vec!["slack-*".to_string(), "linear-*".to_string()],
            deny_mcp_ids: vec!["slack-blocked".to_string()],
        };
        let handle = start_uds_orca_bot_mcp_bridge(
            &sock,
            OrcaBotMcpConfig {
                sandbox_id: "sbx-mcp".to_string(),
                hmac_secret: secret.clone(),
                policy,
                context: OrcaBotSessionContext {
                    user_data_path: dir.to_string_lossy().into_owned(),
                    real_cli_path: Some(cli.to_string_lossy().into_owned()),
                    workdir: dir.to_string_lossy().into_owned(),
                    workspace_id: Some("ws-9".to_string()),
                    agent_session_id: Some("sess-1".to_string()),
                    bot_tools_token: Some("bot-secret-42".to_string()),
                    mcp_token: None,
                    session_tool_token: None,
                    runtime_source_id: None,
                    runtime_source_incarnation: None,
                    runtime_source_profile_path: None,
                },
                real_cli_path: Some(cli.clone()),
            },
            None,
        )
        .expect("start mcp bridge");

        for (mode, id, expected_mode) in [
            ("connect", "slack-bot", "connect"),
            ("exec", "linear-bot", "exec"),
        ] {
            let c_rd = UnixStream::connect(&sock).expect("connect");
            let c_wr = c_rd.try_clone().expect("clone");
            let (mut rd, mut wr) =
                client_handshake(c_rd, c_wr, &secret, ChannelPurpose::OrcaBotMcp)
                    .expect("handshake");
            let req = json!({
                "mode": mode,
                "id": id,
                "agent": "claude",
                "outside_workspace": true
            });
            wr.write_all(format!("{req}\n").as_bytes()).expect("send");
            wr.flush().expect("flush");
            let status = read_line_bounded(&mut rd, 1024).unwrap().unwrap();
            assert_eq!(status, "OK");
            wr.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1}\n")
                .expect("write payload");
            wr.flush().expect("flush payload");
            let _ = wr.finish();

            let first = read_line_bounded(&mut rd, 4096).unwrap().unwrap();
            assert!(first.contains(&format!(
                "ARGV:mcp {expected_mode} --id {id} --agent claude --outside-workspace"
            )));
            assert!(first.contains("TOKEN:bot-secret-42"));
            assert!(first.contains(&format!("HANDOFF:{}", cli.display())));
            assert!(first.contains("WSID:ws-9"));
            let echoed = read_line_bounded(&mut rd, 4096).unwrap().unwrap();
            assert_eq!(echoed, "{\"jsonrpc\":\"2.0\",\"id\":1}");
        }

        // Denied MCP ID
        let c_rd = UnixStream::connect(&sock).expect("connect denied");
        let c_wr = c_rd.try_clone().expect("clone");
        let (mut rd, mut wr) =
            client_handshake(c_rd, c_wr, &secret, ChannelPurpose::OrcaBotMcp).expect("hs");
        wr.write_all(b"{\"id\":\"slack-blocked\",\"agent\":\"claude\"}\n")
            .expect("send denied");
        wr.flush().expect("flush denied");
        let denied = read_line_bounded(&mut rd, 1024).unwrap().unwrap();
        assert!(denied.starts_with("ERR "), "got: {denied}");

        // Invalid args rejected
        let c_rd2 = UnixStream::connect(&sock).expect("connect invalid");
        let c_wr2 = c_rd2.try_clone().expect("clone");
        let (mut rd2, mut wr2) =
            client_handshake(c_rd2, c_wr2, &secret, ChannelPurpose::OrcaBotMcp).expect("hs2");
        wr2.write_all(b"{\"mode\":\"env\",\"id\":\"slack-bot\",\"agent\":\"claude\"}\n")
            .expect("send invalid");
        wr2.flush().expect("flush invalid");
        let invalid = read_line_bounded(&mut rd2, 1024).unwrap().unwrap();
        assert!(invalid.starts_with("ERR "), "got: {invalid}");

        handle.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }
}
