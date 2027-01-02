//! JSON-line Unix domain socket IPC protocol between `gshell` CLI and `gshelld`.
//!
//! Enforces user-scoped runtime directories, kernel peer UID matching, mutual
//! `GSHELL_ENC_V1` authentication, and ChaCha20-Poly1305 stream encryption on all
//! control requests and responses.

use crate::agent::AgentKind;
use crate::orca_bot_proxy::OrcaBotSessionContext;
use crate::peer_cred::{
    current_euid, read_secret_file_0600, verify_uds_peer_same_user,
    verify_user_scoped_socket_parent,
};
use crate::proxy::AuditEvent;
use crate::secure_channel::{ChannelPurpose, client_handshake};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MAX_IPC_RESPONSE_BYTES: usize = 1024 * 1024;

/// Resolves the default user-scoped runtime directory for `gshelld` sockets.
///
/// Checks `$XDG_RUNTIME_DIR/gshell`, `$XDG_STATE_HOME/gshell`,
/// `$HOME/.local/state/gshell`, and finally `/tmp/gshell-<euid>`.
pub fn default_runtime_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").filter(|s| !s.is_empty()) {
        return PathBuf::from(xdg).join("gshell");
    }
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(xdg).join("gshell");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("gshell");
    }
    PathBuf::from(format!("/tmp/gshell-{}", current_euid()))
}

/// Resolves the default `gshelld` control Unix socket path.
///
/// Checks `GSHELL_CONTROL_SOCK` and otherwise uses [`default_runtime_dir`].
pub fn default_control_socket_path() -> PathBuf {
    if let Some(p) = std::env::var_os("GSHELL_CONTROL_SOCK").filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    default_runtime_dir().join("gshelld.sock")
}

/// Resolves the default persistent state directory for `gshelld` and `gshell`.
///
/// Checks `GSHELL_STATE_DIR`, `$XDG_STATE_HOME/gshell`,
/// `$HOME/.local/state/gshell`, and finally `/tmp/gshell-<euid>/state`.
pub fn default_state_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("GSHELL_STATE_DIR").filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(xdg).join("gshell");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("gshell");
    }
    PathBuf::from(format!("/tmp/gshell-{}/state", current_euid()))
}

/// Resolves the `0600` control authentication key path paired with `sock_path`.
///
/// Honors `GSHELL_CONTROL_KEY_FILE` when set, otherwise appends `.key` to `sock_path`.
pub fn default_control_key_path(sock_path: &Path) -> PathBuf {
    if let Some(p) = std::env::var_os("GSHELL_CONTROL_KEY_FILE").filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    let mut os = sock_path.as_os_str().to_os_string();
    os.push(".key");
    PathBuf::from(os)
}

/// Loads the `gshelld` control authentication token from env or the `0600` key file.
///
/// Checks `GSHELL_CONTROL_TOKEN` first and otherwise validates and reads
/// [`default_control_key_path`], failing loudly on missing or unsafe key files.
pub fn load_control_auth_token(sock_path: &Path) -> Result<String, String> {
    if let Some(tok) = std::env::var_os("GSHELL_CONTROL_TOKEN") {
        let s = tok.to_string_lossy().trim().to_string();
        if !s.is_empty() {
            return Ok(s);
        }
    }
    read_secret_file_0600(&default_control_key_path(sock_path))
}

/// Maximum byte length of one Orca label value. Longer values are rejected, never truncated.
pub const MAX_ORCA_LABEL_BYTES: usize = 1024;

/// Returns `true` when `value` is a usable Orca label: non-empty, at most
/// [`MAX_ORCA_LABEL_BYTES`] bytes, and free of control characters.
pub fn is_valid_orca_label(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_ORCA_LABEL_BYTES && !value.chars().any(char::is_control)
}

/// Orca correlation labels attached to a sandbox registration.
///
/// Labels are display and correlation hints only. They must never feed policy,
/// authentication, or any authorization decision.
///
/// A missing `orca` field (or `None`) means the sandbox was not launched by Orca.
/// `Some` with `pane_key == None` means an Orca launch without a terminal pane,
/// such as a native chat session.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrcaLabels {
    /// Orca terminal pane key from `ORCA_PANE_KEY`.
    #[serde(default)]
    pub pane_key: Option<String>,
    /// Orca workspace identifier from `ORCA_WORKSPACE_ID`.
    #[serde(default)]
    pub workspace_id: Option<String>,
    /// Orca worktree identifier from `ORCA_WORKTREE_ID`.
    #[serde(default)]
    pub worktree_id: Option<String>,
    /// Orca tab identifier from `ORCA_TAB_ID`.
    #[serde(default)]
    pub tab_id: Option<String>,
}

impl OrcaLabels {
    /// Builds labels from a variable lookup, such as the process environment.
    ///
    /// Each of the four label variables that is empty, longer than
    /// [`MAX_ORCA_LABEL_BYTES`], or contains a control character becomes `None`.
    /// Returns `Some` when any label variable or `ORCA_CLI_COMMAND` is non-empty,
    /// and `None` otherwise.
    pub fn from_lookup<F>(lookup: F) -> Option<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let valid = |key: &str| lookup(key).filter(|v| is_valid_orca_label(v));
        let labels = Self {
            pane_key: valid("ORCA_PANE_KEY"),
            workspace_id: valid("ORCA_WORKSPACE_ID"),
            worktree_id: valid("ORCA_WORKTREE_ID"),
            tab_id: valid("ORCA_TAB_ID"),
        };
        const KEYS: [&str; 5] = [
            "ORCA_PANE_KEY",
            "ORCA_WORKSPACE_ID",
            "ORCA_WORKTREE_ID",
            "ORCA_TAB_ID",
            "ORCA_CLI_COMMAND",
        ];
        let any_set = KEYS
            .iter()
            .any(|key| lookup(key).is_some_and(|v| !v.is_empty()));
        any_set.then_some(labels)
    }

    /// Builds labels from the current process environment.
    pub fn from_process_env() -> Option<Self> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Returns a copy with every invalid field replaced by `None`.
    ///
    /// Used to re-validate labels received over IPC with the same rule as
    /// [`OrcaLabels::from_lookup`].
    pub fn sanitized(&self) -> Self {
        let keep = |v: &Option<String>| v.clone().filter(|s| is_valid_orca_label(s));
        Self {
            pane_key: keep(&self.pane_key),
            workspace_id: keep(&self.workspace_id),
            worktree_id: keep(&self.worktree_id),
            tab_id: keep(&self.tab_id),
        }
    }
}

/// Serializable metadata record describing a registered sandbox in `gshelld`.
///
/// Never stores raw HMAC secrets; only a redacted prefix is retained for display.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SandboxRecord {
    /// Unique sandbox identifier.
    pub sandbox_id: String,
    /// Optional user-assigned friendly name.
    pub name: Option<String>,
    /// Host supervisor or sandbox PID, once reported.
    pub pid: Option<u32>,
    /// Host working directory path associated with the sandbox.
    pub workdir: String,
    /// Policy file path loaded for this sandbox.
    pub policy_path: String,
    /// Bound host UDS egress proxy path, if active.
    pub egress_uds: Option<String>,
    /// Bound host TCP egress proxy address, if active.
    pub egress_tcp: Option<String>,
    /// Masked HMAC secret prefix for status output without credential leakage.
    pub hmac_secret_redacted: String,
    /// Creation Unix timestamp in seconds.
    pub created_at_secs: u64,
    /// Last recorded activity Unix timestamp in seconds.
    pub last_activity_secs: u64,
    /// Current lifecycle state (for example `"running"` or `"stopped"`).
    pub status: String,
    /// Active coding agent name when registered with `--agent`.
    #[serde(default)]
    pub agent: Option<String>,
    /// Orca correlation labels; `None` when the sandbox was not launched by Orca.
    #[serde(default)]
    pub orca: Option<OrcaLabels>,
    /// `gshell` package version that launched this sandbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gshell_version: Option<String>,
    /// Truncated SHA-256 hex fingerprint of the `gshell-guest` binary used at launch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_fingerprint: Option<String>,
    /// Sorted feature identifiers active for this sandbox instance.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
}

/// Tagged IPC request sent by `gshell` CLI or tests to `gshelld`.
///
/// Serialized as single-line JSON terminated by `\n` over the encrypted control UDS.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)] // Preserve wire-compatible unboxed variant shape.
pub enum DaemonRequest {
    /// Health and version check returning [`DaemonResponse::Pong`].
    Ping,
    /// Registers a sandbox, compiles/loads policy, and starts its egress proxy.
    RegisterSandbox {
        /// Optional caller-supplied sandbox ID; daemon generates one if `None`.
        sandbox_id: Option<String>,
        /// Optional human-readable sandbox name.
        name: Option<String>,
        /// Host working directory path.
        workdir: String,
        /// Path to the policy YAML file.
        policy_path: String,
        /// Optional `ip:port` TCP address for the proxy listener (macOS/TCP mode).
        listen_tcp: Option<String>,
        /// Whether proxy requests must carry valid HMAC-SHA256 headers.
        require_hmac: bool,
        /// Optional active agent scoping policy rules and credentials.
        #[serde(default)]
        agent: Option<AgentKind>,
        /// Resolved policy overlay YAML paths merged on top of `policy_path`.
        #[serde(default)]
        policy_overlays: Vec<String>,
        /// Whether automatic org/user policy overlay discovery was disabled (`--no-overlays`).
        #[serde(default)]
        no_overlays: bool,
        /// Verified host binary aliases keyed by basename for zero-overlay host mode.
        #[serde(default)]
        extra_binary_aliases: BTreeMap<String, Vec<String>>,
        /// Orca correlation labels; display hints only, never used for authorization.
        #[serde(default)]
        orca: Option<OrcaLabels>,
        /// `gshell` package version launching this sandbox.
        #[serde(default)]
        gshell_version: Option<String>,
        /// Truncated SHA-256 hex fingerprint of the `gshell-guest` binary.
        #[serde(default)]
        guest_fingerprint: Option<String>,
        /// Sorted feature identifiers enabled for this sandbox.
        #[serde(default)]
        features: Vec<String>,
        /// Host-only Orca bot session context (bot sessions ONLY; never persisted to `SandboxRecord`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        orca_bot: Option<OrcaBotSessionContext>,
    },
    /// Records the live sandbox process PID after launch.
    UpdateSandboxPid {
        /// Target sandbox identifier.
        sandbox_id: String,
        /// Host process PID.
        pid: u32,
    },
    /// Stops the sandbox proxy listener and removes its active registration.
    DeregisterSandbox {
        /// Target sandbox identifier.
        sandbox_id: String,
    },
    /// Lists all tracked sandbox records.
    ListSandboxes,
    /// Terminates a running sandbox and tears down its proxy.
    StopSandbox {
        /// Target sandbox identifier.
        sandbox_id: String,
    },
    /// Prunes stale or stopped sandbox state directories and records.
    CleanSandboxes {
        /// Age threshold in seconds when `all` is `false`.
        max_age_secs: u64,
        /// When `true`, removes all stopped/stale sandboxes regardless of age.
        all: bool,
    },
    /// Queries recorded proxy [`AuditEvent`] logs.
    GetAuditEvents {
        /// Optional filter for a single sandbox ID.
        sandbox_id: Option<String>,
        /// Maximum number of recent events to return.
        limit: usize,
    },
    /// Flushes buffered OpenTelemetry logs, metrics, and spans immediately.
    FlushTelemetry,
    /// Reloads daemon config (`daemon.toml`) and hot-swaps active sandbox policies.
    Reload,
    /// Requests graceful shutdown of `gshelld`.
    Shutdown,
}

/// Tagged IPC response returned by `gshelld` over the encrypted control Unix socket.
///
/// Serialized as single-line JSON terminated by `\n`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)] // Preserve wire-compatible unboxed variant shape.
pub enum DaemonResponse {
    /// Reply to [`DaemonRequest::Ping`].
    Pong {
        /// Running daemon crate version.
        version: String,
        /// Daemon OS process ID.
        pid: u32,
        /// Count of currently active sandboxes.
        active_sandboxes: usize,
        /// Canonical executable path of the running `gshelld` process, if available.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exe_path: Option<String>,
    },
    /// Reply to [`DaemonRequest::RegisterSandbox`] containing endpoints and secret.
    SandboxRegistered {
        /// Assigned sandbox identifier.
        sandbox_id: String,
        /// Host egress UDS path, if started.
        egress_uds: Option<String>,
        /// Host egress TCP `ip:port`, if started.
        egress_tcp: Option<String>,
        /// Newly generated per-sandbox 256-bit HMAC hex secret.
        hmac_secret: String,
        /// Number of host binary alias entries applied by `gshelld` (`None` from older daemons).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        binary_aliases_applied: Option<usize>,
        /// Host MCP UDS socket path for `penguintech-safe-fetch` (Linux).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mcp_uds: Option<String>,
        /// Host MCP TCP socket address for `penguintech-safe-fetch` (macOS).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mcp_tcp: Option<String>,
        /// Host multiplexed MCP gateway UDS path for declarative `mcp_servers:` (Linux).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mcp_gateway_uds: Option<String>,
        /// Host multiplexed MCP gateway TCP address for declarative `mcp_servers:` (macOS).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mcp_gateway_tcp: Option<String>,
        /// Host git-sign proxy UDS path for encrypted commit/tag signing (Linux).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        git_sign_uds: Option<String>,
        /// Host git-sign proxy TCP address for encrypted commit/tag signing (macOS).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        git_sign_tcp: Option<String>,
        /// Host Kubernetes API proxy UDS path (Linux).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kube_proxy_uds: Option<String>,
        /// Host Kubernetes API proxy TCP address (macOS).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kube_proxy_tcp: Option<String>,
        /// Host read-only directory containing live-synced credential-free `kubeconfig.seed`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kube_seed_dir: Option<String>,
        /// Host Orca bot RPC proxy UDS path (Linux, bot sessions only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        orca_bot_rpc_uds: Option<String>,
        /// Host Orca bot RPC proxy TCP address (macOS, bot sessions only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        orca_bot_rpc_tcp: Option<String>,
        /// Host Orca bot MCP bridge UDS path (Linux, bot sessions only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        orca_bot_mcp_uds: Option<String>,
        /// Host Orca bot MCP bridge TCP address (macOS, bot sessions only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        orca_bot_mcp_tcp: Option<String>,
        /// Initial Orca `runtimeId` advertised inside the bot sandbox.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        orca_bot_runtime_id: Option<String>,
        /// Host HTTPS git credential proxy UDS path (Linux).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        git_cred_uds: Option<String>,
        /// Host HTTPS git credential proxy TCP address (macOS).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        git_cred_tcp: Option<String>,
    },
    /// Reply to [`DaemonRequest::ListSandboxes`].
    SandboxList {
        /// Current sandbox records managed by `gshelld`.
        sandboxes: Vec<SandboxRecord>,
    },
    /// Reply to [`DaemonRequest::CleanSandboxes`].
    CleanReport {
        /// Total sandbox entries inspected.
        examined: usize,
        /// Number of entries removed.
        cleaned: usize,
        /// Number of entries retained (active or below age threshold).
        skipped: usize,
    },
    /// Reply to [`DaemonRequest::GetAuditEvents`].
    AuditList {
        /// Matching audit events ordered chronologically.
        events: Vec<AuditEvent>,
    },
    /// Generic success confirmation.
    Ok {
        /// Human-readable status summary.
        message: String,
    },
    /// Explicit error response from `gshelld`.
    Error {
        /// Failure description.
        message: String,
    },
}

/// Sends a single [`DaemonRequest`] using the control token from env or `<sock>.key`.
///
/// Verifies user-scoped socket parent permissions, kernel peer UID, mutual
/// `GSHELL_ENC_V1` authentication, and ChaCha20-Poly1305 encryption.
pub fn send_daemon_request(
    sock_path: &Path,
    req: &DaemonRequest,
) -> Result<DaemonResponse, String> {
    let token = load_control_auth_token(sock_path)?;
    send_daemon_request_with_token(sock_path, req, &token)
}

/// Sends a single [`DaemonRequest`] encrypted and authenticated with `token`.
///
/// Fails loudly on unsafe parent directories, peer UID mismatch, handshake
/// rejection, oversized responses, truncated streams, or invalid JSON.
pub fn send_daemon_request_with_token(
    sock_path: &Path,
    req: &DaemonRequest,
    token: &str,
) -> Result<DaemonResponse, String> {
    verify_user_scoped_socket_parent(sock_path)?;
    let stream = UnixStream::connect(sock_path).map_err(|e| {
        format!(
            "failed to connect to gshelld socket {}: {e}",
            sock_path.display()
        )
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    verify_uds_peer_same_user(&stream)?;

    let writer_sock = stream
        .try_clone()
        .map_err(|e| format!("failed to clone control socket: {e}"))?;
    let (secure_reader, mut secure_writer) =
        client_handshake(stream, writer_sock, token, ChannelPurpose::Control)
            .map_err(|e| format!("control socket authentication failed: {e}"))?;

    let mut line = serde_json::to_string(req)
        .map_err(|e| format!("failed to serialize daemon request: {e}"))?;
    line.push('\n');
    secure_writer
        .write_all(line.as_bytes())
        .and_then(|_| secure_writer.finish())
        .map_err(|e| format!("failed to write encrypted daemon request: {e}"))?;
    let _ = secure_writer.inner_mut().shutdown(Shutdown::Write);

    let mut reader = BufReader::new(secure_reader);
    let mut resp_line = String::new();
    let n = reader
        .by_ref()
        .take((MAX_IPC_RESPONSE_BYTES + 1) as u64)
        .read_line(&mut resp_line)
        .map_err(|e| format!("failed to read encrypted daemon response: {e}"))?;
    if n == 0 {
        return Err("gshelld closed control socket without sending a response".to_string());
    }
    if resp_line.len() > MAX_IPC_RESPONSE_BYTES {
        return Err("gshelld response exceeded 1 MiB limit".to_string());
    }
    serde_json::from_str::<DaemonResponse>(resp_line.trim())
        .map_err(|e| format!("invalid JSON response from gshelld: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::AgentKind;
    use crate::crypto::generate_capability_token;
    use crate::peer_cred::{ensure_user_scoped_dir, write_secret_file_0600};
    use crate::secure_channel::server_handshake;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    #[test]
    fn test_encrypted_ipc_roundtrip_over_real_uds() {
        let tmp = std::env::temp_dir().join(format!(
            "gshell-ipc-test-{}",
            generate_capability_token().expect("rand")
        ));
        ensure_user_scoped_dir(&tmp).expect("mkdir");
        let sock = tmp.join("gshelld.sock");
        let token = generate_capability_token().expect("token");
        let srv_token = token.clone();
        let listener = UnixListener::bind(&sock).expect("bind uds");
        fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).expect("chmod sock");

        let srv = std::thread::spawn(move || {
            let (conn, _) = listener.accept().expect("accept");
            verify_uds_peer_same_user(&conn).expect("same user");
            let wr = conn.try_clone().expect("clone");
            let (rd, mut s_wr) =
                server_handshake(conn, wr, &srv_token, ChannelPurpose::Control).expect("srv hs");
            let mut reader = BufReader::new(rd);
            let mut line = String::new();
            reader.read_line(&mut line).expect("read req");
            let req: DaemonRequest = serde_json::from_str(line.trim()).expect("parse req");
            assert_eq!(req, DaemonRequest::Ping);
            let resp = DaemonResponse::Pong {
                version: "0.1.0".to_string(),
                pid: 4242,
                active_sandboxes: 1,
                exe_path: None,
            };
            let out = format!("{}\n", serde_json::to_string(&resp).expect("ser"));
            s_wr.write_all(out.as_bytes()).expect("write resp");
            s_wr.finish().expect("finish resp");
        });

        let resp =
            send_daemon_request_with_token(&sock, &DaemonRequest::Ping, &token).expect("send req");
        assert_eq!(
            resp,
            DaemonResponse::Pong {
                version: "0.1.0".to_string(),
                pid: 4242,
                active_sandboxes: 1,
                exe_path: None,
            }
        );
        // Verify backward-compatible deserialization when new optional fields are absent.
        let legacy_pong: DaemonResponse = serde_json::from_str(
            r#"{"type":"pong","version":"0.1.0","pid":9,"active_sandboxes":0}"#,
        )
        .expect("legacy pong");
        assert_eq!(
            legacy_pong,
            DaemonResponse::Pong {
                version: "0.1.0".to_string(),
                pid: 9,
                active_sandboxes: 0,
                exe_path: None,
            }
        );
        let legacy_reg: DaemonResponse = serde_json::from_str(
            r#"{"type":"sandbox_registered","sandbox_id":"gs-1","egress_uds":null,"egress_tcp":null,"hmac_secret":"abc"}"#,
        )
        .expect("legacy reg");
        assert_eq!(
            legacy_reg,
            DaemonResponse::SandboxRegistered {
                sandbox_id: "gs-1".to_string(),
                egress_uds: None,
                egress_tcp: None,
                hmac_secret: "abc".to_string(),
                binary_aliases_applied: None,
                mcp_uds: None,
                mcp_tcp: None,
                mcp_gateway_uds: None,
                mcp_gateway_tcp: None,
                git_sign_uds: None,
                git_sign_tcp: None,
                kube_proxy_uds: None,
                kube_proxy_tcp: None,
                kube_seed_dir: None,
                orca_bot_rpc_uds: None,
                orca_bot_rpc_tcp: None,
                orca_bot_mcp_uds: None,
                orca_bot_mcp_tcp: None,
                orca_bot_runtime_id: None,
                git_cred_uds: None,
                git_cred_tcp: None,
            }
        );
        srv.join().expect("join");
        fs::remove_dir_all(&tmp).expect("cleanup");
    }

    #[test]
    fn test_ipc_rejects_wrong_token_plaintext_and_open_key_file() {
        let tmp = std::env::temp_dir().join(format!(
            "gshell-ipc-neg-{}",
            generate_capability_token().expect("rand")
        ));
        ensure_user_scoped_dir(&tmp).expect("mkdir");
        let sock = tmp.join("gshelld.sock");
        let key_path = tmp.join("gshelld.sock.key");
        let good_token = generate_capability_token().expect("good token");
        write_secret_file_0600(&key_path, &good_token).expect("write key");

        // Wrong token must fail handshake.
        let listener = UnixListener::bind(&sock).expect("bind uds");
        let srv_tok = good_token.clone();
        let srv = std::thread::spawn(move || {
            let (conn, _) = listener.accept().expect("accept");
            let wr = conn.try_clone().expect("clone");
            assert!(server_handshake(conn, wr, &srv_tok, ChannelPurpose::Control).is_err());
        });
        assert!(
            send_daemon_request_with_token(&sock, &DaemonRequest::Ping, "wrong-token").is_err()
        );
        srv.join().expect("join");
        fs::remove_file(&sock).expect("rm sock");

        // Plaintext server response must be rejected by client.
        let listener2 = UnixListener::bind(&sock).expect("bind uds2");
        let srv2 = std::thread::spawn(move || {
            let (mut conn, _) = listener2.accept().expect("accept2");
            let _ = conn.write_all(
                b"{\"type\":\"pong\",\"version\":\"0\",\"pid\":1,\"active_sandboxes\":0}\n",
            );
        });
        assert!(send_daemon_request_with_token(&sock, &DaemonRequest::Ping, &good_token).is_err());
        srv2.join().expect("join2");

        // Unsafe 0644 key file must fail loudly when reading via read_secret_file_0600.
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        assert!(read_secret_file_0600(&key_path).is_err());

        fs::remove_dir_all(&tmp).expect("cleanup");
    }

    #[test]
    fn test_request_response_serde_tags() {
        let mut aliases = BTreeMap::new();
        aliases.insert(
            "claude".to_string(),
            vec!["/usr/local/share/claude/2.1".to_string()],
        );
        let req = DaemonRequest::RegisterSandbox {
            sandbox_id: Some("sb-1".to_string()),
            name: None,
            workdir: "/tmp/work".to_string(),
            policy_path: "/etc/policy.yaml".to_string(),
            listen_tcp: None,
            require_hmac: true,
            agent: Some(AgentKind::Claude),
            policy_overlays: vec!["/tmp/ov.yaml".to_string()],
            no_overlays: false,
            extra_binary_aliases: aliases,
            orca: None,
            gshell_version: Some("0.1.0".to_string()),
            guest_fingerprint: Some("0123456789abcdef".to_string()),
            features: vec!["guest_shim".to_string()],
            orca_bot: None,
        };
        let raw = serde_json::to_string(&req).expect("serialize");
        assert!(raw.contains("\"type\":\"register_sandbox\""));
        assert!(raw.contains("\"agent\":\"claude\""));
        assert!(raw.contains("\"policy_overlays\":[\"/tmp/ov.yaml\"]"));
        assert!(raw.contains("\"extra_binary_aliases\""));
        let back: DaemonRequest = serde_json::from_str(&raw).expect("deserialize");
        assert_eq!(req, back);

        let legacy_json = r#"{"type":"register_sandbox","sandbox_id":null,"name":null,"workdir":"/tmp/w","policy_path":"/etc/p.yaml","listen_tcp":null,"require_hmac":true}"#;
        let legacy: DaemonRequest = serde_json::from_str(legacy_json).expect("deserialize legacy");
        match legacy {
            DaemonRequest::RegisterSandbox {
                policy_overlays,
                extra_binary_aliases,
                ..
            } => {
                assert!(policy_overlays.is_empty());
                assert!(extra_binary_aliases.is_empty());
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        let clean = DaemonResponse::CleanReport {
            examined: 5,
            cleaned: 2,
            skipped: 3,
        };
        let raw_clean = serde_json::to_string(&clean).expect("serialize clean");
        assert!(raw_clean.contains("\"type\":\"clean_report\""));
    }

    #[test]
    fn test_orca_labels_from_lookup_cases() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_string())
            }
        };

        // Nothing set: not launched by Orca.
        assert_eq!(OrcaLabels::from_lookup(env(&[])), None);

        // Only ORCA_CLI_COMMAND set: Orca launch without a terminal pane.
        let cli_only = OrcaLabels::from_lookup(env(&[("ORCA_CLI_COMMAND", "orca chat")]));
        assert_eq!(cli_only, Some(OrcaLabels::default()));

        // Pane and friends set.
        let full = OrcaLabels::from_lookup(env(&[
            ("ORCA_PANE_KEY", "pane-1"),
            ("ORCA_WORKSPACE_ID", "ws-1"),
            ("ORCA_WORKTREE_ID", "wt-1"),
            ("ORCA_TAB_ID", "tab-1"),
        ]))
        .expect("labels present");
        assert_eq!(full.pane_key.as_deref(), Some("pane-1"));
        assert_eq!(full.workspace_id.as_deref(), Some("ws-1"));
        assert_eq!(full.worktree_id.as_deref(), Some("wt-1"));
        assert_eq!(full.tab_id.as_deref(), Some("tab-1"));

        // Empty values are dropped but still count as nothing set.
        assert_eq!(OrcaLabels::from_lookup(env(&[("ORCA_PANE_KEY", "")])), None);

        // Oversize values become None, never truncated.
        let big = "a".repeat(MAX_ORCA_LABEL_BYTES + 1);
        let oversize = OrcaLabels::from_lookup(|key: &str| match key {
            "ORCA_PANE_KEY" => Some(big.clone()),
            "ORCA_TAB_ID" => Some("a".repeat(MAX_ORCA_LABEL_BYTES)),
            _ => None,
        })
        .expect("launch detected");
        assert_eq!(oversize.pane_key, None);
        assert_eq!(oversize.tab_id.map(|t| t.len()), Some(MAX_ORCA_LABEL_BYTES));

        // Control characters become None.
        let ctl = OrcaLabels::from_lookup(env(&[
            ("ORCA_PANE_KEY", "pane\n1"),
            ("ORCA_WORKSPACE_ID", "ws\t1"),
        ]))
        .expect("launch detected");
        assert_eq!(ctl.pane_key, None);
        assert_eq!(ctl.workspace_id, None);
    }

    #[test]
    fn test_orca_labels_sanitized_drops_invalid_fields() {
        let labels = OrcaLabels {
            pane_key: Some("bad\u{7}".to_string()),
            workspace_id: Some("x".repeat(MAX_ORCA_LABEL_BYTES + 1)),
            worktree_id: Some("wt-ok".to_string()),
            tab_id: Some(String::new()),
        };
        let clean = labels.sanitized();
        assert_eq!(clean.pane_key, None);
        assert_eq!(clean.workspace_id, None);
        assert_eq!(clean.worktree_id.as_deref(), Some("wt-ok"));
        assert_eq!(clean.tab_id, None);
    }

    #[test]
    fn test_sandbox_record_legacy_json_without_orca_parses() {
        let legacy = r#"{"sandbox_id":"gs-1","name":null,"pid":null,"workdir":"/w","policy_path":"/p.yaml","egress_uds":null,"egress_tcp":null,"hmac_secret_redacted":"abc***","created_at_secs":1,"last_activity_secs":2,"status":"running"}"#;
        let rec: SandboxRecord = serde_json::from_str(legacy).expect("legacy record parses");
        assert_eq!(rec.agent, None);
        assert_eq!(rec.orca, None);
    }

    #[test]
    fn test_orca_labels_round_trip_in_register_and_record() {
        let labels = OrcaLabels {
            pane_key: Some("pane-1".to_string()),
            workspace_id: None,
            worktree_id: Some("wt-1".to_string()),
            tab_id: None,
        };
        let req = DaemonRequest::RegisterSandbox {
            sandbox_id: None,
            name: None,
            workdir: "/w".to_string(),
            policy_path: "/p.yaml".to_string(),
            listen_tcp: None,
            require_hmac: true,
            agent: None,
            policy_overlays: Vec::new(),
            no_overlays: false,
            extra_binary_aliases: BTreeMap::new(),
            orca: Some(labels.clone()),
            gshell_version: None,
            guest_fingerprint: None,
            features: Vec::new(),
            orca_bot: None,
        };
        let raw = serde_json::to_string(&req).expect("serialize req");
        let back: DaemonRequest = serde_json::from_str(&raw).expect("deserialize req");
        assert_eq!(req, back);

        let legacy_req = r#"{"type":"register_sandbox","sandbox_id":null,"name":null,"workdir":"/w","policy_path":"/p.yaml","listen_tcp":null,"require_hmac":true}"#;
        match serde_json::from_str::<DaemonRequest>(legacy_req).expect("legacy req") {
            DaemonRequest::RegisterSandbox { orca, .. } => assert_eq!(orca, None),
            other => panic!("unexpected variant: {other:?}"),
        }

        let rec = SandboxRecord {
            sandbox_id: "gs-1".to_string(),
            name: None,
            pid: None,
            workdir: "/w".to_string(),
            policy_path: "/p.yaml".to_string(),
            egress_uds: None,
            egress_tcp: None,
            hmac_secret_redacted: "abc***".to_string(),
            created_at_secs: 1,
            last_activity_secs: 2,
            status: "running".to_string(),
            agent: None,
            orca: Some(labels),
            gshell_version: Some("0.1.0".to_string()),
            guest_fingerprint: Some("abcdef0123456789".to_string()),
            features: vec!["kube_live_seed".to_string()],
        };
        let raw_rec = serde_json::to_string(&rec).expect("serialize rec");
        let back_rec: SandboxRecord = serde_json::from_str(&raw_rec).expect("deserialize rec");
        assert_eq!(rec, back_rec);
    }
}
