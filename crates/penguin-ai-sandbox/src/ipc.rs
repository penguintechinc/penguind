//! Local Unix-domain-socket IPC between the `penguin-ai-sandbox` system
//! module and the per-user sandbox runtime component.
//!
//! Enforces kernel peer-UID verification (`SO_PEERCRED` on Linux, `getpeereid`
//! on macOS, both via Tokio's `UnixStream::peer_cred`) on every connection. A
//! peer whose UID cannot be read, or is not in the allowlist, is refused on
//! every OS. Zero `unsafe` code.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio_util::sync::CancellationToken;

use crate::error::AiSandboxError;
use crate::plugins::{McpIsolationMode, McpOsIsolationPlan};
use crate::policy::{EffectivePolicy, FsAccess};
use crate::store::AuditEvent;
use penguin_sdk::{BrokerRequest, BrokerResponse};

/// Maximum single-line IPC message size (1 MiB) to prevent unbounded memory growth.
pub const MAX_IPC_LINE_BYTES: u64 = 1_048_576;

/// Request sent by the user component to the system module over the local UDS.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    /// Fetch the current effective policy and pending stop list.
    GetPolicy,
    /// Register a newly started sandbox.
    RegisterSandbox {
        /// Sandbox ID.
        sandbox_id: String,
        /// Agent profile name.
        agent: String,
        /// ISO-8601 UTC start timestamp.
        started_at: String,
        /// Optional host PID.
        pid: Option<u32>,
    },
    /// Update a sandbox's state (`"running"` or `"stopped"`).
    UpdateSandboxState {
        /// Sandbox ID.
        sandbox_id: String,
        /// New state.
        state: String,
    },
    /// Enqueue egress audit events into the bounded local audit queue.
    RecordAudit {
        /// Audit events to persist in the bounded queue.
        events: Vec<AuditEvent>,
    },
    /// Invoke a host-brokered system capability through `penguind` core.
    BrokerCall {
        /// Scoped capability request (bound to `penguin-ai-sandbox` on user UDS).
        request: BrokerRequest,
    },
    /// Evaluate filesystem access under the active policy.
    CheckFsAccess {
        /// Target path to evaluate.
        path: String,
        /// Optional home directory for `~/` expansion.
        home_dir: Option<String>,
    },
    /// Compile and validate an OS-native MCP isolation plan.
    PlanMcpIsolation {
        /// Requested isolation mode.
        mode: McpIsolationMode,
        /// Extra read-only paths.
        extra_ro: Vec<String>,
        /// Extra read-write paths.
        extra_rw: Vec<String>,
        /// Allowed outbound TCP ports.
        ports: Vec<u16>,
    },
}

/// Read-only policy snapshot served to the user component.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicySnapshot {
    /// Effective policy document.
    pub policy: EffectivePolicy,
    /// `policy_etag` of the managed policy, if penguind supplied one.
    pub etag: Option<String>,
    /// `true` when the machine is in managed mode, `false` in unmanaged mode.
    pub managed: bool,
    /// `false` when the policy, an overlay or the stored state is unusable.
    pub allow_new_sandboxes: bool,
    /// Reason new sandboxes are refused, if any.
    pub deny_reason: Option<String>,
    /// Running sandbox IDs that must be stopped.
    pub stop_sandbox_ids: Vec<String>,
}

/// Response returned by the system module over the local UDS.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    /// Policy snapshot response.
    Policy {
        /// Snapshot payload.
        snapshot: Box<PolicySnapshot>,
    },
    /// System broker response.
    Broker {
        /// Broker execution outcome.
        response: BrokerResponse,
    },
    /// Sandbox registered and per-sandbox egress proxy started.
    Registered {
        /// Loopback address (`127.0.0.1:<port>`) of the sandbox's egress proxy.
        egress_proxy_addr: String,
        /// Per-sandbox proxy secret, sent as `Proxy-Authorization: Bearer <token>`.
        /// Returned only to the registering peer; never logged.
        proxy_token: String,
    },
    /// Filesystem access decision.
    FsDecision {
        /// Resolved access (`deny`, `read_only`, `read_write`, `none`).
        access: String,
    },
    /// Compiled MCP isolation plan.
    McpPlan {
        /// Isolation plan.
        plan: Box<McpOsIsolationPlan>,
    },
    /// Simple acknowledgement.
    Ok,
    /// Request refused or failed.
    Error {
        /// Error description.
        message: String,
    },
}

/// Written by hand so the proxy secret cannot reach a log through `{:?}`.
impl std::fmt::Debug for IpcResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Policy { snapshot } => f
                .debug_struct("Policy")
                .field("snapshot", snapshot)
                .finish(),
            Self::Broker { response } => f
                .debug_struct("Broker")
                .field("response", response)
                .finish(),
            Self::Registered {
                egress_proxy_addr,
                proxy_token: _,
            } => f
                .debug_struct("Registered")
                .field("egress_proxy_addr", egress_proxy_addr)
                .field("proxy_token", &"<redacted>")
                .finish(),
            Self::FsDecision { access } => f
                .debug_struct("FsDecision")
                .field("access", access)
                .finish(),
            Self::McpPlan { plan } => f.debug_struct("McpPlan").field("plan", plan).finish(),
            Self::Ok => f.write_str("Ok"),
            Self::Error { message } => f.debug_struct("Error").field("message", message).finish(),
        }
    }
}

impl IpcResponse {
    /// Formats a [`FsAccess`] value for [`IpcResponse::FsDecision`].
    pub fn fs_access_label(access: FsAccess) -> &'static str {
        match access {
            FsAccess::Deny => "deny",
            FsAccess::ReadOnly => "read_only",
            FsAccess::ReadWrite => "read_write",
            FsAccess::None => "none",
        }
    }
}

/// Handler trait implemented by the system module to serve IPC requests.
#[async_trait::async_trait]
pub trait IpcHandler: Send + Sync {
    /// Handles a single decoded [`IpcRequest`].
    /// Handles one request. `peer_uid` is the kernel-verified UID of the caller.
    async fn handle(&self, peer_uid: u32, req: IpcRequest) -> IpcResponse;
}

/// Runs the local UDS server at `socket_path` until `cancel` is triggered.
///
/// Connections whose kernel peer UID is neither `allowed_uid` nor `0` (root)
/// are immediately rejected.
#[cfg(unix)]
pub async fn serve_ipc(
    socket_path: &Path,
    allowed_uids: &BTreeSet<u32>,
    socket_gid: Option<u32>,
    handler: Arc<dyn IpcHandler>,
    cancel: CancellationToken,
) -> Result<(), AiSandboxError> {
    if allowed_uids.is_empty() {
        return Err(AiSandboxError::Ipc(
            "no IPC peer UIDs allowed; refusing to serve".to_string(),
        ));
    }
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path)?;
    if let Err(err) = secure_socket(socket_path, socket_gid) {
        let _ = std::fs::remove_file(socket_path);
        return Err(err);
    }

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        let peer_uid = stream.peer_cred().ok().map(|cred| cred.uid());
                        match peer_uid {
                            Some(uid) if allowed_uids.contains(&uid) => {
                                let h = Arc::clone(&handler);
                                tokio::spawn(async move {
                                    let _ = handle_connection(stream, uid, h).await;
                                });
                            }
                            other => {
                                tracing::warn!(peer_uid = ?other, "refused ai-sandbox IPC peer");
                                drop(stream);
                            }
                        }
                    }
                    Err(e) => {
                        return Err(AiSandboxError::Ipc(format!("accept failed: {e}")));
                    }
                }
            }
        }
    }

    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

/// Sets owner-and-group-only permissions on the socket and, when configured,
/// hands the group to `socket_gid`. Errors are returned, never ignored.
#[cfg(unix)]
fn secure_socket(path: &Path, socket_gid: Option<u32>) -> Result<(), AiSandboxError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    std::os::unix::fs::chown(path, None, socket_gid)?;
    Ok(())
}

#[cfg(unix)]
async fn handle_connection(
    stream: UnixStream,
    peer_uid: u32,
    handler: Arc<dyn IpcHandler>,
) -> Result<(), AiSandboxError> {
    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);
    loop {
        let mut line = String::new();
        let n = (&mut buf_reader)
            .take(MAX_IPC_LINE_BYTES + 1)
            .read_line(&mut line)
            .await?;
        if n == 0 {
            break;
        }
        if line.len() as u64 > MAX_IPC_LINE_BYTES {
            let err_resp = serde_json::to_vec(&IpcResponse::Error {
                message: "ipc request exceeds 1 MiB limit".to_string(),
            })?;
            writer.write_all(&err_resp).await?;
            writer.write_all(b"\n").await?;
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<IpcRequest>(&line) {
            Ok(req) => handler.handle(peer_uid, req).await,
            Err(e) => IpcResponse::Error {
                message: format!("invalid ipc request: {e}"),
            },
        };
        let mut encoded = serde_json::to_vec(&resp)?;
        encoded.push(b'\n');
        writer.write_all(&encoded).await?;
    }
    Ok(())
}

/// Sends one [`IpcRequest`] to `socket_path` and reads the [`IpcResponse`].
#[cfg(unix)]
pub async fn send_ipc_request(
    socket_path: &Path,
    req: &IpcRequest,
) -> Result<IpcResponse, AiSandboxError> {
    let mut encoded = serde_json::to_vec(req)?;
    if encoded.len() as u64 > MAX_IPC_LINE_BYTES {
        return Err(AiSandboxError::Ipc(
            "ipc request exceeds 1 MiB limit".to_string(),
        ));
    }
    encoded.push(b'\n');

    let stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| AiSandboxError::Ipc(format!("connect failed: {e}")))?;
    let (reader, mut writer) = stream.into_split();
    writer.write_all(&encoded).await?;
    writer.flush().await?;

    let mut line = String::new();
    let n = BufReader::new(reader)
        .take(MAX_IPC_LINE_BYTES + 1)
        .read_line(&mut line)
        .await?;
    if n == 0 {
        return Err(AiSandboxError::Ipc(
            "ipc server closed connection".to_string(),
        ));
    }
    if line.len() as u64 > MAX_IPC_LINE_BYTES {
        return Err(AiSandboxError::Ipc(
            "ipc response exceeds 1 MiB limit".to_string(),
        ));
    }
    let resp: IpcResponse = serde_json::from_str(&line)?;
    Ok(resp)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn debug_output_never_contains_the_proxy_token() {
        let response = IpcResponse::Registered {
            egress_proxy_addr: "127.0.0.1:9".to_string(),
            proxy_token: "s3cr3t-token".to_string(),
        };
        for text in [format!("{response:?}"), format!("{:#?}", Some(&response))] {
            assert!(!text.contains("s3cr3t"), "{text}");
            assert!(text.contains("127.0.0.1:9"), "{text}");
        }
    }

    struct DummyHandler;

    #[async_trait::async_trait]
    impl IpcHandler for DummyHandler {
        async fn handle(&self, _peer_uid: u32, req: IpcRequest) -> IpcResponse {
            match req {
                IpcRequest::GetPolicy => IpcResponse::Policy {
                    snapshot: Box::new(PolicySnapshot {
                        policy: EffectivePolicy::default(),
                        etag: None,
                        managed: false,
                        allow_new_sandboxes: true,
                        deny_reason: None,
                        stop_sandbox_ids: Vec::new(),
                    }),
                },
                _ => IpcResponse::Ok,
            }
        }
    }

    async fn start_server(
        sock: &Path,
        allowed: BTreeSet<u32>,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<Result<(), AiSandboxError>> {
        let srv_sock = sock.to_path_buf();
        let task = tokio::spawn(async move {
            serve_ipc(&srv_sock, &allowed, None, Arc::new(DummyHandler), cancel).await
        });
        for _ in 0..50 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        task
    }

    #[tokio::test]
    async fn ipc_roundtrips_with_current_uid() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("ai-sandbox.sock");
        let cancel = CancellationToken::new();
        let uid = nix::unistd::geteuid().as_raw();
        let task = start_server(&sock, BTreeSet::from([uid]), cancel.clone()).await;

        let resp = send_ipc_request(&sock, &IpcRequest::GetPolicy)
            .await
            .unwrap();
        assert!(matches!(resp, IpcResponse::Policy { .. }));

        cancel.cancel();
        let _ = task.await;
    }

    #[tokio::test]
    async fn ipc_refuses_peer_outside_allowlist() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("ai-sandbox.sock");
        let cancel = CancellationToken::new();
        let other = nix::unistd::geteuid().as_raw().wrapping_add(1);
        let task = start_server(&sock, BTreeSet::from([other]), cancel.clone()).await;

        let result = send_ipc_request(&sock, &IpcRequest::GetPolicy).await;
        assert!(result.is_err(), "peer not in allowlist must be refused");

        cancel.cancel();
        let _ = task.await;
    }

    #[tokio::test]
    async fn ipc_server_refuses_to_start_without_allowed_uids() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("ai-sandbox.sock");
        let result = serve_ipc(
            &sock,
            &BTreeSet::new(),
            None,
            Arc::new(DummyHandler),
            CancellationToken::new(),
        )
        .await;
        assert!(result.is_err());
        assert!(!sock.exists());
    }
}
