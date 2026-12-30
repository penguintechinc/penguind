//! Local Unix-domain-socket IPC between the `penguin-ai-sandbox` system
//! module and the per-user sandbox runtime component.
//!
//! Enforces kernel peer-UID verification (`SO_PEERCRED` on Linux, `getpeereid`
//! on macOS, both via Tokio's `UnixStream::peer_cred`) on every connection. A
//! peer whose UID cannot be read, or is not in the allowlist, is refused on
//! every OS. Zero `unsafe` code.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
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
        /// Per-sandbox proxy secret, sent as a bearer token or `Basic` password.
        /// Returned only to the registering peer; never logged.
        proxy_token: String,
    },
    /// Filesystem access decision.
    FsDecision {
        /// Resolved access (`deny`, `read_only`, `read_write`, `none`).
        access: String,
        /// The path the decision is about, with every symlink resolved; only
        /// set when access is granted. The launcher must open and mount
        /// exactly this path, without following links.
        resolved_path: Option<String>,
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
            Self::FsDecision {
                access,
                resolved_path,
            } => f
                .debug_struct("FsDecision")
                .field("access", access)
                .field("resolved_path", resolved_path)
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

/// The peers served: the configured UIDs, or only this service's own UID.
/// Root is not implied.
#[cfg(unix)]
pub(crate) fn effective_allowlist(configured: &[u32], euid: u32) -> BTreeSet<u32> {
    if configured.is_empty() {
        BTreeSet::from([euid])
    } else {
        configured.iter().copied().collect()
    }
}

/// A peer whose UID cannot be read is refused.
#[cfg(unix)]
fn peer_allowed(peer_uid: Option<u32>, allowed: &BTreeSet<u32>) -> Option<u32> {
    peer_uid.filter(|uid| allowed.contains(uid))
}

/// Directory for the socket when `user_socket_path` is unset. It is outside the
/// private data directory so that a sandbox's user can reach the socket:
/// systemd's `RuntimeDirectory=` if set; else the user's `XDG_RUNTIME_DIR` when
/// an unprivileged service serves only itself; else a directory under `/run`
/// (`/var/run` on macOS), which the service must be able to create.
#[cfg(unix)]
pub(crate) fn default_socket_dir(
    runtime_directory: Option<&str>,
    xdg_runtime_dir: Option<&str>,
    euid: u32,
    serves_only_itself: bool,
) -> PathBuf {
    const NAME: &str = "penguin-ai-sandbox";
    let absolute = |value: Option<&str>| {
        value
            .and_then(|v| v.split(':').next())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let run = if cfg!(target_os = "macos") {
        "/var/run"
    } else {
        "/run"
    };
    absolute(runtime_directory)
        .or_else(|| absolute(xdg_runtime_dir).filter(|_| euid != 0 && serves_only_itself))
        .unwrap_or_else(|| PathBuf::from(run))
        .join(NAME)
}

/// Creates the default socket directory, traversable by the sandbox's user and
/// writable only by this service. An existing one must be a real directory the
/// service owns.
#[cfg(unix)]
pub(crate) fn prepare_socket_dir(dir: &Path) -> Result<(), AiSandboxError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    std::fs::create_dir_all(dir)?;
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.uid() != nix::unistd::geteuid().as_raw() {
        return Err(AiSandboxError::Ipc(format!(
            "socket directory '{}' is not a directory owned by this service",
            dir.display()
        )));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

/// A bound, secured IPC socket that is not yet serving.
#[cfg(unix)]
pub(crate) struct IpcServer {
    listener: UnixListener,
    path: PathBuf,
    allowed_uids: BTreeSet<u32>,
}

/// Binds `socket_path` for the peers in `allowed_uids`.
#[cfg(unix)]
pub(crate) fn bind_ipc(
    socket_path: &Path,
    allowed_uids: BTreeSet<u32>,
    socket_gid: Option<u32>,
) -> Result<IpcServer, AiSandboxError> {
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
    Ok(IpcServer {
        listener,
        path: socket_path.to_path_buf(),
        allowed_uids,
    })
}

#[cfg(unix)]
impl IpcServer {
    /// Accepts until `cancel`, which also closes every open connection.
    pub(crate) async fn serve(
        self,
        handler: Arc<dyn IpcHandler>,
        cancel: CancellationToken,
    ) -> Result<(), AiSandboxError> {
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                accept_res = self.listener.accept() => {
                    let (stream, _) = accept_res
                        .map_err(|e| AiSandboxError::Ipc(format!("accept failed: {e}")))?;
                    let peer_uid = stream.peer_cred().ok().map(|cred| cred.uid());
                    let Some(uid) = peer_allowed(peer_uid, &self.allowed_uids) else {
                        tracing::warn!(?peer_uid, "refused ai-sandbox IPC peer");
                        continue;
                    };
                    let h = Arc::clone(&handler);
                    let conn_cancel = cancel.clone();
                    tokio::spawn(async move {
                        let _ = handle_connection(stream, uid, h, conn_cancel).await;
                    });
                }
            }
        }

        let _ = std::fs::remove_file(&self.path);
        Ok(())
    }
}

/// Runs the local UDS server at `socket_path` until `cancel` is triggered.
///
/// Connections whose kernel peer UID is not in `allowed_uids` are rejected.
#[cfg(unix)]
pub async fn serve_ipc(
    socket_path: &Path,
    allowed_uids: &BTreeSet<u32>,
    socket_gid: Option<u32>,
    handler: Arc<dyn IpcHandler>,
    cancel: CancellationToken,
) -> Result<(), AiSandboxError> {
    bind_ipc(socket_path, allowed_uids.clone(), socket_gid)?
        .serve(handler, cancel)
        .await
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
    cancel: CancellationToken,
) -> Result<(), AiSandboxError> {
    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);
    loop {
        let mut line = String::new();
        // A request already being handled runs to completion, so that no
        // change is left half made; waiting on the peer does not.
        let mut bounded = (&mut buf_reader).take(MAX_IPC_LINE_BYTES + 1);
        let n = tokio::select! {
            _ = cancel.cancelled() => break,
            n = bounded.read_line(&mut line) => n?,
        };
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
        tokio::select! {
            _ = cancel.cancelled() => break,
            written = writer.write_all(&encoded) => written?,
        }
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

    #[test]
    fn the_default_allowlist_is_only_the_service_itself() {
        assert_eq!(effective_allowlist(&[], 1000), BTreeSet::from([1000]));
        assert_eq!(effective_allowlist(&[], 0), BTreeSet::from([0]));
        assert_eq!(effective_allowlist(&[7], 1000), BTreeSet::from([7]));
    }

    #[test]
    fn a_peer_without_a_readable_uid_is_refused() {
        let allowed = BTreeSet::from([0, 1000]);
        assert_eq!(peer_allowed(None, &allowed), None);
        assert_eq!(peer_allowed(Some(7), &allowed), None);
        assert_eq!(peer_allowed(Some(1000), &allowed), Some(1000));
    }

    #[tokio::test]
    async fn the_socket_is_open_to_its_owner_and_group_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("ai-sandbox.sock");
        let _server = bind_ipc(&sock, BTreeSet::from([1]), None).unwrap();
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o660);
    }

    #[test]
    fn the_default_socket_directory_is_reachable_and_platform_placed() {
        let run = if cfg!(target_os = "macos") {
            "/var/run/penguin-ai-sandbox"
        } else {
            "/run/penguin-ai-sandbox"
        };
        let dir = |rt, xdg, euid, own| default_socket_dir(rt, xdg, euid, own);
        assert_eq!(dir(None, None, 0, true), Path::new(run));
        assert_eq!(dir(None, Some("/run/user/0"), 0, true), Path::new(run));
        assert_eq!(dir(None, Some("/run/user/5"), 5, false), Path::new(run));
        assert_eq!(dir(Some("relative"), None, 5, true), Path::new(run));
        assert_eq!(
            dir(None, Some("/run/user/5"), 5, true),
            Path::new("/run/user/5/penguin-ai-sandbox")
        );
        assert_eq!(
            dir(
                Some("/run/penguind:/run/other"),
                Some("/run/user/5"),
                5,
                true
            ),
            Path::new("/run/penguind/penguin-ai-sandbox")
        );
    }

    #[test]
    fn the_default_socket_directory_is_traversable_and_not_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let base = TempDir::new().unwrap();
        let dir = base.path().join("sock");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        prepare_socket_dir(&dir).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);

        let link = base.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(prepare_socket_dir(&link).is_err());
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
