//! Local Unix-domain-socket IPC between the `penguin-ai-sandbox` system
//! module and the per-user sandbox runtime component.
//!
//! Enforces kernel peer-UID verification (`SO_PEERCRED` on Linux, `getpeereid`
//! on macOS, both via Tokio's `UnixStream::peer_cred`) on every connection. A
//! peer whose UID cannot be read, or is not in the allowlist, is refused on
//! every OS. Zero `unsafe` code.

#[cfg(unix)]
use nix::fcntl::{Flock, FlockArg};
#[cfg(unix)]
use std::collections::{BTreeSet, HashMap};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;

use serde::{Deserialize, Serialize};
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
#[cfg(unix)]
use tokio::sync::Semaphore;
#[cfg(unix)]
use tokio::task::JoinSet;
#[cfg(unix)]
use tokio_util::sync::CancellationToken;

#[cfg(unix)]
use crate::error::AiSandboxError;
use crate::flags::ResolvedFlags;
use crate::plugins::{McpIsolationMode, McpOsIsolationPlan};
use crate::policy::{EffectivePolicy, FsAccess, OrcaMetadata};
use crate::store::{AuditEvent, SandboxRecord};
use penguin_sdk::{BrokerRequest, BrokerResponse};

/// Maximum single-line IPC message size (1 MiB) to prevent unbounded memory growth.
pub const MAX_IPC_LINE_BYTES: u64 = 1_048_576;

#[cfg(unix)]
use crate::fd_budget::{FdBudget, FdUse};

#[cfg(unix)]
/// Bounds on what IPC peers can hold open.
#[derive(Debug, Clone)]
pub(crate) struct IpcLimits {
    /// Open connections across all peers.
    pub(crate) total: usize,
    /// Open connections of one UID; below `total`, so no UID can take it all.
    pub(crate) per_uid: usize,
    /// Longest wait for a peer to send a whole request, or to take a reply.
    pub(crate) idle: Duration,
    /// Descriptor budget shared with every egress proxy.
    pub(crate) budget: Arc<FdBudget>,
}

#[cfg(unix)]
impl Default for IpcLimits {
    fn default() -> Self {
        Self {
            total: 64,
            per_uid: 16,
            idle: Duration::from_secs(60),
            budget: FdBudget::process(),
        }
    }
}

/// How long requests being answered have to finish when the server stops.
#[cfg(unix)]
const CONNECTION_DRAIN: Duration = Duration::from_secs(2);
#[cfg(unix)]
/// First and longest pause after a failed `accept`.
const ACCEPT_BACKOFF: (Duration, Duration) = (Duration::from_millis(50), Duration::from_secs(1));
#[cfg(unix)]
/// An `accept` that only waits this long after a failure is working again.
const ACCEPT_RECOVERED_AFTER: Duration = Duration::from_millis(200);

/// Request sent by the user component to the system module over the local UDS.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    /// Lightweight liveness and status ping.
    Ping,
    /// Fetch the current effective policy and pending stop list.
    GetPolicy,
    /// Force a reload of host module config and return the updated policy snapshot.
    ReloadPolicy,
    /// List sandboxes owned by the calling peer UID.
    ListSandboxes,
    /// Request stop for a sandbox owned by the calling peer UID.
    StopSandbox {
        /// Sandbox ID.
        sandbox_id: String,
    },
    /// Prune stopped/dead-PID sandbox records owned by the calling peer UID.
    CleanSandboxes {
        /// When `true`, prune all stopped records owned by the caller regardless of age.
        #[serde(default)]
        all: bool,
        /// Minimum age in seconds since `started_at` when `all` is `false`.
        #[serde(default)]
        max_age_secs: u64,
    },
    /// Fetch recent audit events belonging to the calling peer UID.
    GetAuditEvents {
        /// Optional sandbox ID filter (must be owned by caller).
        #[serde(default)]
        sandbox_id: Option<String>,
        /// Maximum number of events to return (0 uses default 100; capped at 1000).
        #[serde(default)]
        limit: usize,
    },
    /// Register a newly started sandbox.
    RegisterSandbox {
        /// Sandbox ID.
        sandbox_id: String,
        /// Agent profile name.
        agent: String,
        /// ISO-8601 UTC start timestamp.
        started_at: String,
        /// Host PID, as the daemon sees it, of the process that lives exactly
        /// as long as the sandbox: not a wrapper, shell or launcher that
        /// exits while the sandbox runs on. Required: registration is refused
        /// without a pid the daemon sees alive. Once that process ends the
        /// sandbox is marked stopped and its proxy closed. The daemon records
        /// the process's start time with the pid (Linux), so a later process
        /// given the same pid is not taken for it.
        pid: Option<u32>,
        /// Optional human-readable session name.
        #[serde(default)]
        name: Option<String>,
        /// Optional workspace directory path.
        #[serde(default)]
        workdir: Option<String>,
        /// Optional Orca UI metadata (sanitized on ingest).
        #[serde(default)]
        orca: Option<OrcaMetadata>,
        /// Optional `gshell` client version string.
        #[serde(default)]
        gshell_version: Option<String>,
        /// Optional guest rootfs/image fingerprint.
        #[serde(default)]
        guest_fingerprint: Option<String>,
        /// Optional enabled sandbox feature tags.
        #[serde(default)]
        features: Vec<String>,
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
        /// Target path to evaluate. `~/` expands to the caller's own home,
        /// looked up by kernel-checked peer UID.
        path: String,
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
        /// The MCP server the plan is for; required on a managed machine.
        #[serde(default)]
        server: Option<String>,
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
    /// Resolved feature flags / kill-switches.
    #[serde(default)]
    pub flags: ResolvedFlags,
    /// Path to `<bin_dir>/current/runsc` when the runtime is verified installed.
    #[serde(default)]
    pub runtime_path: Option<String>,
    /// Daemon module version.
    #[serde(default)]
    pub daemon_version: String,
    /// Daemon host PID.
    #[serde(default)]
    pub daemon_pid: u32,
}

/// The outcome of a `RecordAudit` of which at least one event was stored.
/// The stored ones must not be sent again.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuditReceipt {
    /// Events stored.
    pub accepted: usize,
    /// Events not stored; each is counted as dropped.
    pub refused: usize,
    /// Zero-based positions in the request of the events not stored.
    pub refused_positions: Vec<usize>,
}

/// Response returned by the system module over the local UDS.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    /// Liveness and status response for [`IpcRequest::Ping`].
    Pong {
        /// Daemon module version.
        version: String,
        /// Daemon host PID.
        pid: u32,
        /// Active (non-stopped) sandboxes owned by the calling peer UID.
        active_sandboxes: usize,
        /// Whether this machine is in managed mode.
        managed: bool,
        /// Whether the pinned gVisor runtime is currently verified installed.
        runtime_installed: bool,
        /// Current applied policy ETag, if any.
        policy_etag: Option<String>,
    },
    /// Policy snapshot response.
    Policy {
        /// Snapshot payload.
        snapshot: Box<PolicySnapshot>,
    },
    /// Sandboxes owned by the calling peer UID.
    SandboxList {
        /// Owned sandbox records.
        sandboxes: Vec<SandboxRecord>,
    },
    /// Summary of a [`IpcRequest::CleanSandboxes`] sweep.
    CleanReport {
        /// Total records owned by the caller that were examined.
        examined: usize,
        /// Records removed.
        cleaned: usize,
        /// Records retained (running, stopping, or newer than `max_age_secs`).
        skipped: usize,
    },
    /// Recent audit events belonging to the calling peer UID.
    AuditList {
        /// Audit events (most recent first).
        events: Vec<AuditEvent>,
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
    /// The request was carried out.
    Ok {
        /// What became of each event of a `RecordAudit`; absent otherwise.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<AuditReceipt>,
    },
    /// Request refused or failed. For `RecordAudit`: no event was stored.
    Error {
        /// Error description.
        message: String,
    },
}

/// Written by hand so the proxy secret cannot reach a log through `{:?}`.
impl std::fmt::Debug for IpcResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pong {
                version,
                pid,
                active_sandboxes,
                managed,
                runtime_installed,
                policy_etag,
            } => f
                .debug_struct("Pong")
                .field("version", version)
                .field("pid", pid)
                .field("active_sandboxes", active_sandboxes)
                .field("managed", managed)
                .field("runtime_installed", runtime_installed)
                .field("policy_etag", policy_etag)
                .finish(),
            Self::Policy { snapshot } => f
                .debug_struct("Policy")
                .field("snapshot", snapshot)
                .finish(),
            Self::SandboxList { sandboxes } => f
                .debug_struct("SandboxList")
                .field("sandboxes", sandboxes)
                .finish(),
            Self::CleanReport {
                examined,
                cleaned,
                skipped,
            } => f
                .debug_struct("CleanReport")
                .field("examined", examined)
                .field("cleaned", cleaned)
                .field("skipped", skipped)
                .finish(),
            Self::AuditList { events } => {
                f.debug_struct("AuditList").field("events", events).finish()
            }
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
            Self::Ok { audit: None } => f.write_str("Ok"),
            Self::Ok { audit } => f.debug_struct("Ok").field("audit", audit).finish(),
            Self::Error { message } => f.debug_struct("Error").field("message", message).finish(),
        }
    }
}

impl IpcResponse {
    /// The plain acknowledgement.
    pub const OK: Self = Self::Ok { audit: None };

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

    /// Told when the server starts failing to accept connections (with the
    /// reason) and when it accepts again (`None`).
    fn accept_state(&self, _error: Option<String>) {}
}

/// Where connections come from; a seam so that tests can make `accept` fail.
#[cfg(unix)]
#[async_trait::async_trait]
trait Accept: Send + Sync {
    async fn accept(&self) -> std::io::Result<UnixStream>;
}

#[cfg(unix)]
#[async_trait::async_trait]
impl Accept for UnixListener {
    async fn accept(&self) -> std::io::Result<UnixStream> {
        UnixListener::accept(self).await.map(|(stream, _)| stream)
    }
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
    limits: IpcLimits,
    /// Device and inode of the socket this server created.
    identity: (u64, u64),
    /// Held while serving, so that no other instance takes the path.
    _lock: Flock<std::fs::File>,
}

/// Device and inode of the file at `path` itself.
#[cfg(unix)]
fn identity(path: &Path) -> std::io::Result<(u64, u64)> {
    let meta = std::fs::symlink_metadata(path)?;
    Ok((meta.dev(), meta.ino()))
}

/// Refuses a socket path that an allowed user other than the service's own
/// could never reach: a directory on the way grants search to neither its
/// group nor others. ACLs and group membership are not looked at, so only the
/// certain case is reported.
#[cfg(unix)]
fn check_reachable(socket_path: &Path, allowed: &BTreeSet<u32>) -> Result<(), AiSandboxError> {
    let euid = nix::unistd::geteuid().as_raw();
    let others: Vec<u32> = allowed
        .iter()
        .copied()
        .filter(|&uid| uid != 0 && uid != euid)
        .collect();
    let Some(parent) = socket_path.parent().filter(|_| !others.is_empty()) else {
        return Ok(());
    };
    for dir in std::fs::canonicalize(parent)?.ancestors() {
        let meta = std::fs::metadata(dir)?;
        let shut_out = meta.mode() & 0o011 == 0
            && others
                .iter()
                .any(|&uid| uid != meta.uid() || meta.mode() & 0o100 == 0);
        if shut_out {
            return Err(AiSandboxError::Ipc(format!(
                "allowed_uids lists other users but they cannot enter {} (mode {:o}); \
                 with systemd set RuntimeDirectoryMode=0755",
                dir.display(),
                meta.mode() & 0o7777
            )));
        }
    }
    Ok(())
}

/// Takes `<socket>.lock`, which stays on disk: removing it would let two
/// instances each lock a different file.
#[cfg(unix)]
fn lock_socket(socket_path: &Path) -> Result<Flock<std::fs::File>, AiSandboxError> {
    let mut name = socket_path.as_os_str().to_os_string();
    name.push(".lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(PathBuf::from(name))?;
    Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|(_, err)| {
        AiSandboxError::Ipc(format!(
            "another instance holds {}: {err}",
            socket_path.display()
        ))
    })
}

/// Removes a socket nothing listens on. Anything that may still be in use is
/// left and reported.
#[cfg(unix)]
fn remove_stale_socket(socket_path: &Path) -> Result<(), AiSandboxError> {
    match std::os::unix::net::UnixStream::connect(socket_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
            Ok(std::fs::remove_file(socket_path)?)
        }
        Ok(_) => Err(AiSandboxError::Ipc(format!(
            "{} is in use by another process",
            socket_path.display()
        ))),
        Err(err) => Err(AiSandboxError::Ipc(format!(
            "cannot tell whether {} is in use: {err}",
            socket_path.display()
        ))),
    }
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
    check_reachable(socket_path, &allowed_uids)?;
    let lock = lock_socket(socket_path)?;
    remove_stale_socket(socket_path)?;

    let listener = UnixListener::bind(socket_path)?;
    if let Err(err) = secure_socket(socket_path, socket_gid) {
        let _ = std::fs::remove_file(socket_path);
        return Err(err);
    }
    Ok(IpcServer {
        identity: identity(socket_path)?,
        _lock: lock,
        listener,
        path: socket_path.to_path_buf(),
        allowed_uids,
        limits: IpcLimits::default(),
    })
}

#[cfg(unix)]
impl IpcServer {
    /// Takes connections from `budget`, which the proxies share.
    pub(crate) fn limit_descriptors(&mut self, budget: Arc<FdBudget>) {
        self.limits.budget = budget;
    }

    /// Accepts until `cancel`, which also closes every open connection. A
    /// failed `accept` is retried and reported, never fatal.
    pub(crate) async fn serve(
        self,
        handler: Arc<dyn IpcHandler>,
        cancel: CancellationToken,
    ) -> Result<(), AiSandboxError> {
        accept_loop(
            &self.listener,
            &self.allowed_uids,
            self.limits.clone(),
            handler,
            cancel,
        )
        .await;
        if identity(&self.path).is_ok_and(|now| now == self.identity) {
            std::fs::remove_file(&self.path)?;
        }
        Ok(())
    }
}

#[cfg(unix)]
async fn accept_loop(
    listener: &dyn Accept,
    allowed_uids: &BTreeSet<u32>,
    limits: IpcLimits,
    handler: Arc<dyn IpcHandler>,
    cancel: CancellationToken,
) {
    let total = Arc::new(Semaphore::new(limits.total));
    // One entry per allowed UID that has connected.
    let mut per_uid: HashMap<u32, Arc<Semaphore>> = HashMap::new();
    let mut backoff: Option<Duration> = None;
    // Dropped with the loop, which ends every connection still open.
    let mut connections = JoinSet::new();
    loop {
        while let Some(ended) = connections.try_join_next() {
            report_connection(ended);
        }
        let accepted = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            accepted = async {
                match backoff {
                    None => Some(listener.accept().await),
                    Some(delay) => {
                        tokio::time::sleep(delay).await;
                        tokio::time::timeout(ACCEPT_RECOVERED_AFTER, listener.accept())
                            .await
                            .ok()
                    }
                }
            } => accepted,
        };
        let stream = match accepted {
            Some(Err(err)) => {
                if backoff.is_none() {
                    tracing::error!(error = %err, "ai-sandbox IPC accept is failing");
                    handler.accept_state(Some(format!("accept failed: {err}")));
                }
                backoff = Some(backoff.map_or(ACCEPT_BACKOFF.0, |d| (d * 2).min(ACCEPT_BACKOFF.1)));
                continue;
            }
            other => {
                if backoff.take().is_some() {
                    handler.accept_state(None);
                }
                match other {
                    Some(Ok(stream)) => stream,
                    _ => continue,
                }
            }
        };
        let peer_uid = stream.peer_cred().ok().map(|cred| cred.uid());
        let Some(uid) = peer_allowed(peer_uid, allowed_uids) else {
            tracing::warn!(?peer_uid, "refused ai-sandbox IPC peer");
            continue;
        };
        let own = per_uid
            .entry(uid)
            .or_insert_with(|| Arc::new(Semaphore::new(limits.per_uid)));
        let (Ok(own), Ok(all)) = (
            Arc::clone(own).try_acquire_owned(),
            Arc::clone(&total).try_acquire_owned(),
        ) else {
            tracing::debug!(uid, "ai-sandbox IPC connection limit reached");
            continue;
        };
        let Some(fd) = limits.budget.take(uid, FdUse::Ipc) else {
            tracing::debug!(uid, "ai-sandbox descriptor budget reached");
            continue;
        };
        let handler = Arc::clone(&handler);
        let cancel = cancel.clone();
        let idle = limits.idle;
        let pid = stream.peer_cred().ok().and_then(|cred| cred.pid());
        connections.spawn(async move {
            let _permits = (own, all, fd);
            let peer = Peer { uid, pid };
            if let Err(err) = handle_connection(stream, peer, handler, cancel, idle).await {
                tracing::debug!(uid, error = %err, "ai-sandbox IPC connection ended");
            }
        });
    }
    // Requests being answered get a moment to finish; the rest are dropped.
    let finished = tokio::time::timeout(CONNECTION_DRAIN, async {
        while let Some(ended) = connections.join_next().await {
            report_connection(ended);
        }
    });
    if finished.await.is_err() {
        tracing::warn!("dropping ai-sandbox IPC requests still running at stop");
        connections.shutdown().await;
    }
}

#[cfg(unix)]
fn report_connection(ended: Result<(), tokio::task::JoinError>) {
    if let Err(err) = ended {
        tracing::error!(error = %err, "ai-sandbox IPC connection task failed");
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

/// What the kernel says of the other end of a connection.
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
struct Peer {
    uid: u32,
    /// Its pid as the daemon sees it, if it can.
    pid: Option<i32>,
}

/// How many pid namespaces a `/proc/<pid>/status` lists, from the reader's
/// down to the process's own.
#[cfg(any(target_os = "linux", all(unix, test)))]
fn namespace_depth(status: &str) -> usize {
    let line = status.lines().find_map(|l| l.strip_prefix("NSpid:"));
    line.map_or(0, |ids| ids.split_ascii_whitespace().count())
}

/// Whether a pid the peer names means the same process to the daemon. A peer
/// the daemon sees is in its pid namespace or beneath it, so an equal depth
/// means the same one.
#[cfg(target_os = "linux")]
fn shares_pid_namespace(peer_pid: Option<i32>) -> bool {
    let depth = |who: String| {
        std::fs::read_to_string(format!("/proc/{who}/status"))
            .ok()
            .map(|text| namespace_depth(&text))
    };
    let Some(pid) = peer_pid.filter(|pid| *pid > 0) else {
        return false;
    };
    depth(pid.to_string()).is_some_and(|peer| depth("self".to_string()) == Some(peer))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn shares_pid_namespace(_peer_pid: Option<i32>) -> bool {
    true
}

#[cfg(unix)]
async fn handle_connection(
    stream: UnixStream,
    peer: Peer,
    handler: Arc<dyn IpcHandler>,
    cancel: CancellationToken,
    idle: Duration,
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
            n = tokio::time::timeout(idle, bounded.read_line(&mut line)) => match n {
                Ok(n) => n?,
                Err(_) => break,
            },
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
            Ok(IpcRequest::RegisterSandbox { .. }) if !shares_pid_namespace(peer.pid) => {
                IpcResponse::Error {
                    message: "registration refused: the caller is not in the daemon's pid \
                              namespace, so its pid would name another process"
                        .to_string(),
                }
            }
            Ok(req) => handler.handle(peer.uid, req).await,
            Err(e) => IpcResponse::Error {
                message: format!("invalid ipc request: {e}"),
            },
        };
        let mut encoded = serde_json::to_vec(&resp)?;
        encoded.push(b'\n');
        tokio::select! {
            _ = cancel.cancelled() => break,
            written = tokio::time::timeout(idle, writer.write_all(&encoded)) => match written {
                Ok(written) => written?,
                Err(_) => break,
            },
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
                        flags: ResolvedFlags::default(),
                        runtime_path: None,
                        daemon_version: String::new(),
                        daemon_pid: 0,
                    }),
                },
                _ => IpcResponse::OK,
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

    /// Temp directory whose path other UIDs can traverse (macOS `$TMPDIR` is 0700).
    fn traversable_tempdir() -> TempDir {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new_in("/tmp").unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        dir
    }

    #[tokio::test]
    async fn ipc_refuses_peer_outside_allowlist() {
        let dir = traversable_tempdir();
        let sock = dir.path().join("ai-sandbox.sock");
        let cancel = CancellationToken::new();
        let other = nix::unistd::geteuid().as_raw().wrapping_add(1);
        let task = start_server(&sock, BTreeSet::from([other]), cancel.clone()).await;
        assert!(sock.exists(), "ipc server failed to bind");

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
        let dir = traversable_tempdir();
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

    /// A listener whose `accept` fails while `failing` is set, as it does when
    /// the process is out of file descriptors.
    struct Flaky {
        listener: UnixListener,
        failing: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl Accept for Flaky {
        async fn accept(&self) -> std::io::Result<UnixStream> {
            if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(std::io::Error::from_raw_os_error(24));
            }
            Accept::accept(&self.listener).await
        }
    }

    #[derive(Default)]
    struct States(std::sync::Mutex<Vec<Option<String>>>);

    #[async_trait::async_trait]
    impl IpcHandler for States {
        async fn handle(&self, _peer_uid: u32, _req: IpcRequest) -> IpcResponse {
            IpcResponse::OK
        }
        fn accept_state(&self, error: Option<String>) {
            self.0.lock().unwrap().push(error);
        }
    }

    async fn until(mut done: impl FnMut() -> bool) {
        for _ in 0..500 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("condition not reached");
    }

    fn serve_with(
        listener: Arc<dyn Accept>,
        limits: IpcLimits,
        handler: Arc<dyn IpcHandler>,
    ) -> CancellationToken {
        let cancel = CancellationToken::new();
        let allowed = BTreeSet::from([nix::unistd::geteuid().as_raw()]);
        let server_cancel = cancel.clone();
        tokio::spawn(async move {
            accept_loop(&*listener, &allowed, limits, handler, server_cancel).await;
        });
        cancel
    }

    #[tokio::test]
    async fn accept_errors_are_reported_and_the_server_recovers() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("s");
        let flaky = Arc::new(Flaky {
            listener: UnixListener::bind(&sock).unwrap(),
            failing: true.into(),
        });
        let states = Arc::new(States::default());
        let cancel = serve_with(flaky.clone(), IpcLimits::default(), states.clone());

        until(|| !states.0.lock().unwrap().is_empty()).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        {
            let seen = states.0.lock().unwrap();
            assert_eq!(seen.len(), 1, "one report, not one per retry: {seen:?}");
            assert!(seen[0].as_deref().unwrap().contains("accept failed"));
        }

        // Recovers with nobody connecting, and then serves.
        flaky
            .failing
            .store(false, std::sync::atomic::Ordering::SeqCst);
        until(|| states.0.lock().unwrap().last() == Some(&None)).await;
        let reply = send_ipc_request(&sock, &IpcRequest::GetPolicy).await;
        assert!(matches!(reply, Ok(IpcResponse::Ok { .. })), "{reply:?}");
        cancel.cancel();
    }

    /// Whether the server answers on an already open connection.
    async fn answered(stream: &mut UnixStream) -> bool {
        if stream
            .write_all(b"{\"op\":\"get_policy\"}\n")
            .await
            .is_err()
        {
            return false;
        }
        let mut buf = [0u8; 16];
        matches!(
            tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await,
            Ok(Ok(n)) if n > 0
        )
    }

    #[tokio::test]
    async fn connections_are_capped_per_uid_and_in_total() {
        for (total, per_uid) in [(8, 2), (2, 8)] {
            let dir = TempDir::new().unwrap();
            let sock = dir.path().join("s");
            let listener = Arc::new(UnixListener::bind(&sock).unwrap());
            let limits = IpcLimits {
                total,
                per_uid,
                ..IpcLimits::default()
            };
            let cancel = serve_with(Arc::new(Shared(listener)), limits, Arc::new(DummyHandler));

            let mut first = UnixStream::connect(&sock).await.unwrap();
            let mut second = UnixStream::connect(&sock).await.unwrap();
            assert!(answered(&mut first).await && answered(&mut second).await);
            let mut third = UnixStream::connect(&sock).await.unwrap();
            assert!(!answered(&mut third).await, "{total}/{per_uid}");

            // A closed connection gives its slot back.
            drop(first);
            let mut freed = false;
            for _ in 0..100 {
                let mut next = UnixStream::connect(&sock).await.unwrap();
                if answered(&mut next).await {
                    freed = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(freed, "{total}/{per_uid}");
            cancel.cancel();
        }
    }

    #[tokio::test]
    async fn a_connection_takes_from_the_descriptor_budget() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("s");
        let listener = Arc::new(UnixListener::bind(&sock).unwrap());
        let limits = IpcLimits {
            budget: FdBudget::new(10, 1, 0),
            ..IpcLimits::default()
        };
        let cancel = serve_with(Arc::new(Shared(listener)), limits, Arc::new(DummyHandler));
        let mut first = UnixStream::connect(&sock).await.unwrap();
        assert!(answered(&mut first).await);
        let mut second = UnixStream::connect(&sock).await.unwrap();
        assert!(!answered(&mut second).await);
        cancel.cancel();
    }

    /// Answers after `delay`, recording whether it finished or was dropped.
    struct SlowHandler {
        delay: Duration,
        finished: Arc<std::sync::atomic::AtomicBool>,
        running: Arc<()>,
    }

    #[async_trait::async_trait]
    impl IpcHandler for SlowHandler {
        async fn handle(&self, _peer_uid: u32, _req: IpcRequest) -> IpcResponse {
            let _running = Arc::clone(&self.running);
            tokio::time::sleep(self.delay).await;
            self.finished
                .store(true, std::sync::atomic::Ordering::SeqCst);
            IpcResponse::OK
        }
    }

    #[tokio::test]
    async fn stopping_the_server_waits_for_requests_and_then_drops_them() {
        for (delay, finishes) in [
            (Duration::from_millis(200), true),
            (Duration::from_secs(600), false),
        ] {
            let dir = TempDir::new().unwrap();
            let sock = dir.path().join("s");
            let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let running = Arc::new(());
            let handler = Arc::new(SlowHandler {
                delay,
                finished: Arc::clone(&finished),
                running: Arc::clone(&running),
            });
            let listener = UnixListener::bind(&sock).unwrap();
            let cancel = CancellationToken::new();
            let stop = cancel.clone();
            let allowed = BTreeSet::from([nix::unistd::geteuid().as_raw()]);
            let server = tokio::spawn(async move {
                accept_loop(&listener, &allowed, IpcLimits::default(), handler, stop).await;
            });
            let mut client = UnixStream::connect(&sock).await.unwrap();
            client
                .write_all(b"{\"op\":\"get_policy\"}\n")
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                while Arc::strong_count(&running) < 3 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the request never started");
            cancel.cancel();
            tokio::time::timeout(Duration::from_secs(10), server)
                .await
                .expect("the server does not stop")
                .unwrap();
            assert_eq!(finished.load(std::sync::atomic::Ordering::SeqCst), finishes);
            // Only the test and the handler hold it: the request is gone.
            assert!(Arc::strong_count(&running) <= 2, "{delay:?}");
        }
    }

    fn me() -> BTreeSet<u32> {
        BTreeSet::from([nix::unistd::geteuid().as_raw()])
    }

    #[tokio::test]
    async fn a_second_instance_does_not_take_a_live_socket() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("s");
        let first = bind_ipc(&sock, me(), None).unwrap();
        let cancel = CancellationToken::new();
        let serving = tokio::spawn(first.serve(Arc::new(DummyHandler), cancel.clone()));

        assert!(
            bind_ipc(&sock, me(), None).is_err(),
            "second instance bound"
        );
        let mut client = UnixStream::connect(&sock).await.unwrap();
        assert!(answered(&mut client).await);
        cancel.cancel();
        serving.await.unwrap().unwrap();
        assert!(!sock.exists());
        bind_ipc(&sock, me(), None).expect("free once the first has gone");
    }

    #[tokio::test]
    async fn a_live_socket_held_without_the_lock_is_left_alone() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("s");
        let other = UnixListener::bind(&sock).unwrap();
        assert!(bind_ipc(&sock, me(), None).is_err());
        assert!(UnixStream::connect(&sock).await.is_ok());
        // Once nobody listens, what is left is stale and replaced.
        drop(other);
        // A process another test is starting holds a copy of the listener
        // until it has exec'd, so the socket can stay live for a moment.
        let mut bound = bind_ipc(&sock, me(), None);
        for _ in 0..200 {
            if bound.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            bound = bind_ipc(&sock, me(), None);
        }
        bound.expect("stale socket");
    }

    #[tokio::test]
    async fn an_exiting_server_leaves_a_socket_that_is_not_its_own() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("s");
        let server = bind_ipc(&sock, me(), None).unwrap();
        std::fs::remove_file(&sock).unwrap();
        let _other = UnixListener::bind(&sock).unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        server.serve(Arc::new(DummyHandler), cancel).await.unwrap();
        assert!(sock.exists(), "another server's socket was deleted");
    }

    /// Two instances starting together: neither listens yet.
    #[tokio::test]
    async fn an_instance_still_starting_already_holds_the_path() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("s");
        let starting = lock_socket(&sock).unwrap();
        assert!(bind_ipc(&sock, me(), None).is_err());
        drop(starting);
        bind_ipc(&sock, me(), None).expect("free again");
    }

    /// Binds and drops. A child another test has just spawned holds a copy of
    /// the previous server's lock until it execs, so "in use" is retried.
    fn rebind(sock: &Path, uids: BTreeSet<u32>) {
        for _ in 0..200 {
            match bind_ipc(sock, uids.clone(), None) {
                Ok(_) => return,
                Err(e) if e.to_string().contains("in use") => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("{e}"),
            }
        }
        panic!("{} stayed in use", sock.display());
    }

    /// A directory only this user can enter, as `RuntimeDirectoryMode=0700`
    /// makes it, shuts out every other user in `allowed_uids`.
    #[tokio::test]
    async fn a_socket_other_allowed_users_cannot_reach_is_an_error() {
        use std::os::unix::fs::PermissionsExt;
        // Not under TMPDIR: on macOS that is already closed to other users.
        let dir = TempDir::new_in("/tmp").unwrap();
        let run = dir.path().join("run");
        std::fs::create_dir(&run).unwrap();
        let sock = run.join("s");
        let euid = nix::unistd::geteuid().as_raw();
        let both = BTreeSet::from([euid, euid + 1]);
        let chmod = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        chmod(dir.path(), 0o711);

        chmod(&run, 0o700);
        let err = bind_ipc(&sock, both.clone(), None).err().expect("bound");
        assert!(err.to_string().contains(run.to_str().unwrap()), "{err}");
        // Alone, the owner is served; root can always enter.
        rebind(&sock, BTreeSet::from([euid, 0]));
        for mode in [0o711, 0o710] {
            chmod(&run, mode);
            rebind(&sock, both.clone());
        }
        // A closed directory further up counts too.
        chmod(dir.path(), 0o700);
        assert!(bind_ipc(&sock, both, None).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_peer_in_another_pid_namespace_cannot_register() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let register = IpcRequest::RegisterSandbox {
            sandbox_id: "s".to_string(),
            agent: "claude".to_string(),
            started_at: "2026-12-26T10:00:00Z".to_string(),
            pid: Some(1),
            name: None,
            workdir: None,
            orca: None,
            gshell_version: None,
            guest_fingerprint: None,
            features: Vec::new(),
        };
        let own = i32::try_from(std::process::id()).unwrap();
        // A pid of 0 or none is a peer the daemon cannot see.
        for (pid, served) in [(Some(own), true), (Some(0), false), (None, false)] {
            let (server, mut client) = UnixStream::pair().unwrap();
            let task = tokio::spawn(handle_connection(
                server,
                Peer { uid: 1, pid },
                Arc::new(DummyHandler),
                CancellationToken::new(),
                Duration::from_secs(5),
            ));
            let line = serde_json::to_string(&register).unwrap() + "\n";
            client.write_all(line.as_bytes()).await.unwrap();
            let mut reply = String::new();
            let mut reader = BufReader::new(&mut client);
            reader.read_line(&mut reply).await.unwrap();
            let refused = reply.contains("pid namespace");
            assert_eq!(
                refused,
                !served && cfg!(target_os = "linux"),
                "{pid:?}: {reply}"
            );
            drop(client);
            task.await.unwrap().unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_status_lists_one_id_per_pid_namespace() {
        assert_eq!(namespace_depth("Pid:\t7\nNSpid:\t7\n"), 1);
        assert_eq!(namespace_depth("NSpid:\t900\t7\n"), 2);
        assert_eq!(namespace_depth("Pid:\t7\n"), 0);
    }

    struct Shared(Arc<UnixListener>);

    #[async_trait::async_trait]
    impl Accept for Shared {
        async fn accept(&self) -> std::io::Result<UnixStream> {
            Accept::accept(&*self.0).await
        }
    }

    #[test]
    fn one_uid_cannot_take_every_connection_by_default() {
        let limits = IpcLimits::default();
        assert!(limits.per_uid < limits.total);
    }

    #[tokio::test]
    async fn an_idle_connection_is_closed() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("s");
        let listener = Arc::new(UnixListener::bind(&sock).unwrap());
        let limits = IpcLimits {
            idle: Duration::from_millis(100),
            ..IpcLimits::default()
        };
        let cancel = serve_with(Arc::new(Shared(listener)), limits, Arc::new(DummyHandler));
        for sent in [&b""[..], b"{\"op\":"] {
            let mut stream = UnixStream::connect(&sock).await.unwrap();
            stream.write_all(sent).await.unwrap();
            let mut buf = [0u8; 16];
            let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await;
            assert!(matches!(read, Ok(Ok(0))), "{sent:?}: {read:?}");
        }
        cancel.cancel();
    }
}
