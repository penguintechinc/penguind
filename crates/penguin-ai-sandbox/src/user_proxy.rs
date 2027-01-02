//! User-space sandbox egress proxy, TLS ClientHello SNI inspector, and
//! version-manager binary path expansion (replacing the movable part of
//! `experiments/gvisor-sandbox`'s `gshelld`).
//!
//! Zero `unsafe` code: HTTP `CONNECT`, DNS-pinned SSRF checking, TLS SNI
//! parsing, and bidirectional relay are all implemented in safe Rust.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use rand::RngCore;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, RwLock, Semaphore, mpsc};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::error::AiSandboxError;
use crate::fd_budget::{FdBudget, FdUse};
use crate::policy::{
    EffectivePolicy, check_egress, check_playwright_egress, host_matches,
    is_playwright_browser_binary, new_uuid_v4, now_utc_z, playwright_fqdn_allowed,
};
use crate::store::{AuditEvent, bound_audit_strings};

const CONNECT_HEADER_MAX_BYTES: usize = 8192;
/// Maximum bytes buffered while reassembling a TLS ClientHello.
const CLIENT_HELLO_MAX_BYTES: usize = 64 * 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(5);
/// Concurrent CONNECT tunnels allowed per sandbox proxy.
const MAX_CONCURRENT_TUNNELS: usize = 64;
/// Connections per proxy that have not yet authenticated.
const MAX_PREAUTH_CONNECTIONS: usize = 32;
/// Connections per proxy whose owner is being looked up at once.
const MAX_PEER_LOOKUPS: usize = 16;
const IDLE_TIMEOUT: Duration = Duration::from_secs(900);
const RECHECK_INTERVAL: Duration = Duration::from_secs(1);
/// At most one failed-login summary event is written per this interval.
const AUTH_SUMMARY_INTERVAL: Duration = Duration::from_secs(60);
/// Sandbox id of failed-login summaries. Nobody has authenticated, so they are
/// never written under a sandbox's own id; registration refuses this id.
pub(crate) const UNAUTHENTICATED_SANDBOX_ID: &str = "unauthenticated";
const AUTH_CHALLENGE: &str =
    "Proxy-Authenticate: Basic realm=\"sandbox\"\r\nProxy-Authenticate: Bearer";
/// Resolved addresses tried (each one checked against policy) per CONNECT.
const MAX_CONNECT_ATTEMPTS: usize = 6;
/// Bounded audit queue between tunnels and the audit sink.
pub const AUDIT_CHANNEL_CAPACITY: usize = 1024;
const PROXY_TOKEN_BYTES: usize = 32;
const RELAY_BUFFER_BYTES: usize = 8192;

/// Resource limits of one proxy.
#[derive(Debug, Clone)]
pub(crate) struct ProxyLimits {
    pub header_timeout: Duration,
    pub preauth_slots: usize,
    pub lookup_slots: usize,
    pub tunnel_slots: usize,
    pub idle_timeout: Duration,
    pub recheck_interval: Duration,
    /// Port on which the ClientHello SNI is checked.
    pub sni_port: u16,
    /// Descriptor budget shared with every other proxy and the IPC server.
    pub budget: Arc<FdBudget>,
    /// The user whose share the connections of this proxy come from.
    pub account: u32,
}

impl Default for ProxyLimits {
    fn default() -> Self {
        Self {
            header_timeout: HEADER_TIMEOUT,
            preauth_slots: MAX_PREAUTH_CONNECTIONS,
            lookup_slots: MAX_PEER_LOOKUPS,
            tunnel_slots: MAX_CONCURRENT_TUNNELS,
            idle_timeout: IDLE_TIMEOUT,
            recheck_interval: RECHECK_INTERVAL,
            sni_port: 443,
            budget: FdBudget::process(),
            account: 0,
        }
    }
}

/// Looks up the UID of a connecting socket, given its address and ours.
type PeerLookup = Arc<dyn Fn(SocketAddr, SocketAddr) -> Option<u32> + Send + Sync>;

/// Who may connect to one proxy: the sandbox's owner and root. Loopback is
/// open to every local user, so without this any of them could hold all the
/// pre-login slots.
#[derive(Clone)]
struct PeerAccess {
    owner_uid: u32,
    lookup: PeerLookup,
}

impl PeerAccess {
    /// The check for this platform. Only Linux can name a loopback peer's UID;
    /// elsewhere the token is the only control.
    fn for_owner(owner_uid: u32) -> Option<Self> {
        #[cfg(target_os = "linux")]
        {
            Some(Self {
                owner_uid,
                lookup: Arc::new(crate::peer_uid::peer_uid),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = owner_uid;
            None
        }
    }

    /// A peer whose UID cannot be established is refused.
    async fn permits(&self, peer: SocketAddr, local: SocketAddr) -> bool {
        let lookup = Arc::clone(&self.lookup);
        let uid = tokio::task::spawn_blocking(move || lookup(peer, local)).await;
        matches!(uid, Ok(Some(uid)) if uid == self.owner_uid || uid == 0)
    }
}

/// Failed proxy logins, shared by every proxy of a module: a total, plus the
/// failures not yet reported in a summary event.
#[derive(Debug, Default)]
pub(crate) struct AuthFailures {
    total: AtomicU64,
    window: Mutex<(Option<Instant>, u64)>,
    peers_refused: AtomicU64,
}

impl AuthFailures {
    /// Number of failed logins since start.
    pub(crate) fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    /// Connections closed because another user made them.
    pub(crate) fn peers_refused(&self) -> u64 {
        self.peers_refused.load(Ordering::Relaxed)
    }

    /// Counts one failure. Returns how many to report when a summary is due.
    fn record(&self, now: Instant) -> Option<u64> {
        self.total.fetch_add(1, Ordering::Relaxed);
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        window.1 += 1;
        let due = window
            .0
            .is_none_or(|last| now.duration_since(last) >= AUTH_SUMMARY_INTERVAL);
        due.then(|| {
            window.0 = Some(now);
            std::mem::take(&mut window.1)
        })
    }
}

/// Running per-sandbox egress proxy handle.
pub struct SandboxEgressProxy {
    /// Loopback address (`127.0.0.1:<port>`) the sandbox connects to.
    pub listen_addr: SocketAddr,
    /// Per-sandbox secret (256-bit, hex). Required on every CONNECT, either as
    /// `Proxy-Authorization: Bearer <token>` or as the `Basic` password that
    /// `http://user:<token>@host` produces. Never logged.
    pub auth_token: String,
    audit_dropped: Arc<AtomicU64>,
    cancel: CancellationToken,
}

impl SandboxEgressProxy {
    /// Stops the accept loop and closes every active tunnel for this sandbox.
    pub fn stop(&self) {
        self.cancel.cancel();
    }

    /// Number of audit events dropped because the bounded audit queue was full.
    pub fn audit_dropped(&self) -> u64 {
        self.audit_dropped.load(Ordering::Relaxed)
    }
}

/// A proxy nobody holds any more must not keep serving.
impl Drop for SandboxEgressProxy {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Per-sandbox state shared by every tunnel task of one proxy.
struct TunnelContext {
    sandbox_id: String,
    policy: Arc<RwLock<EffectivePolicy>>,
    audit_tx: mpsc::Sender<AuditEvent>,
    audit_dropped: Arc<AtomicU64>,
    expected_token: Arc<str>,
    limits: ProxyLimits,
    listen_port: u16,
    auth_failures: Arc<AuthFailures>,
    tunnel_slots: Arc<Semaphore>,
}

/// Starts a loopback HTTP `CONNECT` egress proxy for `sandbox_id`, owned by
/// `owner_uid`.
///
/// On Linux a connection made by any UID but `owner_uid` or root, or by one
/// that cannot be established, is closed before anything is read from it.
///
/// Every outbound connection is:
/// 1. Authenticated with the per-sandbox bearer token (`407` otherwise).
/// 2. Resolved once via DNS (`tokio::net::lookup_host`), up to six addresses.
/// 3. Each address is checked against `policy` using the **exact resolved IP**
///    (`check_egress`), preventing DNS rebinding and private/metadata SSRF.
/// 4. Connected directly to the first checked address that accepts.
/// 5. On port 443 (when `policy.gvisor.enforce_tls_sni` is true), inspected for
///    a TLS ClientHello whose SNI matches the `CONNECT` hostname.
/// 6. Recorded as an [`AuditEvent`] sent to `audit_tx` (bounded; drops counted).
///
/// `stop()` cancels the accept loop and every tunnel task.
pub async fn start_egress_proxy(
    sandbox_id: String,
    policy: Arc<RwLock<EffectivePolicy>>,
    audit_tx: mpsc::Sender<AuditEvent>,
    owner_uid: u32,
) -> Result<SandboxEgressProxy, AiSandboxError> {
    let (dropped, failures) = (Arc::default(), Arc::default());
    let budget = FdBudget::process();
    start_egress_proxy_counting(
        sandbox_id, policy, audit_tx, owner_uid, dropped, failures, budget,
    )
    .await
}

/// [`start_egress_proxy`] with caller-owned dropped-event and failed-login
/// counters, so the counts outlive the proxy.
pub(crate) async fn start_egress_proxy_counting(
    sandbox_id: String,
    policy: Arc<RwLock<EffectivePolicy>>,
    audit_tx: mpsc::Sender<AuditEvent>,
    owner_uid: u32,
    audit_dropped: Arc<AtomicU64>,
    auth_failures: Arc<AuthFailures>,
    budget: Arc<FdBudget>,
) -> Result<SandboxEgressProxy, AiSandboxError> {
    let limits = ProxyLimits {
        budget,
        account: owner_uid,
        ..ProxyLimits::default()
    };
    start_egress_proxy_with(
        sandbox_id,
        policy,
        audit_tx,
        audit_dropped,
        auth_failures,
        limits,
        PeerAccess::for_owner(owner_uid),
    )
    .await
}

async fn start_egress_proxy_with(
    sandbox_id: String,
    policy: Arc<RwLock<EffectivePolicy>>,
    audit_tx: mpsc::Sender<AuditEvent>,
    audit_dropped: Arc<AtomicU64>,
    auth_failures: Arc<AuthFailures>,
    limits: ProxyLimits,
    access: Option<PeerAccess>,
) -> Result<SandboxEgressProxy, AiSandboxError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let listen_addr = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let loop_cancel = cancel.clone();
    let auth_token = generate_proxy_token();
    let preauth = Arc::new(Semaphore::new(limits.preauth_slots));
    let lookups = Arc::new(Semaphore::new(limits.lookup_slots));
    let tunnel_slots = Arc::new(Semaphore::new(limits.tunnel_slots));
    let shared = Arc::new(TunnelContext {
        sandbox_id,
        policy,
        audit_tx,
        audit_dropped: Arc::clone(&audit_dropped),
        expected_token: Arc::from(auth_token.as_str()),
        limits,
        listen_port: listen_addr.port(),
        auth_failures,
        tunnel_slots,
    });

    tokio::spawn(async move {
        loop {
            // `biased` checks cancellation first, so a stop never accepts a new tunnel.
            tokio::select! {
                biased;
                _ = loop_cancel.cancelled() => break,
                res = listener.accept() => match res {
                    Ok((stream, peer)) => {
                        // Waiting here leaves the excess in the backlog.
                        let lookup = tokio::select! {
                            _ = loop_cancel.cancelled() => break,
                            lookup = Arc::clone(&lookups).acquire_owned() => lookup,
                        };
                        let Ok(lookup) = lookup else {
                            break;
                        };
                        // Not the owner's share: that is charged once the
                        // peer is known to be the owner.
                        let pooled = if access.is_some() {
                            tokio::select! {
                                _ = loop_cancel.cancelled() => break,
                                pooled = shared.limits.budget.lookup_slot() => pooled,
                            }
                        } else {
                            None
                        };
                        let ctx = Arc::clone(&shared);
                        let (access, preauth) = (access.clone(), Arc::clone(&preauth));
                        let conn_cancel = loop_cancel.child_token();
                        tokio::spawn(async move {
                            let serve = async {
                                // Before a slot is taken.
                                if let Some(access) = &access
                                    && !access.permits(peer, listen_addr).await
                                {
                                    ctx.auth_failures.peers_refused.fetch_add(1, Ordering::Relaxed);
                                    return;
                                }
                                // Dropping the stream closes it.
                                let limits = &ctx.limits;
                                let Some(_fd) = limits.budget.take(limits.account, FdUse::Proxy)
                                else {
                                    return;
                                };
                                drop((pooled, lookup));
                                let Ok(permit) = preauth.try_acquire_owned() else {
                                    return;
                                };
                                if let Err(err) = handle_connect_client(stream, permit, &ctx).await {
                                    tracing::debug!(error = %err, "egress tunnel ended");
                                }
                            };
                            tokio::select! {
                                _ = conn_cancel.cancelled() => {}
                                _ = serve => {}
                            }
                        });
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        }
    });

    Ok(SandboxEgressProxy {
        listen_addr,
        auth_token,
        audit_dropped,
        cancel,
    })
}

/// Returns a fresh 256-bit random token, hex-encoded, from the thread CSPRNG.
fn generate_proxy_token() -> String {
    let mut bytes = [0u8; PROXY_TOKEN_BYTES];
    rand::rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Returns `true` only when the header carries `Proxy-Authorization` with the
/// expected token, as a bearer token or as a `Basic` password (any user name).
fn proxy_authorized(header: &[u8], expected: &str) -> bool {
    let Ok(text) = std::str::from_utf8(header) else {
        return false;
    };
    let value = text.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("proxy-authorization")
            .then(|| value.trim())
    });
    let Some((scheme, credential)) = value.and_then(|v| v.split_once(' ')) else {
        return false;
    };
    let matches = |presented: &[u8]| bool::from(presented.ct_eq(expected.as_bytes()));
    if scheme.eq_ignore_ascii_case("bearer") {
        matches(credential.trim().as_bytes())
    } else if scheme.eq_ignore_ascii_case("basic") {
        base64::engine::general_purpose::STANDARD
            .decode(credential.trim())
            .ok()
            .and_then(|pair| {
                let colon = pair.iter().position(|b| *b == b':')?;
                Some(matches(&pair[colon + 1..]))
            })
            .unwrap_or(false)
    } else {
        false
    }
}

/// Maximum accepted length of the optional `X-Penguin-Binary` CONNECT header.
const MAX_BINARY_HEADER_BYTES: usize = 512;

/// Parses the optional `X-Penguin-Binary` header from an HTTP `CONNECT` request.
///
/// Must be called ONLY after [`proxy_authorized`] succeeds. Rejects duplicate,
/// empty, overlong (> [`MAX_BINARY_HEADER_BYTES`]), non-UTF-8, or
/// control-character-bearing values.
fn parse_binary_header(header_bytes: &[u8]) -> Result<Option<String>, &'static str> {
    let text = match std::str::from_utf8(header_bytes) {
        Ok(t) => t,
        Err(_) => return Err("invalid_binary_header"),
    };
    let mut found: Option<String> = None;
    for line in text.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("x-penguin-binary") {
            continue;
        }
        if found.is_some() {
            return Err("duplicate_binary_header");
        }
        let trimmed = value.trim_matches(|c| c == ' ' || c == '\t');
        if trimmed.is_empty()
            || trimmed.len() > MAX_BINARY_HEADER_BYTES
            || trimmed.chars().any(char::is_control)
        {
            return Err("invalid_binary_header");
        }
        found = Some(trimmed.to_string());
    }
    Ok(found)
}

/// Writes an error reply without letting a client that does not read hold the
/// connection open.
async fn reply_error(
    ctx: &TunnelContext,
    client: &mut TcpStream,
    code: u16,
    reason: &str,
    extra_header: Option<&str>,
) {
    let write = write_http_error(client, code, reason, extra_header);
    let _ = tokio::time::timeout(ctx.limits.header_timeout, write).await;
}

fn record_auth_failure(ctx: &TunnelContext) {
    if let Some(count) = ctx.auth_failures.record(Instant::now()) {
        let reason = format!("proxy_auth_required count={count}");
        let mut event = audit_event(ctx, None, ctx.listen_port, false, Some(&reason), None, None);
        event.sandbox_id = UNAUTHENTICATED_SANDBOX_ID.to_string();
        send_audit(ctx, event);
    }
}

enum HeaderRead {
    Complete { header_end: usize, total: usize },
    TooLarge,
    Closed,
}

async fn read_connect_header(
    client: &mut TcpStream,
    buf: &mut [u8],
) -> std::io::Result<HeaderRead> {
    let mut total = 0usize;
    loop {
        if total >= buf.len() {
            return Ok(HeaderRead::TooLarge);
        }
        let n = client.read(&mut buf[total..]).await?;
        if n == 0 {
            return Ok(HeaderRead::Closed);
        }
        total += n;
        if let Some(header_end) = find_header_end(&buf[..total]) {
            return Ok(HeaderRead::Complete { header_end, total });
        }
    }
}

/// Orders resolved addresses IPv4 first (matching gshell) and caps the list.
fn order_candidates(mut addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    addrs.sort_by_key(|a| !a.is_ipv4());
    addrs.truncate(MAX_CONNECT_ATTEMPTS);
    addrs
}

async fn handle_connect_client(
    mut client: TcpStream,
    preauth: OwnedSemaphorePermit,
    ctx: &TunnelContext,
) -> Result<(), AiSandboxError> {
    let mut buf = vec![0u8; CONNECT_HEADER_MAX_BYTES];
    let (header_end, total) = match tokio::time::timeout(
        ctx.limits.header_timeout,
        read_connect_header(&mut client, &mut buf),
    )
    .await
    {
        Ok(Ok(HeaderRead::Complete { header_end, total })) => (header_end, total),
        Ok(Ok(HeaderRead::TooLarge)) => {
            reply_error(ctx, &mut client, 400, "header_too_large", None).await;
            return Ok(());
        }
        Ok(Ok(HeaderRead::Closed)) | Ok(Err(_)) | Err(_) => return Ok(()),
    };

    if !proxy_authorized(&buf[..header_end], &ctx.expected_token) {
        record_auth_failure(ctx);
        let challenge = Some(AUTH_CHALLENGE);
        reply_error(ctx, &mut client, 407, "proxy_auth_required", challenge).await;
        return Ok(());
    }
    // Authenticated: leave the pre-auth pool and take a tunnel slot.
    drop(preauth);
    let Ok(_slot) = ctx.tunnel_slots.try_acquire() else {
        reply_error(ctx, &mut client, 503, "proxy_busy", None).await;
        return Ok(());
    };

    let (host, port) = match parse_http_connect(&buf[..header_end]) {
        Some(parsed) => parsed,
        None => {
            reply_error(ctx, &mut client, 400, "invalid_connect_request", None).await;
            return Ok(());
        }
    };

    // Only parsed and trusted after proxy_authorized() succeeds above.
    let binary = match parse_binary_header(&buf[..header_end]) {
        Ok(b) => b,
        Err(reason) => {
            reply_error(ctx, &mut client, 400, reason, None).await;
            return Ok(());
        }
    };
    let bin_ref = binary.as_deref();
    let is_browser = bin_ref.is_some_and(is_playwright_browser_binary);

    let policy = ctx.policy.read().await.clone();
    if is_browser {
        // Browser binaries are governed exclusively by `policy.playwright` and
        // never fall back to general `policy.network.endpoints`.
        if !policy.playwright.enabled {
            emit_audit(
                ctx,
                Some(&host),
                port,
                false,
                Some("playwright_disabled"),
                None,
                bin_ref,
            );
            reply_error(ctx, &mut client, 403, "playwright_disabled", None).await;
            return Ok(());
        }
        if !policy.playwright.allow_ports.contains(&port) {
            emit_audit(
                ctx,
                Some(&host),
                port,
                false,
                Some("playwright_port_not_allowed"),
                None,
                bin_ref,
            );
            reply_error(ctx, &mut client, 403, "playwright_port_not_allowed", None).await;
            return Ok(());
        }
        if host.parse::<IpAddr>().is_err() && !playwright_fqdn_allowed(&policy.playwright, &host) {
            emit_audit(
                ctx,
                Some(&host),
                port,
                false,
                Some("playwright_no_matching_rule"),
                None,
                bin_ref,
            );
            reply_error(ctx, &mut client, 403, "playwright_no_matching_rule", None).await;
            return Ok(());
        }
    } else {
        let has_matching_rule = policy.network.endpoints.iter().any(|r| {
            r.port == port
                && host_matches(&r.host, &host)
                && (r.binaries.is_empty()
                    || bin_ref.is_some_and(|b| r.binaries.iter().any(|rb| rb == b)))
        });
        if !has_matching_rule {
            emit_audit(
                ctx,
                Some(&host),
                port,
                false,
                Some("no_matching_endpoint_rule"),
                None,
                bin_ref,
            );
            reply_error(ctx, &mut client, 403, "no_matching_endpoint_rule", None).await;
            return Ok(());
        }
    }

    let resolved = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        match tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
        {
            Ok(Ok(iter)) => iter.collect::<Vec<_>>(),
            _ => {
                emit_audit(
                    ctx,
                    Some(&host),
                    port,
                    false,
                    Some("dns_resolution_failed"),
                    None,
                    bin_ref,
                );
                reply_error(ctx, &mut client, 502, "dns_resolution_failed", None).await;
                return Ok(());
            }
        }
    };
    let candidates = order_candidates(resolved);
    if candidates.is_empty() {
        emit_audit(
            ctx,
            Some(&host),
            port,
            false,
            Some("no_resolved_addresses"),
            None,
            bin_ref,
        );
        reply_error(ctx, &mut client, 502, "no_resolved_addresses", None).await;
        return Ok(());
    }

    // The upstream socket is a second descriptor of the owner's share.
    let Some(_fd) = ctx.limits.budget.take(ctx.limits.account, FdUse::Proxy) else {
        reply_error(ctx, &mut client, 503, "proxy_busy", None).await;
        return Ok(());
    };

    // Every candidate is checked against policy with its own IP; the first
    // allowed address that accepts the connection wins.
    let mut last_reason = String::from(if is_browser {
        "playwright_no_matching_rule"
    } else {
        "no_matching_endpoint_rule"
    });
    let mut last_rule: Option<String> = None;
    let mut connected: Option<(TcpStream, IpAddr, Option<String>)> = None;
    for addr in candidates {
        let decision = if is_browser {
            check_playwright_egress(&policy.playwright, &host, port, Some(addr.ip()))
        } else {
            check_egress(&policy, &host, port, addr.ip(), bin_ref)
        };
        if !decision.allowed {
            last_reason = decision.reason;
            last_rule = decision.matched_rule;
            continue;
        }
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                connected = Some((stream, addr.ip(), decision.matched_rule));
                break;
            }
            _ => {
                last_reason = "upstream_connect_failed".to_string();
                last_rule = decision.matched_rule;
            }
        }
    }

    let Some((mut upstream, ip, matched_rule)) = connected else {
        let code = if last_reason == "upstream_connect_failed" {
            502
        } else {
            403
        };
        emit_audit(
            ctx,
            Some(&host),
            port,
            false,
            Some(&last_reason),
            last_rule.as_deref(),
            bin_ref,
        );
        reply_error(ctx, &mut client, code, &last_reason, None).await;
        return Ok(());
    };

    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;

    // Bytes pipelined after the CONNECT header belong to the tunnel.
    let leftover = buf[header_end..total].to_vec();
    if port == ctx.limits.sni_port && policy.gvisor.enforce_tls_sni {
        let hello = match tokio::time::timeout(
            CLIENT_HELLO_TIMEOUT,
            read_client_hello(&mut client, leftover),
        )
        .await
        {
            Ok(Ok(hello)) => hello,
            Ok(Err(reason)) => {
                emit_audit(
                    ctx,
                    Some(&host),
                    port,
                    false,
                    Some(reason),
                    matched_rule.as_deref(),
                    bin_ref,
                );
                return Ok(());
            }
            Err(_) => {
                emit_audit(
                    ctx,
                    Some(&host),
                    port,
                    false,
                    Some("tls_client_hello_incomplete"),
                    matched_rule.as_deref(),
                    bin_ref,
                );
                return Ok(());
            }
        };
        match parse_tls_client_hello_sni(&hello) {
            None => {
                emit_audit(
                    ctx,
                    Some(&host),
                    port,
                    false,
                    Some("tls_sni_missing"),
                    matched_rule.as_deref(),
                    bin_ref,
                );
                return Ok(());
            }
            Some(sni) if !host_matches(&host, &sni) => {
                emit_audit(
                    ctx,
                    Some(&host),
                    port,
                    false,
                    Some("tls_sni_mismatch"),
                    matched_rule.as_deref(),
                    bin_ref,
                );
                return Ok(());
            }
            Some(_) => {}
        }
        upstream.write_all(&hello).await?;
    } else if !leftover.is_empty() {
        upstream.write_all(&leftover).await?;
    }

    emit_audit(
        ctx,
        Some(&host),
        port,
        true,
        Some("allowed"),
        matched_rule.as_deref(),
        bin_ref,
    );

    tokio::select! {
        _ = relay(&mut client, &mut upstream, ctx.limits.idle_timeout) => {}
        _ = policy_revoked(ctx, &host, port, ip, bin_ref, is_browser) => {
            let reason = Some("policy_revoked");
            emit_audit(ctx, Some(&host), port, false, reason, matched_rule.as_deref(), bin_ref);
        }
    }
    Ok(())
}

/// Returns once the live policy no longer allows an open tunnel.
async fn policy_revoked(
    ctx: &TunnelContext,
    host: &str,
    port: u16,
    ip: IpAddr,
    binary: Option<&str>,
    is_browser: bool,
) {
    loop {
        tokio::time::sleep(ctx.limits.recheck_interval).await;
        let policy = ctx.policy.read().await;
        let allowed = if is_browser {
            check_playwright_egress(&policy.playwright, host, port, Some(ip)).allowed
        } else {
            check_egress(&policy, host, port, ip, binary).allowed
        };
        if !allowed {
            return;
        }
    }
}

/// Copies both directions until both ends close, either fails, or no byte has
/// moved either way for `idle_timeout`.
async fn relay(client: &mut TcpStream, upstream: &mut TcpStream, idle_timeout: Duration) {
    let (client_read, client_write) = client.split();
    let (upstream_read, upstream_write) = upstream.split();
    let last = Mutex::new(Instant::now());
    let idle = async {
        loop {
            let seen = *last.lock().unwrap_or_else(PoisonError::into_inner);
            if seen.elapsed() >= idle_timeout {
                return;
            }
            tokio::time::sleep(idle_timeout - seen.elapsed().min(idle_timeout)).await;
        }
    };
    tokio::select! {
        _ = async {
            tokio::try_join!(
                pump(client_read, upstream_write, &last),
                pump(upstream_read, client_write, &last),
            )
        } => {}
        _ = idle => {}
    }
}

async fn pump<R, W>(mut from: R, mut to: W, last: &Mutex<Instant>) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; RELAY_BUFFER_BYTES];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            return to.shutdown().await;
        }
        to.write_all(&buf[..n]).await?;
        *last.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }
}

/// Reads until `initial` plus later reads hold one complete ClientHello
/// handshake message (possibly fragmented across TLS records). Returns the
/// raw bytes read, or a stable reason code.
async fn read_client_hello<R: AsyncRead + Unpin>(
    client: &mut R,
    initial: Vec<u8>,
) -> Result<Vec<u8>, &'static str> {
    let mut hello = initial;
    let mut tmp = [0u8; 4096];
    loop {
        match reassemble_client_hello(&hello) {
            Ok(_) => return Ok(hello),
            Err(HelloState::Invalid) => return Err("tls_client_hello_invalid"),
            Err(HelloState::Incomplete) => {}
        }
        if hello.len() >= CLIENT_HELLO_MAX_BYTES {
            return Err("tls_client_hello_too_large");
        }
        let n = client
            .read(&mut tmp)
            .await
            .map_err(|_| "tls_client_hello_incomplete")?;
        if n == 0 {
            return Err("tls_client_hello_incomplete");
        }
        hello.extend_from_slice(&tmp[..n]);
    }
}

fn emit_audit(
    ctx: &TunnelContext,
    host: Option<&str>,
    port: u16,
    allowed: bool,
    reason: Option<&str>,
    matched_rule: Option<&str>,
    binary_path: Option<&str>,
) {
    let event = audit_event(ctx, host, port, allowed, reason, matched_rule, binary_path);
    send_audit(ctx, event);
}

fn audit_event(
    ctx: &TunnelContext,
    host: Option<&str>,
    port: u16,
    allowed: bool,
    reason: Option<&str>,
    matched_rule: Option<&str>,
    binary_path: Option<&str>,
) -> AuditEvent {
    let mut event = AuditEvent {
        event_id: new_uuid_v4(),
        occurred_at: now_utc_z(),
        sandbox_id: ctx.sandbox_id.clone(),
        host: host.map(ToOwned::to_owned),
        port,
        allowed,
        reason: reason.map(ToOwned::to_owned),
        binary_path: binary_path.map(ToOwned::to_owned),
        matched_rule: matched_rule.map(ToOwned::to_owned),
    };
    bound_audit_strings(&mut event);
    event
}

fn send_audit(ctx: &TunnelContext, event: AuditEvent) {
    if ctx.audit_tx.try_send(event).is_err() {
        let total = ctx.audit_dropped.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::warn!(
            sandbox_id = %ctx.sandbox_id,
            dropped_total = total,
            "egress audit event dropped: queue full or closed"
        );
    }
}

async fn write_http_error<W: AsyncWrite + Unpin>(
    stream: &mut W,
    code: u16,
    reason: &str,
    extra_header: Option<&str>,
) -> std::io::Result<()> {
    let phrase = match code {
        400 => "Bad Request",
        403 => "Forbidden",
        407 => "Proxy Authentication Required",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let extra = extra_header.map(|h| format!("{h}\r\n")).unwrap_or_default();
    let msg = format!(
        "HTTP/1.1 {code} {phrase}\r\nX-GShell-Reason: {reason}\r\n{extra}Connection: close\r\n\r\n"
    );
    stream.write_all(msg.as_bytes()).await
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

/// Parses an HTTP `CONNECT host:port HTTP/1.x` request line.
pub fn parse_http_connect(header_bytes: &[u8]) -> Option<(String, u16)> {
    let text = std::str::from_utf8(header_bytes).ok()?;
    let line = text.lines().next()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    if !method.eq_ignore_ascii_case("CONNECT") {
        return None;
    }
    let authority = parts.next()?;
    if let Some(rest) = authority.strip_prefix('[') {
        let (ip_str, port_part) = rest.split_once("]:")?;
        let port: u16 = port_part.parse().ok()?;
        if port == 0 {
            return None;
        }
        return Some((ip_str.to_string(), port));
    }
    let (host, port_str) = authority.rsplit_once(':')?;
    let port: u16 = port_str.parse().ok()?;
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

/// Outcome of trying to reassemble a ClientHello from buffered bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HelloState {
    /// More record bytes are needed.
    Incomplete,
    /// Not a ClientHello, or framing is inconsistent.
    Invalid,
}

/// Reassembles the handshake message of a ClientHello from one or more TLS
/// handshake records. Returns the complete handshake message (type, length,
/// body) once every fragment has arrived.
fn reassemble_client_hello(data: &[u8]) -> Result<Vec<u8>, HelloState> {
    let mut pos = 0usize;
    let mut hs: Vec<u8> = Vec::new();
    loop {
        let header = data.get(pos..pos + 5).ok_or(HelloState::Incomplete)?;
        if header[0] != 0x16 {
            return Err(HelloState::Invalid);
        }
        let rec_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let payload = data
            .get(pos + 5..pos + 5 + rec_len)
            .ok_or(HelloState::Incomplete)?;
        hs.extend_from_slice(payload);
        pos += 5 + rec_len;
        if hs.len() >= 4 {
            if hs[0] != 0x01 {
                return Err(HelloState::Invalid);
            }
            let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
            if hs_len > CLIENT_HELLO_MAX_BYTES {
                return Err(HelloState::Invalid);
            }
            if hs.len() >= 4 + hs_len {
                hs.truncate(4 + hs_len);
                return Ok(hs);
            }
        }
    }
}

/// Extracts the Server Name Indication (SNI) hostname from a TLS ClientHello
/// (single or multi-record), or returns `None` if the bytes are not a complete
/// valid ClientHello with SNI.
pub fn parse_tls_client_hello_sni(data: &[u8]) -> Option<String> {
    let record = reassemble_client_hello(data).ok()?;
    // Handshake header: type=0x01 (ClientHello), len(3)
    let hs_len = ((record[1] as usize) << 16) | ((record[2] as usize) << 8) | (record[3] as usize);
    let body = record.get(4..4 + hs_len)?;

    // client_version(2) + random(32)
    let mut pos = 34usize;
    // session_id
    let sid_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1 + sid_len)?;
    // cipher_suites
    let cs_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2 + cs_len)?;
    // compression_methods
    let comp_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1 + comp_len)?;
    // extensions
    let ext_total = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2;
    let ext_end = pos.checked_add(ext_total)?;
    if ext_end > body.len() {
        return None;
    }

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            return None;
        }
        if ext_type == 0x0000 {
            // server_name extension
            let ext = &body[pos..pos + ext_len];
            if ext.len() < 5 {
                return None;
            }
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let mut lpos = 2usize;
            let lend = 2 + list_len;
            if lend > ext.len() {
                return None;
            }
            while lpos + 3 <= lend {
                let name_type = ext[lpos];
                let name_len = u16::from_be_bytes([ext[lpos + 1], ext[lpos + 2]]) as usize;
                lpos += 3;
                if lpos + name_len > lend {
                    return None;
                }
                if name_type == 0x00 {
                    return std::str::from_utf8(&ext[lpos..lpos + name_len])
                        .ok()
                        .map(|s| s.to_ascii_lowercase());
                }
                lpos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

/// Expands version-manager (`rustup`) launcher binaries to their toolchain
/// equivalents for endpoint rules that already name the launcher binary.
///
/// Safety rules (per `2026-12-24-ai-sandbox-design.md`, "Host tools and version
/// managers"):
/// - Refuses any trusted tool folder that overlaps a `read_write` mount or the
///   working directory, both of which the sandbox can write.
/// - A candidate is kept only if its canonical path stays under the canonical
///   toolchains root (symlinks leaving the root are dropped) and lies under a
///   canonical `read_only` mount. Anything else is dropped, never trusted.
/// - The canonical path is what gets added, so a later symlink change cannot
///   redirect the rule.
/// - Only rules that already name the launcher are widened; no new host or
///   program is added.
pub fn expand_version_manager_binaries(
    policy: &mut EffectivePolicy,
    home_dir: &Path,
    workdir: Option<&Path>,
) -> Result<(), AiSandboxError> {
    let tool_roots = [
        home_dir.join(".rustup").join("toolchains"),
        home_dir.join(".cargo").join("bin"),
        home_dir.join(".nvm").join("versions").join("node"),
        home_dir.join(".pyenv").join("versions"),
    ];

    let rw_mounts: Vec<PathBuf> = policy
        .filesystem
        .read_write
        .iter()
        .map(|raw| canonical_or_raw(&expand_home(raw, home_dir)))
        .chain(workdir.map(canonical_or_raw))
        .collect();
    for rw in &rw_mounts {
        for root in &tool_roots {
            let root_canon = canonical_or_raw(root);
            if root_canon.starts_with(rw) || rw.starts_with(&root_canon) {
                return Err(AiSandboxError::Policy(format!(
                    "trusted tool folder '{}' cannot be mounted read-write or be in the workdir",
                    root.display()
                )));
            }
        }
    }

    let ro_mounts: Vec<PathBuf> = policy
        .filesystem
        .read_only
        .iter()
        .map(|raw| canonical_or_raw(&expand_home(raw, home_dir)))
        .collect();
    let toolchains_dir = home_dir.join(".rustup").join("toolchains");
    let Ok(toolchains_canon) = std::fs::canonicalize(&toolchains_dir) else {
        return Ok(());
    };
    let cargo_launcher = home_dir.join(".cargo").join("bin");

    for rule in &mut policy.network.endpoints {
        if rule.binaries.is_empty() {
            continue;
        }
        let mut extra = BTreeSet::new();
        for bin in &rule.binaries {
            let bin_path = expand_home(bin, home_dir);
            if bin_path.parent() != Some(cargo_launcher.as_path()) {
                continue;
            }
            let Some(name) = bin_path.file_name() else {
                continue;
            };
            let Ok(entries) = std::fs::read_dir(&toolchains_dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let candidate = entry.path().join("bin").join(name);
                let Ok(canon) = std::fs::canonicalize(&candidate) else {
                    continue;
                };
                if !canon.starts_with(&toolchains_canon) || !canon.is_file() {
                    continue;
                }
                if !ro_mounts.iter().any(|m| canon.starts_with(m)) {
                    continue;
                }
                extra.insert(canon.to_string_lossy().to_string());
            }
        }
        for e in extra {
            if !rule.binaries.contains(&e) {
                rule.binaries.push(e);
            }
        }
    }

    Ok(())
}

fn canonical_or_raw(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn expand_home(raw: &str, home_dir: &Path) -> PathBuf {
    if raw == "~" {
        home_dir.to_path_buf()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home_dir.join(rest)
    } else {
        PathBuf::from(raw)
    }
}

/// Checks whether a candidate IP is allowed by `policy` without performing DNS.
pub fn check_static_ip_egress(
    policy: &EffectivePolicy,
    host: &str,
    port: u16,
    ip: IpAddr,
    binary: Option<&str>,
) -> bool {
    check_egress(policy, host, port, ip, binary).allowed
}

/// Live policy hot-reloader (`704acfd` parity): polls the system module's local
/// IPC socket at `interval` and updates `policy_lock` in-place without
/// restarting active [`SandboxEgressProxy`] listeners. Also invokes `on_stop`
/// for any `sandbox_id` in `stop_sandbox_ids`.
#[cfg(unix)]
pub fn start_policy_reloader<F>(
    socket_path: PathBuf,
    policy_lock: Arc<RwLock<EffectivePolicy>>,
    interval: std::time::Duration,
    cancel: CancellationToken,
    mut on_stop: F,
) where
    F: FnMut(String) + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            if let Ok(crate::ipc::IpcResponse::Policy { snapshot }) =
                crate::ipc::send_ipc_request(&socket_path, &crate::ipc::IpcRequest::GetPolicy).await
            {
                let mut guard = policy_lock.write().await;
                if *guard != snapshot.policy {
                    *guard = snapshot.policy;
                }
                drop(guard);
                for id in snapshot.stop_sandbox_ids {
                    on_stop(id);
                }
            }
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(interval) => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> u32 {
        #[cfg(unix)]
        {
            nix::unistd::geteuid().as_raw()
        }
        #[cfg(not(unix))]
        {
            1000
        }
    }
    use crate::policy::EndpointRule;
    use tempfile::TempDir;

    #[test]
    fn parses_http_connect_ipv4_host_and_ipv6() {
        let req = b"CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n";
        assert_eq!(
            parse_http_connect(req),
            Some(("api.github.com".to_string(), 443))
        );
        let req6 = b"CONNECT [::1]:8080 HTTP/1.1\r\n\r\n";
        assert_eq!(parse_http_connect(req6), Some(("::1".to_string(), 8080)));
    }

    #[test]
    fn parses_tls_client_hello_sni() {
        // Minimal valid TLS ClientHello with SNI "api.github.com".
        let sni = b"api.github.com";
        let ext_len = 2 + 1 + 2 + sni.len();
        let exts_total = 4 + ext_len;
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(exts_total as u16).to_be_bytes());
        body.extend_from_slice(&[0x00, 0x00]); // server_name
        body.extend_from_slice(&(ext_len as u16).to_be_bytes());
        body.extend_from_slice(&((ext_len - 2) as u16).to_be_bytes());
        body.push(0x00); // host_name
        body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        body.extend_from_slice(sni);

        let hs_len = body.len();
        let mut rec = vec![0x01, 0x00, (hs_len >> 8) as u8, hs_len as u8];
        rec.extend_from_slice(&body);

        let mut pkt = vec![0x16, 0x03, 0x01];
        pkt.extend_from_slice(&(rec.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rec);

        assert_eq!(
            parse_tls_client_hello_sni(&pkt),
            Some("api.github.com".to_string())
        );
    }

    #[test]
    fn refuses_trusted_tool_folder_mounted_read_write() {
        let home = TempDir::new().unwrap();
        let mut pol = EffectivePolicy::default();
        pol.filesystem.read_write = vec!["~/.rustup/toolchains".to_string()];
        assert!(expand_version_manager_binaries(&mut pol, home.path(), None).is_err());
    }

    #[test]
    fn expands_rustup_toolchain_binaries_when_ro() {
        let home = TempDir::new().unwrap();
        let bin = home.path().join(".rustup/toolchains/stable/bin/cargo");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, b"").unwrap();

        let launcher = home.path().join(".cargo/bin/cargo");
        let mut pol = EffectivePolicy::default();
        pol.filesystem.read_only = vec![home.path().join(".rustup").to_string_lossy().to_string()];
        pol.network.endpoints.push(EndpointRule {
            host: "crates.io".to_string(),
            port: 443,
            binaries: vec![launcher.to_string_lossy().to_string()],
            allow_private: false,
        });

        expand_version_manager_binaries(&mut pol, home.path(), None).unwrap();
        let expected = std::fs::canonicalize(&bin).unwrap();
        assert!(
            pol.network.endpoints[0]
                .binaries
                .contains(&expected.to_string_lossy().to_string())
        );
    }

    fn rustup_policy(home: &Path, read_only: bool) -> EffectivePolicy {
        let launcher = home.join(".cargo/bin/cargo");
        let mut pol = EffectivePolicy::default();
        if read_only {
            pol.filesystem.read_only = vec![home.join(".rustup").to_string_lossy().to_string()];
        }
        pol.network.endpoints.push(EndpointRule {
            host: "crates.io".to_string(),
            port: 443,
            binaries: vec![launcher.to_string_lossy().to_string()],
            allow_private: false,
        });
        pol
    }

    #[test]
    fn version_manager_expansion_requires_read_only_mount() {
        let home = TempDir::new().unwrap();
        let bin = home.path().join(".rustup/toolchains/stable/bin/cargo");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, b"").unwrap();
        let mut pol = rustup_policy(home.path(), false);
        expand_version_manager_binaries(&mut pol, home.path(), None).unwrap();
        assert_eq!(pol.network.endpoints[0].binaries.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn version_manager_expansion_drops_symlink_leaving_toolchain_root() {
        let home = TempDir::new().unwrap();
        let outside = home.path().join("outside-cargo");
        std::fs::write(&outside, b"").unwrap();
        let link = home.path().join(".rustup/toolchains/stable/bin/cargo");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let mut pol = rustup_policy(home.path(), true);
        expand_version_manager_binaries(&mut pol, home.path(), None).unwrap();
        assert_eq!(pol.network.endpoints[0].binaries.len(), 1);
    }

    #[test]
    fn version_manager_expansion_ignores_lookalike_launcher_dirs() {
        let home = TempDir::new().unwrap();
        let bin = home.path().join(".rustup/toolchains/stable/bin/cargo");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, b"").unwrap();
        let mut pol = rustup_policy(home.path(), true);
        pol.network.endpoints[0].binaries = vec![
            home.path()
                .join(".cargo/bin-x/cargo")
                .to_string_lossy()
                .to_string(),
        ];
        expand_version_manager_binaries(&mut pol, home.path(), None).unwrap();
        assert_eq!(pol.network.endpoints[0].binaries.len(), 1);
    }

    #[test]
    fn scoped_rule_denies_when_binary_unidentified() {
        let mut pol = EffectivePolicy::default();
        pol.network.endpoints.push(EndpointRule {
            host: "api.github.com".to_string(),
            port: 443,
            binaries: vec!["/usr/bin/git".to_string()],
            allow_private: false,
        });
        let ip: IpAddr = "140.82.112.6".parse().unwrap();
        assert!(!check_egress(&pol, "api.github.com", 443, ip, None).allowed);
        assert!(check_egress(&pol, "api.github.com", 443, ip, Some("/usr/bin/git")).allowed);
    }

    #[test]
    fn order_candidates_prefers_ipv4_and_caps_attempts() {
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let mut addrs = vec![v6];
        for i in 1..=9u8 {
            addrs.push(SocketAddr::new(IpAddr::from([198, 51, 100, i]), 443));
        }
        let ordered = order_candidates(addrs);
        assert_eq!(ordered.len(), MAX_CONNECT_ATTEMPTS);
        assert!(ordered.iter().all(|a| a.is_ipv4()));
    }

    #[test]
    fn tls_client_hello_reassembles_across_records() {
        let hello = client_hello_record("api.github.com");
        // Split the single handshake record into two TLS records.
        let body = &hello[5..];
        let (a, b) = body.split_at(20);
        let mut split = vec![0x16, 0x03, 0x01];
        split.extend_from_slice(&(a.len() as u16).to_be_bytes());
        split.extend_from_slice(a);
        split.extend_from_slice(&[0x16, 0x03, 0x01]);
        split.extend_from_slice(&(b.len() as u16).to_be_bytes());
        split.extend_from_slice(b);
        assert_eq!(
            parse_tls_client_hello_sni(&split),
            Some("api.github.com".to_string())
        );
        // A prefix is incomplete, not a missing-SNI result.
        assert_eq!(
            reassemble_client_hello(&hello[..10]).unwrap_err(),
            HelloState::Incomplete
        );
    }

    /// Builds a complete single-record ClientHello carrying `sni`.
    fn client_hello_record(sni: &str) -> Vec<u8> {
        let sni = sni.as_bytes();
        let ext_len = 2 + 1 + 2 + sni.len();
        let exts_total = 4 + ext_len;
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(exts_total as u16).to_be_bytes());
        body.extend_from_slice(&[0x00, 0x00]);
        body.extend_from_slice(&(ext_len as u16).to_be_bytes());
        body.extend_from_slice(&((ext_len - 2) as u16).to_be_bytes());
        body.push(0x00);
        body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        body.extend_from_slice(sni);
        let hs_len = body.len();
        let mut rec = vec![0x01, 0x00, (hs_len >> 8) as u8, hs_len as u8];
        rec.extend_from_slice(&body);
        let mut pkt = vec![0x16, 0x03, 0x01];
        pkt.extend_from_slice(&(rec.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rec);
        pkt
    }

    #[tokio::test]
    async fn proxy_refuses_connect_without_correct_token() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut pol = EffectivePolicy::default();
        pol.network.endpoints.push(EndpointRule {
            host: "127.0.0.1".to_string(),
            port: 9,
            binaries: vec![],
            allow_private: true,
        });
        let lock = Arc::new(RwLock::new(pol));
        let (tx, _rx) = mpsc::channel(AUDIT_CHANNEL_CAPACITY);
        let proxy = start_egress_proxy("sbx-auth".to_string(), lock, tx, me())
            .await
            .unwrap();
        assert_eq!(proxy.auth_token.len(), 64);
        assert!(proxy.auth_token.bytes().all(|b| b.is_ascii_hexdigit()));

        for header in [
            "CONNECT 127.0.0.1:9 HTTP/1.1\r\n\r\n".to_string(),
            "CONNECT 127.0.0.1:9 HTTP/1.1\r\nProxy-Authorization: Bearer 00\r\n\r\n".to_string(),
        ] {
            let mut c = TcpStream::connect(proxy.listen_addr).await.unwrap();
            c.write_all(header.as_bytes()).await.unwrap();
            let mut resp = vec![0u8; 256];
            let n = c.read(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp[..n]).to_string();
            assert!(text.contains("407"), "{text}");
            assert!(!text.contains(&proxy.auth_token));
        }

        let mut ok = TcpStream::connect(proxy.listen_addr).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:9 HTTP/1.1\r\nProxy-Authorization: Bearer {}\r\n\r\n",
            proxy.auth_token
        );
        ok.write_all(req.as_bytes()).await.unwrap();
        let mut resp = vec![0u8; 128];
        let n = ok.read(&mut resp).await.unwrap();
        assert!(
            String::from_utf8_lossy(&resp[..n]).contains("403")
                || String::from_utf8_lossy(&resp[..n]).contains("502")
        );
        proxy.stop();
    }

    #[tokio::test]
    async fn stop_closes_active_tunnels() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((_s, _)) = upstream.accept().await {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
        let mut pol = EffectivePolicy::default();
        pol.network.endpoints.push(EndpointRule {
            host: "127.0.0.1".to_string(),
            port: up_addr.port(),
            binaries: vec![],
            allow_private: true,
        });
        let lock = Arc::new(RwLock::new(pol));
        let (tx, _rx) = mpsc::channel(AUDIT_CHANNEL_CAPACITY);
        let proxy = start_egress_proxy("sbx-stop".to_string(), lock, tx, me())
            .await
            .unwrap();
        let mut c = TcpStream::connect(proxy.listen_addr).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nProxy-Authorization: Bearer {}\r\n\r\n",
            up_addr.port(),
            proxy.auth_token
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = vec![0u8; 128];
        let n = c.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("200"));

        proxy.stop();
        let mut buf = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_secs(2), c.read(&mut buf))
            .await
            .expect("tunnel must close promptly after stop");
        assert!(matches!(read, Ok(0) | Err(_)));
    }

    #[tokio::test]
    async fn egress_proxy_denies_unlisted_and_relays_allowed_local_loopback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Start a dummy upstream echo TCP server on 127.0.0.1:0.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = upstream.accept().await {
                let mut buf = [0u8; 16];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        let mut pol = EffectivePolicy::default();
        pol.network.endpoints.push(EndpointRule {
            host: "127.0.0.1".to_string(),
            port: up_addr.port(),
            binaries: vec![],
            allow_private: true,
        });
        let lock = Arc::new(RwLock::new(pol));
        let (tx, mut rx) = mpsc::channel(AUDIT_CHANNEL_CAPACITY);
        let proxy = start_egress_proxy("sbx-test".to_string(), lock, tx, me())
            .await
            .unwrap();
        let auth = format!("Proxy-Authorization: Bearer {}\r\n", proxy.auth_token);

        // 1. Denied host gets 403 + X-GShell-Reason.
        let mut c1 = TcpStream::connect(proxy.listen_addr).await.unwrap();
        c1.write_all(format!("CONNECT evil.example.com:443 HTTP/1.1\r\n{auth}\r\n").as_bytes())
            .await
            .unwrap();
        let mut resp1 = vec![0u8; 256];
        let n1 = c1.read(&mut resp1).await.unwrap();
        assert!(String::from_utf8_lossy(&resp1[..n1]).contains("403"));
        let ev1 = rx.recv().await.unwrap();
        assert!(!ev1.allowed);

        // 2. Allowed loopback endpoint relays bytes.
        let mut c2 = TcpStream::connect(proxy.listen_addr).await.unwrap();
        let req2 = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\n{auth}\r\n",
            up_addr.port()
        );
        c2.write_all(req2.as_bytes()).await.unwrap();
        let mut resp2 = vec![0u8; 128];
        let n2 = c2.read(&mut resp2).await.unwrap();
        assert!(String::from_utf8_lossy(&resp2[..n2]).contains("200"));
        c2.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        c2.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        let ev2 = rx.recv().await.unwrap();
        assert!(ev2.allowed);

        proxy.stop();
    }

    /// An upstream that records what it receives.
    async fn sink_upstream() -> (SocketAddr, mpsc::UnboundedReceiver<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n @ 1..) = s.read(&mut buf).await {
                        let _ = tx.send(buf[..n].to_vec());
                    }
                });
            }
        });
        (addr, rx)
    }

    fn allow(host: &str, port: u16, allow_private: bool) -> EffectivePolicy {
        let mut pol = EffectivePolicy::default();
        pol.network.endpoints.push(EndpointRule {
            host: host.to_string(),
            port,
            binaries: vec![],
            allow_private,
        });
        pol
    }

    struct Harness {
        proxy: SandboxEgressProxy,
        policy: Arc<RwLock<EffectivePolicy>>,
        events: mpsc::Receiver<AuditEvent>,
    }

    async fn harness(pol: EffectivePolicy, limits: ProxyLimits) -> Harness {
        let policy = Arc::new(RwLock::new(pol));
        let (tx, events) = mpsc::channel(AUDIT_CHANNEL_CAPACITY);
        let proxy = start_egress_proxy_with(
            "sbx-t".to_string(),
            Arc::clone(&policy),
            tx,
            Arc::default(),
            Arc::default(),
            limits,
            PeerAccess::for_owner(me()),
        )
        .await
        .unwrap();
        Harness {
            proxy,
            policy,
            events,
        }
    }

    /// Sends a CONNECT with the given authorization line and returns the reply.
    async fn connect_with(addr: SocketAddr, target: &str, auth: &str) -> (TcpStream, String) {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(format!("CONNECT {target} HTTP/1.1\r\n{auth}\r\n").as_bytes())
            .await
            .unwrap();
        let mut resp = vec![0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(5), c.read(&mut resp))
            .await
            .expect("proxy must answer")
            .unwrap_or(0);
        (c, String::from_utf8_lossy(&resp[..n]).to_string())
    }

    fn bearer(proxy: &SandboxEgressProxy) -> String {
        format!("Proxy-Authorization: Bearer {}\r\n", proxy.auth_token)
    }

    fn basic(userinfo: &str) -> String {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(userinfo);
        format!("Proxy-Authorization: Basic {encoded}\r\n")
    }

    async fn closed(stream: &mut TcpStream) -> bool {
        let mut buf = [0u8; 16];
        matches!(
            tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await,
            Ok(Ok(0) | Err(_))
        )
    }

    #[tokio::test]
    async fn basic_authorization_accepts_the_token_as_password() {
        let (up, _rx) = sink_upstream().await;
        let h = harness(allow("127.0.0.1", up.port(), true), ProxyLimits::default()).await;
        let token = h.proxy.auth_token.clone();
        for auth in [
            basic(&format!("anyone:{token}")),
            basic(&format!(":{token}")),
            basic(&format!("u:{token}")).replace("Basic", "basic"),
        ] {
            let (_c, reply) = connect_with(h.proxy.listen_addr, &up.to_string(), &auth).await;
            assert!(reply.contains(" 200 "), "{auth} {reply}");
        }
        for auth in [
            basic(&format!("{token}:")),
            basic(&token),
            basic("u:wrong"),
            "Proxy-Authorization: Basic !!!notbase64\r\n".to_string(),
        ] {
            let (_c, reply) = connect_with(h.proxy.listen_addr, &up.to_string(), &auth).await;
            assert!(reply.contains(" 407 "), "{auth} {reply}");
            // git and cargo wait for this challenge before sending a password.
            assert!(reply.contains("Proxy-Authenticate: Basic "), "{reply}");
        }
    }

    #[tokio::test]
    async fn failed_logins_write_no_events_under_the_sandbox_and_one_summary() {
        let mut h = harness(allow("127.0.0.1", 9, true), ProxyLimits::default()).await;
        for _ in 0..20 {
            let (_c, reply) = connect_with(h.proxy.listen_addr, "127.0.0.1:9", "").await;
            assert!(reply.contains(" 407 "), "{reply}");
        }
        let mut events = Vec::new();
        while let Ok(ev) = h.events.try_recv() {
            events.push(ev);
        }
        assert_eq!(events.len(), 1, "{events:?}");
        assert_ne!(events[0].sandbox_id, "sbx-t");
        assert!(crate::store::validate_audit_event(&events[0]).is_ok());
    }

    /// A proxy whose owner lookup hangs for the first connection only, until
    /// the returned sender is used. That peer then proves to be `first_peer`.
    async fn with_a_stuck_lookup(
        limits: ProxyLimits,
        first_peer: u32,
    ) -> (SandboxEgressProxy, std::sync::mpsc::Sender<()>) {
        let (release, stuck) = std::sync::mpsc::channel::<()>();
        let stuck = Mutex::new(Some(stuck));
        let owner = me();
        let access = PeerAccess {
            owner_uid: owner,
            lookup: Arc::new(move |_, _| {
                let first = stuck.lock().unwrap().take();
                if let Some(stuck) = first {
                    let _ = stuck.recv_timeout(Duration::from_secs(10));
                    return Some(first_peer);
                }
                Some(owner)
            }),
        };
        let (tx, _rx) = mpsc::channel(AUDIT_CHANNEL_CAPACITY);
        let proxy = start_egress_proxy_with(
            "sbx-t".to_string(),
            Arc::default(),
            tx,
            Arc::default(),
            Arc::default(),
            limits,
            Some(access),
        )
        .await
        .unwrap();
        (proxy, release)
    }

    /// Whether a request on a new connection to `proxy` gets an answer soon.
    async fn answers(proxy: &SandboxEgressProxy) -> bool {
        let mut conn = TcpStream::connect(proxy.listen_addr).await.unwrap();
        conn.write_all(b"CONNECT a:1 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut reply = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_millis(500), conn.read(&mut reply));
        matches!(read.await, Ok(Ok(1..)))
    }

    #[tokio::test]
    async fn a_stuck_owner_lookup_holds_up_only_its_own_connection() {
        for (lookup_slots, served) in [(2, true), (1, false)] {
            let limits = ProxyLimits {
                lookup_slots,
                ..ProxyLimits::default()
            };
            let (proxy, release) = with_a_stuck_lookup(limits, me()).await;
            let _first = TcpStream::connect(proxy.listen_addr).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(answers(&proxy).await, served, "{lookup_slots}");
            release.send(()).unwrap();
        }
    }

    #[tokio::test]
    async fn a_peer_not_known_to_be_the_owner_takes_none_of_the_owners_share() {
        let limits = ProxyLimits {
            budget: FdBudget::new(10, 1, 0),
            account: me(),
            ..ProxyLimits::default()
        };
        // Another user's connection, its lookup still running.
        let (proxy, release) = with_a_stuck_lookup(limits, me() + 1).await;
        let _stranger = TcpStream::connect(proxy.listen_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(answers(&proxy).await);
        release.send(()).unwrap();
    }

    #[tokio::test]
    async fn lookups_of_all_proxies_share_one_small_pool() {
        for (pool, served) in [(2, true), (1, false)] {
            let limits = ProxyLimits {
                budget: FdBudget::with_lookups(10, 10, 0, pool),
                account: me(),
                ..ProxyLimits::default()
            };
            let (busy, release) = with_a_stuck_lookup(limits.clone(), me()).await;
            let (tx, _rx) = mpsc::channel(AUDIT_CHANNEL_CAPACITY);
            let owner = me();
            let other = start_egress_proxy_with(
                "sbx-other".to_string(),
                Arc::default(),
                tx,
                Arc::default(),
                Arc::default(),
                limits,
                Some(PeerAccess {
                    owner_uid: owner,
                    lookup: Arc::new(move |_, _| Some(owner)),
                }),
            )
            .await
            .unwrap();
            let _first = TcpStream::connect(busy.listen_addr).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(answers(&other).await, served, "{pool}");
            release.send(()).unwrap();
        }
    }

    #[tokio::test]
    async fn unauthenticated_connections_have_their_own_bounded_pool() {
        let limits = ProxyLimits {
            preauth_slots: 1,
            ..ProxyLimits::default()
        };
        let h = harness(EffectivePolicy::default(), limits).await;
        let _idle = TcpStream::connect(h.proxy.listen_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut second = TcpStream::connect(h.proxy.listen_addr).await.unwrap();
        assert!(closed(&mut second).await);
    }

    #[tokio::test]
    async fn every_proxy_of_a_user_shares_one_descriptor_budget() {
        let limits = ProxyLimits {
            budget: FdBudget::new(10, 2, 0),
            account: me(),
            ..ProxyLimits::default()
        };
        let one = harness(EffectivePolicy::default(), limits.clone()).await;
        let two = harness(EffectivePolicy::default(), limits.clone()).await;
        let held = TcpStream::connect(one.proxy.listen_addr).await.unwrap();
        let _other = TcpStream::connect(two.proxy.listen_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        for proxy in [&one.proxy, &two.proxy] {
            let mut excess = TcpStream::connect(proxy.listen_addr).await.unwrap();
            assert!(closed(&mut excess).await);
        }
        // A closed connection gives its descriptor back.
        drop(held);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut next = TcpStream::connect(one.proxy.listen_addr).await.unwrap();
        assert!(!closed(&mut next).await);
    }

    #[tokio::test]
    async fn an_upstream_is_a_descriptor_of_the_budget_too() {
        let (up, _rx) = sink_upstream().await;
        for (per_uid, status) in [(1, " 503 "), (2, " 200 ")] {
            let limits = ProxyLimits {
                budget: FdBudget::new(10, per_uid, 0),
                account: me(),
                ..ProxyLimits::default()
            };
            let h = harness(allow("127.0.0.1", up.port(), true), limits).await;
            let auth = bearer(&h.proxy);
            let (_c, reply) = connect_with(h.proxy.listen_addr, &up.to_string(), &auth).await;
            assert!(reply.contains(status), "{per_uid}: {reply}");
        }
    }

    #[tokio::test]
    async fn unauthenticated_connections_do_not_take_tunnel_slots() {
        let (up, _rx) = sink_upstream().await;
        let limits = ProxyLimits {
            tunnel_slots: 1,
            ..ProxyLimits::default()
        };
        let h = harness(allow("127.0.0.1", up.port(), true), limits).await;
        let _idle = TcpStream::connect(h.proxy.listen_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (_c, reply) =
            connect_with(h.proxy.listen_addr, &up.to_string(), &bearer(&h.proxy)).await;
        assert!(reply.contains(" 200 "), "{reply}");
    }

    #[tokio::test]
    async fn tunnels_are_capped() {
        let (up, _rx) = sink_upstream().await;
        let limits = ProxyLimits {
            tunnel_slots: 1,
            ..ProxyLimits::default()
        };
        let h = harness(allow("127.0.0.1", up.port(), true), limits).await;
        let auth = bearer(&h.proxy);
        let (_first, reply) = connect_with(h.proxy.listen_addr, &up.to_string(), &auth).await;
        assert!(reply.contains(" 200 "), "{reply}");
        let (_second, reply) = connect_with(h.proxy.listen_addr, &up.to_string(), &auth).await;
        assert!(reply.contains(" 503 "), "{reply}");
        assert_eq!(ProxyLimits::default().tunnel_slots, MAX_CONCURRENT_TUNNELS);
    }

    #[tokio::test]
    async fn a_silent_connection_is_closed_after_the_header_deadline() {
        let limits = ProxyLimits {
            header_timeout: Duration::from_millis(100),
            ..ProxyLimits::default()
        };
        let h = harness(EffectivePolicy::default(), limits).await;
        let mut c = TcpStream::connect(h.proxy.listen_addr).await.unwrap();
        assert!(closed(&mut c).await);
        assert!(ProxyLimits::default().header_timeout <= Duration::from_secs(10));
    }

    #[test]
    fn failed_logins_are_summarised_at_most_once_a_minute() {
        let failures = AuthFailures::default();
        let start = Instant::now();
        assert_eq!(failures.record(start), Some(1));
        assert_eq!(failures.record(start + Duration::from_secs(30)), None);
        assert_eq!(failures.record(start + Duration::from_secs(59)), None);
        assert_eq!(failures.record(start + Duration::from_secs(60)), Some(3));
        assert_eq!(failures.total(), 4);
    }

    #[tokio::test]
    async fn a_dropped_proxy_handle_stops_listening() {
        let h = harness(EffectivePolicy::default(), ProxyLimits::default()).await;
        let address = h.proxy.listen_addr;
        drop(h.proxy);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(TcpStream::connect(address).await.is_err());
    }

    #[test]
    fn tokens_are_random() {
        let (a, b) = (generate_proxy_token(), generate_proxy_token());
        assert_ne!(a, b);
        assert_ne!(a, "0".repeat(64));
    }

    #[tokio::test]
    async fn an_allowed_name_resolving_to_a_private_address_is_refused() {
        let (up, _rx) = sink_upstream().await;
        let h = harness(allow("localhost", up.port(), false), ProxyLimits::default()).await;
        let target = format!("localhost:{}", up.port());
        let (_c, reply) = connect_with(h.proxy.listen_addr, &target, &bearer(&h.proxy)).await;
        assert!(reply.contains("private_ip_blocked"), "{reply}");
    }

    #[tokio::test]
    async fn tls_without_the_matching_sni_never_reaches_the_upstream() {
        let (up, mut received) = sink_upstream().await;
        let limits = ProxyLimits {
            sni_port: up.port(),
            ..ProxyLimits::default()
        };
        assert_eq!(ProxyLimits::default().sni_port, 443);
        let mut h = harness(allow("127.0.0.1", up.port(), true), limits).await;
        let mut no_sni = client_hello_record("");
        // Turn the server_name extension into an unrelated one.
        let at = no_sni.len() - 11;
        no_sni[at..at + 2].copy_from_slice(&[0xff, 0x01]);
        assert_eq!(parse_tls_client_hello_sni(&no_sni), None);
        for (hello, reason) in [
            (client_hello_record("evil.example"), "tls_sni_mismatch"),
            (no_sni, "tls_sni_missing"),
        ] {
            let (mut c, reply) =
                connect_with(h.proxy.listen_addr, &up.to_string(), &bearer(&h.proxy)).await;
            assert!(reply.contains(" 200 "), "{reply}");
            c.write_all(&hello).await.unwrap();
            assert!(closed(&mut c).await, "{reason}");
            assert_eq!(
                h.events.recv().await.unwrap().reason.as_deref(),
                Some(reason)
            );
        }
        assert!(received.try_recv().is_err());
    }

    #[tokio::test]
    async fn an_idle_tunnel_is_closed() {
        let (up, _rx) = sink_upstream().await;
        let limits = ProxyLimits {
            idle_timeout: Duration::from_millis(200),
            ..ProxyLimits::default()
        };
        let h = harness(allow("127.0.0.1", up.port(), true), limits).await;
        let (mut c, reply) =
            connect_with(h.proxy.listen_addr, &up.to_string(), &bearer(&h.proxy)).await;
        assert!(reply.contains(" 200 "), "{reply}");
        assert!(closed(&mut c).await);
    }

    #[tokio::test]
    async fn tightening_the_policy_closes_tunnels_no_longer_allowed() {
        let (up, _rx) = sink_upstream().await;
        let limits = ProxyLimits {
            recheck_interval: Duration::from_millis(20),
            ..ProxyLimits::default()
        };
        let h = harness(allow("127.0.0.1", up.port(), true), limits).await;
        let (mut c, reply) =
            connect_with(h.proxy.listen_addr, &up.to_string(), &bearer(&h.proxy)).await;
        assert!(reply.contains(" 200 "), "{reply}");
        *h.policy.write().await = EffectivePolicy::default();
        assert!(closed(&mut c).await);
    }

    #[cfg(unix)]
    #[test]
    fn expansion_refuses_writable_toolchains_and_adds_canonical_paths() {
        let home = TempDir::new().unwrap();
        let root = home.path().canonicalize().unwrap();
        let real = root.join(".rustup/toolchains/stable/bin/cargo");
        std::fs::create_dir_all(real.parent().unwrap()).unwrap();
        std::fs::write(&real, b"").unwrap();
        // A second toolchain that is only a link to the first.
        std::os::unix::fs::symlink(
            root.join(".rustup/toolchains/stable"),
            root.join(".rustup/toolchains/alias"),
        )
        .unwrap();

        let mut pol = rustup_policy(&root, true);
        expand_version_manager_binaries(&mut pol, &root, None).unwrap();
        assert_eq!(
            pol.network.endpoints[0].binaries[1..],
            [real.display().to_string()]
        );

        // Mounted read-write inside the toolchain root.
        let mut pol = rustup_policy(&root, true);
        pol.filesystem.read_write = vec!["~/.rustup/toolchains/stable".to_string()];
        assert!(expand_version_manager_binaries(&mut pol, &root, None).is_err());

        // A working directory that covers the toolchain is writable too.
        for workdir in [root.clone(), root.join(".rustup/toolchains/stable")] {
            let mut pol = rustup_policy(&root, true);
            assert!(expand_version_manager_binaries(&mut pol, &root, Some(&workdir)).is_err());
            assert_eq!(pol.network.endpoints[0].binaries.len(), 1);
        }
        let mut pol = rustup_policy(&root, true);
        expand_version_manager_binaries(&mut pol, &root, Some(&root.join("project"))).unwrap();
        assert_eq!(pol.network.endpoints[0].binaries.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn expansion_drops_a_readable_target_outside_the_toolchain_root() {
        let home = TempDir::new().unwrap();
        let root = home.path().canonicalize().unwrap();
        let outside = root.join("outside-cargo");
        std::fs::write(&outside, b"").unwrap();
        let link = root.join(".rustup/toolchains/stable/bin/cargo");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let mut pol = rustup_policy(&root, true);
        pol.filesystem.read_only = vec![root.display().to_string()];
        expand_version_manager_binaries(&mut pol, &root, None).unwrap();
        assert_eq!(pol.network.endpoints[0].binaries.len(), 1);
    }

    /// A proxy with `slots` pre-login slots, owned by UID 1000, where the UID
    /// of a peer is whatever `lookup` says.
    async fn proxy_seeing(
        slots: usize,
        lookup: PeerLookup,
        failures: Arc<AuthFailures>,
    ) -> SandboxEgressProxy {
        let limits = ProxyLimits {
            preauth_slots: slots,
            ..ProxyLimits::default()
        };
        let (tx, _rx) = mpsc::channel(8);
        start_egress_proxy_with(
            "sbx-peer".to_string(),
            Arc::default(),
            tx,
            Arc::default(),
            failures,
            limits,
            Some(PeerAccess {
                owner_uid: 1000,
                lookup,
            }),
        )
        .await
        .unwrap()
    }

    /// What the proxy answers to an unauthenticated CONNECT; empty if it
    /// closed the connection without reading.
    async fn answer(stream: &mut TcpStream) -> String {
        let _ = stream.write_all(b"CONNECT a:443 HTTP/1.1\r\n\r\n").await;
        let mut reply = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut reply)).await;
        String::from_utf8_lossy(&reply).into_owned()
    }

    #[tokio::test]
    async fn only_the_owner_and_root_get_as_far_as_the_login() {
        for (uid, allowed) in [
            (Some(1000), true),
            (Some(0), true),
            (Some(1001), false),
            (None, false),
        ] {
            let failures = Arc::new(AuthFailures::default());
            let proxy = proxy_seeing(4, Arc::new(move |_, _| uid), Arc::clone(&failures)).await;
            let mut stream = TcpStream::connect(proxy.listen_addr).await.unwrap();
            let reply = answer(&mut stream).await;
            // The token is still required of everyone let in.
            assert_eq!(
                reply.starts_with("HTTP/1.1 407"),
                allowed,
                "{uid:?} {reply}"
            );
            assert_eq!(reply.is_empty(), !allowed, "{uid:?} {reply}");
            assert_eq!(failures.peers_refused(), u64::from(!allowed), "{uid:?}");
        }
    }

    #[tokio::test]
    async fn another_users_connections_take_no_slot() {
        // The owner's port is picked before connecting; everyone else is UID 1001.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let owner_port = socket.local_addr().unwrap().port();
        let lookup: PeerLookup = Arc::new(move |peer, _| {
            Some(if peer.port() == owner_port {
                1000
            } else {
                1001
            })
        });
        let proxy = proxy_seeing(2, lookup, Arc::default()).await;

        let mut flood = Vec::new();
        for _ in 0..16 {
            flood.push(TcpStream::connect(proxy.listen_addr).await.unwrap());
        }
        let mut owner = socket.connect(proxy.listen_addr).await.unwrap();
        assert!(answer(&mut owner).await.starts_with("HTTP/1.1 407"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_kernels_answer_is_used_on_a_real_connection() {
        if me() == 0 {
            // Root is allowed everywhere, so there is nothing to refuse.
            return;
        }
        let (tx, _rx) = mpsc::channel(8);
        for (owner, served) in [(me(), true), (me() + 1, false)] {
            let proxy = start_egress_proxy("sbx-k".to_string(), Arc::default(), tx.clone(), owner)
                .await
                .unwrap();
            let mut stream = TcpStream::connect(proxy.listen_addr).await.unwrap();
            assert_eq!(!answer(&mut stream).await.is_empty(), served, "{owner}");
        }
    }

    async fn connect_with_headers(
        addr: SocketAddr,
        target: &str,
        extra_headers: &str,
    ) -> (TcpStream, String) {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(format!("CONNECT {target} HTTP/1.1\r\n{extra_headers}\r\n").as_bytes())
            .await
            .unwrap();
        let mut resp = vec![0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(5), c.read(&mut resp))
            .await
            .expect("proxy must answer")
            .unwrap_or(0);
        (c, String::from_utf8_lossy(&resp[..n]).to_string())
    }

    #[tokio::test]
    async fn playwright_binary_uses_only_playwright_policy_and_records_binary() {
        let (up, _rx) = sink_upstream().await;
        let (other_up, _rx2) = sink_upstream().await;
        let mut pol = EffectivePolicy {
            playwright: crate::policy::PlaywrightPolicy {
                enabled: true,
                allow_cidrs: vec!["127.0.0.0/8".into()],
                allow_fqdns: vec!["localhost".into()],
                allow_ports: vec![up.port()],
                deny_cidrs: vec!["169.254.0.0/16".into()],
            },
            ..Default::default()
        };
        // Non-playwright general endpoint should NOT be usable by browser binaries,
        // and playwright.allow_cidrs should NOT be usable by non-browser binaries.
        pol.network.endpoints.push(EndpointRule {
            host: "127.0.0.1".into(),
            port: other_up.port(),
            binaries: vec![],
            allow_private: true,
        });
        let mut h = harness(
            pol,
            ProxyLimits {
                recheck_interval: Duration::from_millis(20),
                ..ProxyLimits::default()
            },
        )
        .await;
        let browser = "/opt/ms-playwright/chromium-1140/chrome-linux/chrome";
        let auth = bearer(&h.proxy);

        // 1. Browser reaches allowed playwright loopback port and records binary_path.
        let (mut browser_conn, reply) = connect_with_headers(
            h.proxy.listen_addr,
            &up.to_string(),
            &format!("{auth}X-Penguin-Binary: {browser}\r\n"),
        )
        .await;
        assert!(reply.contains(" 200 "), "{reply}");
        let ev = h.events.recv().await.unwrap();
        assert!(ev.allowed);
        assert_eq!(ev.binary_path.as_deref(), Some(browser));

        // Live revocation respects playwright policy too.
        h.policy.write().await.playwright.enabled = false;
        assert!(closed(&mut browser_conn).await);
        let rev = h.events.recv().await.unwrap();
        assert_eq!(rev.reason.as_deref(), Some("policy_revoked"));
        assert_eq!(rev.binary_path.as_deref(), Some(browser));
        h.policy.write().await.playwright.enabled = true;

        // 2. Browser blocked from 169.254.169.254.
        let (_c, reply) = connect_with_headers(
            h.proxy.listen_addr,
            &format!("169.254.169.254:{}", up.port()),
            &format!("{auth}X-Penguin-Binary: {browser}\r\n"),
        )
        .await;
        assert!(reply.contains(" 403 "), "{reply}");
        assert!(reply.contains("playwright_denied"), "{reply}");

        // 3. Browser blocked from non-playwright general endpoint.
        let (_c, reply) = connect_with_headers(
            h.proxy.listen_addr,
            &other_up.to_string(),
            &format!("{auth}X-Penguin-Binary: {browser}\r\n"),
        )
        .await;
        assert!(reply.contains(" 403 "), "{reply}");

        // 4. Non-browser binary blocked from playwright.allow_cidrs.
        let (_c, reply) = connect_with_headers(
            h.proxy.listen_addr,
            &up.to_string(),
            &format!("{auth}X-Penguin-Binary: /usr/bin/curl\r\n"),
        )
        .await;
        assert!(reply.contains(" 403 "), "{reply}");

        // 5. Malformed header gets 400 after auth, and 407 before auth.
        let (_c, reply) = connect_with_headers(
            h.proxy.listen_addr,
            &up.to_string(),
            "X-Penguin-Binary: bad\x07header\r\n",
        )
        .await;
        assert!(reply.contains(" 407 "), "{reply}");

        let (_c, reply) = connect_with_headers(
            h.proxy.listen_addr,
            &up.to_string(),
            &format!("{auth}X-Penguin-Binary: bad\x07header\r\n"),
        )
        .await;
        assert!(reply.contains(" 400 "), "{reply}");
        h.proxy.stop();
    }
}
