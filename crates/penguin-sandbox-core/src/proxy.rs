//! L7 HTTP CONNECT egress proxy enforcing HMAC auth, policy, SSRF, and TLS SNI.
//!
//! Runs per-sandbox Unix domain socket or TCP proxy listeners in `gshelld` and
//! logs structured [`AuditEvent`] records plus OpenTelemetry metrics and spans.

use crate::crypto::{constant_time_eq, hmac_sha256_hex};
use crate::flags::FeatureFlags;
use crate::peer_cred::{ensure_user_scoped_dir, verify_uds_peer_same_user};
use crate::policy::PolicyManifest;
use crate::secure_channel::{
    ChannelPurpose, HandshakeError, SecureReader, SecureWriter, server_handshake,
};
use crate::telemetry::{TelemetryHandle, unix_time_ns, unix_time_secs};
use crate::tls_sni::{extract_tls_client_hello_sni_from_handshake, is_non_global_ip};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[cfg(test)]
use std::sync::OnceLock;

/// Structured audit record emitted for every proxy `CONNECT` attempt.
///
/// Captures target host/port, extracted SNI, resolved IP, caller binary,
/// allow/deny verdict, matched rule, and machine-readable reason.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEvent {
    /// Unix epoch timestamp in seconds when the decision was recorded.
    pub ts_secs: u64,
    /// Sandbox identifier owning this proxy listener.
    pub sandbox_id: String,
    /// Target hostname or IP literal requested in `CONNECT`.
    pub target_host: String,
    /// Target TCP port requested in `CONNECT`.
    pub target_port: u16,
    /// TLS ClientHello SNI hostname observed on port 443 domain tunnels, if inspected.
    pub sni: Option<String>,
    /// Upstream IP address selected after DNS resolution and SSRF validation.
    pub resolved_ip: Option<String>,
    /// Guest executable path reported via `X-GShell-Binary`.
    pub binary_path: Option<String>,
    /// Whether the connection was allowed (`true`) or blocked (`false`).
    pub allowed: bool,
    /// Policy rule name/key that authorized the connection, if allowed.
    pub matched_rule: Option<String>,
    /// Decision reason (for example `"allowed"`, `"hmac_auth_failed"`, `"tls_sni_mismatch"`).
    pub reason: String,
}

/// Upstream HTTP CONNECT proxy configuration for chaining egress through `penguin-ai-sandbox`.
///
/// When present on [`ProxySessionConfig`], connections dial `addr` and send an
/// authenticated `CONNECT` request instead of opening a direct TCP connection to
/// the destination host.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamProxyConfig {
    /// Loopback or reachable socket address (`host:port`) of the upstream proxy.
    pub addr: String,
    /// Per-sandbox bearer secret sent in `Proxy-Authorization: Bearer <token>`.
    pub bearer_token: String,
    /// When `true`, forwards the sanitized guest executable path as `X-Penguin-Binary`.
    #[serde(default)]
    pub send_binary_header: bool,
}

impl std::fmt::Debug for UpstreamProxyConfig {
    /// Redacts `bearer_token` so upstream proxy secrets cannot leak into logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamProxyConfig")
            .field("addr", &self.addr)
            .field("bearer_token", &"<redacted>")
            .field("send_binary_header", &self.send_binary_header)
            .finish()
    }
}

/// Configuration bound to a single sandbox egress proxy listener.
///
/// Holds policy rules, per-sandbox HMAC secret, feature flags, and gateway IP.
#[derive(Clone)]
pub struct ProxySessionConfig {
    /// Sandbox identifier expected in `X-GShell-Sandbox`.
    pub sandbox_id: String,
    /// Shared compiled OpenShell/gshell policy manifest.
    pub policy: Arc<PolicyManifest>,
    /// Per-sandbox 256-bit hex HMAC secret shared with `gshell-guest`.
    pub hmac_secret: String,
    /// Whether HMAC-SHA256 request authentication headers are mandatory.
    pub require_hmac: bool,
    /// PostHog kill-switch feature flags snapshot.
    pub flags: FeatureFlags,
    /// Host IP substituted for `host.openshell.internal` / `host.gshell.internal`.
    pub host_gateway_ip: IpAddr,
    /// Optional upstream HTTP CONNECT proxy (for chaining into `penguin-ai-sandbox`).
    pub upstream_proxy: Option<UpstreamProxyConfig>,
}

/// Lifecycle handle for a running UDS or TCP egress proxy listener thread.
///
/// Automatically shuts down and joins the listener thread on [`Drop`].
pub struct EgressProxyHandle {
    tcp_addr: Option<SocketAddr>,
    uds_path: Option<PathBuf>,
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
    audit_log: Arc<Mutex<Vec<AuditEvent>>>,
    policy_slot: Arc<RwLock<Arc<PolicyManifest>>>,
}

impl EgressProxyHandle {
    /// Returns the bound local TCP socket address if started via [`start_tcp_proxy`].
    pub fn local_tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp_addr
    }

    /// Returns the bound Unix domain socket path if started via [`start_uds_proxy`].
    pub fn uds_path(&self) -> Option<&Path> {
        self.uds_path.as_deref()
    }

    /// Returns a snapshot of all [`AuditEvent`] entries recorded by this proxy.
    pub fn audit_events(&self) -> Vec<AuditEvent> {
        self.audit_log.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Hot-swaps the active [`PolicyManifest`] for subsequent connections without dropping in-flight streams.
    pub fn update_policy(&self, new_policy: Arc<PolicyManifest>) {
        let mut guard = self.policy_slot.write().unwrap_or_else(|e| e.into_inner());
        *guard = new_policy;
    }

    /// Signals the listener loop to exit, wakes blocking `accept()`, and joins the thread.
    pub fn shutdown(&self) {
        let already_stopped = self.stop.swap(true, Ordering::SeqCst);
        if !already_stopped {
            if let Some(addr) = self.tcp_addr {
                let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
            }
            if let Some(ref uds) = self.uds_path {
                let _ = UnixStream::connect(uds);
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

impl Drop for EgressProxyHandle {
    /// Ensures the proxy listener is cleanly stopped when the handle is dropped.
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Abstract raw stream trait unifying `TcpStream` and `UnixStream` before AEAD wrapping.
trait ProxyRawStream: Read + Write + Send + Sized + 'static {
    /// Clones the underlying OS socket handle for full-duplex pumping.
    fn try_clone_raw(&self) -> io::Result<Self>;
    /// Configures the read timeout on the socket.
    fn set_read_timeout_raw(&self, dur: Option<Duration>) -> io::Result<()>;
    /// Configures the write timeout on the socket.
    fn set_write_timeout_raw(&self, dur: Option<Duration>) -> io::Result<()>;
    /// Shuts down one or both halves of the socket.
    fn shutdown_raw(&self, how: Shutdown) -> io::Result<()>;
}

impl ProxyRawStream for TcpStream {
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

impl ProxyRawStream for UnixStream {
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

#[cfg(test)]
static TEST_DNS_OVERRIDES: OnceLock<Mutex<BTreeMap<String, IpAddr>>> = OnceLock::new();

#[cfg(test)]
/// Registers a test-only hostname-to-IP override for offline SNI proxy tests.
pub(crate) fn set_test_dns_override(host: &str, ip: IpAddr) {
    let map = TEST_DNS_OVERRIDES.get_or_init(|| Mutex::new(BTreeMap::new()));
    if let Ok(mut guard) = map.lock() {
        guard.insert(host.trim().trim_end_matches('.').to_ascii_lowercase(), ip);
    }
}

#[cfg(test)]
/// Removes a test-only hostname-to-IP override.
pub(crate) fn clear_test_dns_override(host: &str) {
    if let Some(map) = TEST_DNS_OVERRIDES.get()
        && let Ok(mut guard) = map.lock()
    {
        guard.remove(&host.trim().trim_end_matches('.').to_ascii_lowercase());
    }
}

/// Starts a Unix domain socket egress proxy at `uds_path` inside a `0700` user dir.
///
/// Enforces kernel peer UID matching (`SO_PEERCRED`/`getpeereid`), mutual
/// `GSHELL_ENC_V1` authentication, and ChaCha20-Poly1305 encryption on every stream.
pub fn start_uds_proxy(
    uds_path: &Path,
    cfg: ProxySessionConfig,
    shared_audit: Option<Arc<Mutex<Vec<AuditEvent>>>>,
) -> Result<EgressProxyHandle, String> {
    if let Some(parent) = uds_path.parent() {
        ensure_user_scoped_dir(parent)?;
    }
    if uds_path.exists() {
        fs::remove_file(uds_path).map_err(|e| {
            format!(
                "failed to remove stale UDS socket {}: {e}",
                uds_path.display()
            )
        })?;
    }
    let listener = UnixListener::bind(uds_path)
        .map_err(|e| format!("failed to bind UDS proxy at {}: {e}", uds_path.display()))?;
    fs::set_permissions(uds_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        format!(
            "failed to chmod 0600 on UDS socket {}: {e}",
            uds_path.display()
        )
    })?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_loop = Arc::clone(&stop);
    let audit_log = shared_audit.unwrap_or_else(|| Arc::new(Mutex::new(Vec::new())));
    let audit_loop = Arc::clone(&audit_log);
    let policy_slot = Arc::new(RwLock::new(Arc::clone(&cfg.policy)));
    let policy_loop = Arc::clone(&policy_slot);
    let path_owned = uds_path.to_path_buf();

    let handle = std::thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_loop.load(Ordering::SeqCst) {
                break;
            }
            match incoming {
                Ok(stream) => {
                    if let Err(err) = verify_uds_peer_same_user(&stream) {
                        tracing::warn!(sandbox_id = %cfg.sandbox_id, error = %err, "rejected egress UDS peer UID mismatch");
                        record_audit_and_telemetry(
                            &audit_loop,
                            AuditEvent {
                                ts_secs: unix_time_secs(),
                                sandbox_id: cfg.sandbox_id.clone(),
                                target_host: String::new(),
                                target_port: 0,
                                sni: None,
                                resolved_ip: None,
                                binary_path: None,
                                allowed: false,
                                matched_rule: None,
                                reason: "peer_uid_mismatch".to_string(),
                            },
                            unix_time_ns(),
                            0.0,
                        );
                        continue;
                    }
                    let mut cfg_conn = cfg.clone();
                    cfg_conn.policy = policy_loop
                        .read()
                        .map(|g| Arc::clone(&g))
                        .unwrap_or_else(|e| Arc::clone(&e.into_inner()));
                    let audit_conn = Arc::clone(&audit_loop);
                    std::thread::spawn(move || {
                        handle_raw_connection(stream, &cfg_conn, &audit_conn);
                    });
                }
                Err(err) => {
                    if !stop_loop.load(Ordering::SeqCst) {
                        tracing::warn!(error = %err, "UDS proxy accept error");
                    }
                }
            }
        }
    });

    Ok(EgressProxyHandle {
        tcp_addr: None,
        uds_path: Some(path_owned),
        stop,
        thread: Mutex::new(Some(handle)),
        audit_log,
        policy_slot,
    })
}

/// Starts a TCP egress proxy bound to `bind_addr`.
///
/// Used on macOS `sentrydarwin` (`127.0.0.1:<port>`) or explicit TCP listeners;
/// requires mutual `GSHELL_ENC_V1` authentication and ChaCha20-Poly1305 encryption.
pub fn start_tcp_proxy(
    bind_addr: SocketAddr,
    cfg: ProxySessionConfig,
    shared_audit: Option<Arc<Mutex<Vec<AuditEvent>>>>,
) -> Result<EgressProxyHandle, String> {
    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("failed to bind TCP proxy at {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to inspect local TCP proxy address: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_loop = Arc::clone(&stop);
    let audit_log = shared_audit.unwrap_or_else(|| Arc::new(Mutex::new(Vec::new())));
    let audit_loop = Arc::clone(&audit_log);
    let policy_slot = Arc::new(RwLock::new(Arc::clone(&cfg.policy)));
    let policy_loop = Arc::clone(&policy_slot);

    let handle = std::thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_loop.load(Ordering::SeqCst) {
                break;
            }
            match incoming {
                Ok(stream) => {
                    let mut cfg_conn = cfg.clone();
                    cfg_conn.policy = policy_loop
                        .read()
                        .map(|g| Arc::clone(&g))
                        .unwrap_or_else(|e| Arc::clone(&e.into_inner()));
                    let audit_conn = Arc::clone(&audit_loop);
                    std::thread::spawn(move || {
                        handle_raw_connection(stream, &cfg_conn, &audit_conn);
                    });
                }
                Err(err) => {
                    if !stop_loop.load(Ordering::SeqCst) {
                        tracing::warn!(error = %err, "TCP proxy accept error");
                    }
                }
            }
        }
    });

    Ok(EgressProxyHandle {
        tcp_addr: Some(local_addr),
        uds_path: None,
        stop,
        thread: Mutex::new(Some(handle)),
        audit_log,
        policy_slot,
    })
}

/// Parses `host:port` or `[ipv6]:port` target strings from an HTTP `CONNECT` line.
fn parse_connect_target(target: &str) -> Option<(String, u16)> {
    let trimmed = target.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (addr, after) = rest.split_once(']')?;
        let port_str = after.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        if addr.is_empty() || port == 0 {
            return None;
        }
        return Some((addr.to_string(), port));
    }
    let (host, port_str) = trimmed.rsplit_once(':')?;
    if host.is_empty() || host.contains(':') {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

/// Returns `true` when `host` is either OpenShell or gshell host-gateway alias.
fn is_host_gateway(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    norm == "host.openshell.internal" || norm == "host.gshell.internal"
}

/// Returns `true` when `host` parses directly as an IPv4 or IPv6 literal.
fn is_ip_literal(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    trimmed.parse::<IpAddr>().is_ok()
}

/// Parsed HTTP `CONNECT` request target, lowercased headers, and trailing bytes.
type ParsedConnectHeader = (String, BTreeMap<String, String>, Vec<u8>);

/// Reads the HTTP `CONNECT` request header block up to 16 KiB and returns trailing bytes.
fn read_connect_header<S: ProxyRawStream>(
    stream: &mut SecureReader<S>,
) -> Result<ParsedConnectHeader, (u16, String)> {
    const MAX_HEADER_BYTES: usize = 16 * 1024;
    let _ = stream
        .inner_mut()
        .set_read_timeout_raw(Some(Duration::from_secs(10)));
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err((431, "header_too_large".to_string()));
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err((400, "unexpected_eof".to_string())),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(err) => {
                return Err((400, format!("read_error: {err}")));
            }
        }
    };

    let header_text = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| (400, "invalid_utf8_headers".to_string()))?;
    let leftover = buf[header_end + 4..].to_vec();

    let mut lines = header_text.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| (400, "empty_request_line".to_string()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| (400, "missing_method".to_string()))?;
    let target = parts
        .next()
        .ok_or_else(|| (400, "missing_target".to_string()))?;
    let _version = parts
        .next()
        .ok_or_else(|| (400, "missing_http_version".to_string()))?;

    if !method.eq_ignore_ascii_case("CONNECT") {
        return Err((405, format!("method_not_allowed:{method}")));
    }

    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    Ok((target.to_string(), headers, leftover))
}

/// Resolves target host into candidate IPs, honoring gateway aliases and test hooks.
fn resolve_target_ips(host: &str, port: u16, gateway_ip: IpAddr) -> Result<Vec<IpAddr>, String> {
    if is_host_gateway(host) {
        return Ok(vec![gateway_ip]);
    }
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    #[cfg(test)]
    if let Some(map) = TEST_DNS_OVERRIDES.get()
        && let Ok(guard) = map.lock()
    {
        let key = clean.trim_end_matches('.').to_ascii_lowercase();
        if let Some(&ip) = guard.get(&key) {
            return Ok(vec![ip]);
        }
    }
    let addrs = (clean, port)
        .to_socket_addrs()
        .map_err(|e| format!("dns_resolution_failed:{e}"))?;
    let ips: Vec<IpAddr> = addrs.map(|sa| sa.ip()).collect();
    if ips.is_empty() {
        return Err("dns_resolution_empty".to_string());
    }
    Ok(ips)
}

/// Orders candidate IPs with all IPv4 addresses before IPv6 while preserving relative DNS order.
fn order_candidate_ips_v4_first(ips: &[IpAddr]) -> Vec<IpAddr> {
    let mut ordered = Vec::with_capacity(ips.len());
    for &ip in ips {
        if ip.is_ipv4() {
            ordered.push(ip);
        }
    }
    for &ip in ips {
        if ip.is_ipv6() {
            ordered.push(ip);
        }
    }
    ordered
}

/// Reads one or more TLS handshake records until a complete `ClientHello` is reassembled.
///
/// Preserves every raw wire byte read in `(raw_wire_bytes, handshake_payload)` so
/// upstream receives the client's exact record framing while SNI inspection handles
/// multi-record fragmented `ClientHello` messages (capped at 64 KiB total).
fn read_initial_tls_record<S: ProxyRawStream>(
    stream: &mut SecureReader<S>,
    mut raw_wire_bytes: Vec<u8>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    const MAX_TOTAL_TLS_BYTES: usize = 64 * 1024;
    let _ = stream
        .inner_mut()
        .set_read_timeout_raw(Some(Duration::from_secs(5)));
    let mut chunk = [0u8; 2048];
    let mut handshake_payload = Vec::new();
    let mut offset = 0usize;

    loop {
        while raw_wire_bytes.len() - offset < 5 {
            if raw_wire_bytes.len() >= MAX_TOTAL_TLS_BYTES {
                return Err("tls_client_hello_too_large".to_string());
            }
            let n = stream
                .read(&mut chunk)
                .map_err(|e| format!("tls_read_error:{e}"))?;
            if n == 0 {
                return Err("tls_eof_before_record_header".to_string());
            }
            raw_wire_bytes.extend_from_slice(&chunk[..n]);
            if raw_wire_bytes.len() > MAX_TOTAL_TLS_BYTES {
                return Err("tls_client_hello_too_large".to_string());
            }
        }
        let rec_type = raw_wire_bytes[offset];
        if rec_type != 0x16 {
            return Err(format!("non_tls_handshake_record:0x{rec_type:02x}"));
        }
        let major = raw_wire_bytes[offset + 1];
        let minor = raw_wire_bytes[offset + 2];
        if major != 0x03 || minor > 0x04 {
            return Err(format!(
                "unsupported_tls_record_version:0x{major:02x}{minor:02x}"
            ));
        }
        let rec_len =
            u16::from_be_bytes([raw_wire_bytes[offset + 3], raw_wire_bytes[offset + 4]]) as usize;
        if !(1..=16384).contains(&rec_len) {
            return Err(format!("invalid_tls_record_len:{rec_len}"));
        }
        let need = offset + 5 + rec_len;
        if need > MAX_TOTAL_TLS_BYTES {
            return Err("tls_client_hello_too_large".to_string());
        }
        while raw_wire_bytes.len() < need {
            let n = stream
                .read(&mut chunk)
                .map_err(|e| format!("tls_read_error:{e}"))?;
            if n == 0 {
                return Err("tls_eof_before_client_hello_complete".to_string());
            }
            raw_wire_bytes.extend_from_slice(&chunk[..n]);
            if raw_wire_bytes.len() > MAX_TOTAL_TLS_BYTES {
                return Err("tls_client_hello_too_large".to_string());
            }
        }
        handshake_payload.extend_from_slice(&raw_wire_bytes[offset + 5..need]);
        offset = need;

        if handshake_payload.len() >= 4 {
            if handshake_payload[0] != 0x01 {
                return Err(format!(
                    "expected_client_hello:0x{:02x}",
                    handshake_payload[0]
                ));
            }
            let hs_len = ((handshake_payload[1] as usize) << 16)
                | ((handshake_payload[2] as usize) << 8)
                | (handshake_payload[3] as usize);
            if handshake_payload.len() >= 4 + hs_len {
                return Ok((raw_wire_bytes, handshake_payload));
            }
        }
    }
}

/// Records an [`AuditEvent`] and emits OTel counters, histogram, span, and trace log.
fn record_audit_and_telemetry(
    audit_log: &Mutex<Vec<AuditEvent>>,
    event: AuditEvent,
    start_ns: u64,
    elapsed_ms: f64,
) {
    if event.allowed {
        tracing::info!(
            sandbox_id = %event.sandbox_id,
            target_host = %event.target_host,
            target_port = event.target_port,
            matched_rule = ?event.matched_rule,
            resolved_ip = ?event.resolved_ip,
            "egress allowed"
        );
    } else {
        tracing::warn!(
            sandbox_id = %event.sandbox_id,
            target_host = %event.target_host,
            target_port = event.target_port,
            reason = %event.reason,
            sni = ?event.sni,
            "egress denied"
        );
    }

    if let Some(otel) = TelemetryHandle::current() {
        otel.record_egress(event.allowed, elapsed_ms);
        let end_ns = unix_time_ns();
        otel.record_span(
            "gshell.proxy.connect",
            start_ns,
            end_ns,
            vec![
                ("sandbox.id", event.sandbox_id.clone()),
                ("net.peer.name", event.target_host.clone()),
                ("net.peer.port", event.target_port.to_string()),
                ("gshell.allowed", event.allowed.to_string()),
                ("gshell.reason", event.reason.clone()),
            ],
        );
    }

    if let Ok(mut guard) = audit_log.lock() {
        if guard.len() >= 8192 {
            let drain = guard.len() - 4096;
            guard.drain(..drain);
        }
        guard.push(event);
    }
}

/// Writes an HTTP error response over an encrypted proxy writer and closes cleanly.
fn write_http_error<S: ProxyRawStream>(
    writer: &mut SecureWriter<S>,
    code: u16,
    status_text: &str,
    reason: &str,
) {
    let extra = if code == 407 {
        "Proxy-Authenticate: GShell-HMAC\r\n"
    } else {
        ""
    };
    let resp = format!(
        "HTTP/1.1 {code} {status_text}\r\n{extra}X-GShell-Reason: {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let _ = writer.write_all(resp.as_bytes());
    let _ = writer.finish();
    let _ = writer.inner_mut().shutdown_raw(Shutdown::Both);
}

/// Validates a guest binary path before emitting it in `X-Penguin-Binary`.
///
/// Rejects empty strings, values longer than 512 bytes, and ASCII control characters
/// (`\r`, `\n`, NUL, etc.) to prevent HTTP header injection.
fn sanitize_binary_header(raw: &str) -> Option<&str> {
    if raw.is_empty() || raw.len() > 512 {
        return None;
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    Some(raw)
}

/// Formats a `host:port` (or `[ipv6]:port`) authority for an HTTP `CONNECT` request.
fn format_connect_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Opens a tunnel through an upstream authenticated HTTP `CONNECT` proxy.
///
/// Sends `Proxy-Authorization: Bearer <token>` and optional sanitized
/// `X-Penguin-Binary`, reads a bounded response header (<= 8 KiB), verifies
/// HTTP `200`, and returns the connected stream plus any trailing tunneled bytes.
fn dial_upstream_proxy(
    up: &UpstreamProxyConfig,
    host: &str,
    port: u16,
    binary_opt: Option<&str>,
) -> Result<(TcpStream, Vec<u8>), String> {
    const MAX_RESP_HEADER_BYTES: usize = 8 * 1024;
    if up.addr.is_empty() {
        return Err("upstream_proxy_missing_addr".to_string());
    }
    if up.bearer_token.is_empty() || up.bearer_token.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("upstream_proxy_invalid_token".to_string());
    }
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err("upstream_proxy_invalid_host".to_string());
    }

    let addrs = up
        .addr
        .to_socket_addrs()
        .map_err(|e| format!("upstream_proxy_resolve_failed:{e}"))?;
    let mut connected: Option<TcpStream> = None;
    let mut last_err: Option<io::Error> = None;
    for addr in addrs.take(6) {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
            Ok(s) => {
                connected = Some(s);
                break;
            }
            Err(err) => last_err = Some(err),
        }
    }
    let mut stream = connected.ok_or_else(|| {
        let msg = last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no_candidate_addrs".to_string());
        format!("upstream_proxy_connect_failed:{msg}")
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let target = format_connect_authority(host, port);
    let mut req = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Bearer {}\r\n",
        up.bearer_token
    );
    if up.send_binary_header
        && let Some(bin) = binary_opt.and_then(sanitize_binary_header)
    {
        req.push_str("X-Penguin-Binary: ");
        req.push_str(bin);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("upstream_proxy_write_failed:{e}"))?;
    stream
        .flush()
        .map_err(|e| format!("upstream_proxy_flush_failed:{e}"))?;

    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_RESP_HEADER_BYTES {
            return Err("upstream_proxy_response_too_large".to_string());
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("upstream_proxy_read_failed:{e}"))?;
        if n == 0 {
            return Err("upstream_proxy_unexpected_eof".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_RESP_HEADER_BYTES {
            return Err("upstream_proxy_response_too_large".to_string());
        }
    };

    let head_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| "upstream_proxy_malformed_response:invalid_utf8".to_string())?;
    let status_line = head_str
        .split("\r\n")
        .next()
        .ok_or_else(|| "upstream_proxy_malformed_response:empty_status".to_string())?;
    let mut parts = status_line.split_ascii_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| "upstream_proxy_malformed_response:missing_version".to_string())?;
    let code_str = parts
        .next()
        .ok_or_else(|| "upstream_proxy_malformed_response:missing_status".to_string())?;
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err("upstream_proxy_malformed_response:bad_version".to_string());
    }
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("upstream_proxy_malformed_response:bad_status_code".to_string());
    }
    if code_str != "200" {
        return Err(format!("upstream_proxy_rejected:{code_str}"));
    }

    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    let leftover = buf[header_end + 4..].to_vec();
    Ok((stream, leftover))
}

/// Completes the mandatory `GSHELL_ENC_V1` handshake before executing CONNECT policy checks.
///
/// Rejects plaintext callers with raw HTTP `407` (`encryption_required`) and drops
/// failed authentication handshakes while recording explicit audit events.
fn handle_raw_connection<S: ProxyRawStream>(
    stream: S,
    cfg: &ProxySessionConfig,
    audit_log: &Mutex<Vec<AuditEvent>>,
) {
    let started = Instant::now();
    let start_ns = unix_time_ns();
    let _ = stream.set_read_timeout_raw(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout_raw(Some(Duration::from_secs(10)));

    let Ok(mut raw_err) = stream.try_clone_raw() else {
        return;
    };
    let Ok(writer_raw) = stream.try_clone_raw() else {
        return;
    };

    let (mut client_reader, mut client_writer) = match server_handshake(
        stream,
        writer_raw,
        &cfg.hmac_secret,
        ChannelPurpose::Egress,
    ) {
        Ok(pair) => pair,
        Err(HandshakeError::InvalidMagic(_)) => {
            let raw_407 = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: GShell-AEAD-v1\r\nX-GShell-Reason: encryption_required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = raw_err.write_all(raw_407);
            let _ = raw_err.flush();
            let _ = raw_err.shutdown_raw(Shutdown::Both);
            record_audit_and_telemetry(
                audit_log,
                AuditEvent {
                    ts_secs: unix_time_secs(),
                    sandbox_id: cfg.sandbox_id.clone(),
                    target_host: String::new(),
                    target_port: 0,
                    sni: None,
                    resolved_ip: None,
                    binary_path: None,
                    allowed: false,
                    matched_rule: None,
                    reason: "egress_channel_unencrypted".to_string(),
                },
                start_ns,
                started.elapsed().as_secs_f64() * 1000.0,
            );
            return;
        }
        Err(_) => {
            let _ = raw_err.shutdown_raw(Shutdown::Both);
            record_audit_and_telemetry(
                audit_log,
                AuditEvent {
                    ts_secs: unix_time_secs(),
                    sandbox_id: cfg.sandbox_id.clone(),
                    target_host: String::new(),
                    target_port: 0,
                    sni: None,
                    resolved_ip: None,
                    binary_path: None,
                    allowed: false,
                    matched_rule: None,
                    reason: "egress_channel_auth_failed".to_string(),
                },
                start_ns,
                started.elapsed().as_secs_f64() * 1000.0,
            );
            return;
        }
    };

    drop(raw_err);

    // Step 1: Parse HTTP CONNECT request line and headers (<= 16 KiB, 10s timeout).
    let (target, headers, leftover) = match read_connect_header(&mut client_reader) {
        Ok(parsed) => parsed,
        Err((code, reason)) => {
            let status_text = if code == 405 {
                "Method Not Allowed"
            } else if code == 431 {
                "Request Header Fields Too Large"
            } else {
                "Bad Request"
            };
            write_http_error(&mut client_writer, code, status_text, &reason);
            record_audit_and_telemetry(
                audit_log,
                AuditEvent {
                    ts_secs: unix_time_secs(),
                    sandbox_id: cfg.sandbox_id.clone(),
                    target_host: String::new(),
                    target_port: 0,
                    sni: None,
                    resolved_ip: None,
                    binary_path: None,
                    allowed: false,
                    matched_rule: None,
                    reason,
                },
                start_ns,
                started.elapsed().as_secs_f64() * 1000.0,
            );
            return;
        }
    };

    let Some((host, port)) = parse_connect_target(&target) else {
        write_http_error(
            &mut client_writer,
            400,
            "Bad Request",
            "invalid_connect_target",
        );
        record_audit_and_telemetry(
            audit_log,
            AuditEvent {
                ts_secs: unix_time_secs(),
                sandbox_id: cfg.sandbox_id.clone(),
                target_host: target,
                target_port: 0,
                sni: None,
                resolved_ip: None,
                binary_path: headers.get("x-gshell-binary").cloned(),
                allowed: false,
                matched_rule: None,
                reason: "invalid_connect_target".to_string(),
            },
            start_ns,
            started.elapsed().as_secs_f64() * 1000.0,
        );
        return;
    };

    let exe_header = headers.get("x-gshell-binary").cloned().unwrap_or_default();
    let binary_opt = if exe_header.is_empty() {
        None
    } else {
        Some(exe_header.as_str())
    };

    // Step 2: Verify wire HMAC authentication when required.
    if cfg.require_hmac {
        let hdr_sandbox = headers
            .get("x-gshell-sandbox")
            .map(String::as_str)
            .unwrap_or("");
        let hdr_ts = headers
            .get("x-gshell-timestamp")
            .map(String::as_str)
            .unwrap_or("");
        let hdr_sig = headers
            .get("x-gshell-signature")
            .map(String::as_str)
            .unwrap_or("");

        let ts_valid = hdr_ts
            .parse::<u64>()
            .map(|ts| ts.abs_diff(unix_time_secs()) <= 300)
            .unwrap_or(false);
        let canonical = format!("{}\n{host}:{port}\n{exe_header}\n{hdr_ts}", cfg.sandbox_id);
        let expected_sig = hmac_sha256_hex(cfg.hmac_secret.as_bytes(), canonical.as_bytes());
        let sig_valid = !hdr_sig.is_empty()
            && constant_time_eq(
                expected_sig.as_bytes(),
                hdr_sig.to_ascii_lowercase().as_bytes(),
            );

        if hdr_sandbox != cfg.sandbox_id || !ts_valid || !sig_valid {
            write_http_error(
                &mut client_writer,
                407,
                "Proxy Authentication Required",
                "hmac_auth_failed",
            );
            record_audit_and_telemetry(
                audit_log,
                AuditEvent {
                    ts_secs: unix_time_secs(),
                    sandbox_id: cfg.sandbox_id.clone(),
                    target_host: host,
                    target_port: port,
                    sni: None,
                    resolved_ip: None,
                    binary_path: binary_opt.map(ToString::to_string),
                    allowed: false,
                    matched_rule: None,
                    reason: "hmac_auth_failed".to_string(),
                },
                start_ns,
                started.elapsed().as_secs_f64() * 1000.0,
            );
            return;
        }
    }

    // Step 3: Policy host/port and binary identity evaluation.
    let enforce_binary =
        cfg.policy.gvisor.enforce_binary_identity && cfg.flags.binary_check_enabled();
    let decision = cfg
        .policy
        .check_egress(&host, port, binary_opt, enforce_binary);
    if !decision.allowed {
        write_http_error(&mut client_writer, 403, "Forbidden", &decision.reason);
        record_audit_and_telemetry(
            audit_log,
            AuditEvent {
                ts_secs: unix_time_secs(),
                sandbox_id: cfg.sandbox_id.clone(),
                target_host: host,
                target_port: port,
                sni: None,
                resolved_ip: None,
                binary_path: binary_opt.map(ToString::to_string),
                allowed: false,
                matched_rule: None,
                reason: decision.reason,
            },
            start_ns,
            started.elapsed().as_secs_f64() * 1000.0,
        );
        return;
    }

    // Step 4: DNS resolution + non-global SSRF filtering (DNS-rebinding safe).
    let candidate_ips = match resolve_target_ips(&host, port, cfg.host_gateway_ip) {
        Ok(ips) => ips,
        Err(reason) => {
            write_http_error(&mut client_writer, 502, "Bad Gateway", &reason);
            record_audit_and_telemetry(
                audit_log,
                AuditEvent {
                    ts_secs: unix_time_secs(),
                    sandbox_id: cfg.sandbox_id.clone(),
                    target_host: host,
                    target_port: port,
                    sni: None,
                    resolved_ip: None,
                    binary_path: binary_opt.map(ToString::to_string),
                    allowed: false,
                    matched_rule: decision.matched_rule,
                    reason,
                },
                start_ns,
                started.elapsed().as_secs_f64() * 1000.0,
            );
            return;
        }
    };

    for &ip in &candidate_ips {
        if is_non_global_ip(ip) && !decision.allow_private {
            write_http_error(
                &mut client_writer,
                403,
                "Forbidden",
                "ssrf_private_ip_blocked",
            );
            record_audit_and_telemetry(
                audit_log,
                AuditEvent {
                    ts_secs: unix_time_secs(),
                    sandbox_id: cfg.sandbox_id.clone(),
                    target_host: host,
                    target_port: port,
                    sni: None,
                    resolved_ip: Some(ip.to_string()),
                    binary_path: binary_opt.map(ToString::to_string),
                    allowed: false,
                    matched_rule: decision.matched_rule,
                    reason: "ssrf_private_ip_blocked".to_string(),
                },
                start_ns,
                started.elapsed().as_secs_f64() * 1000.0,
            );
            return;
        }
    }

    let ordered_ips = order_candidate_ips_v4_first(&candidate_ips);
    let initial_resolved_ip = ordered_ips[0];

    // Step 5: Acknowledge CONNECT tunnel establishment before inspecting TLS ClientHello.
    if client_writer
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
        || client_writer.flush().is_err()
    {
        return;
    }

    // Step 6: Inspect TLS ClientHello SNI on port 443 domain connections before dialing upstream.
    let mut observed_sni: Option<String> = None;
    let initial_bytes = if cfg.policy.gvisor.enforce_tls_sni
        && cfg.flags.sni_check_enabled()
        && port == 443
        && !is_ip_literal(&host)
        && !is_host_gateway(&host)
    {
        let (raw_tls_buf, hs_payload) = match read_initial_tls_record(&mut client_reader, leftover)
        {
            Ok(pair) => pair,
            Err(err) => {
                let _ = client_writer.finish();
                let _ = client_writer.inner_mut().shutdown_raw(Shutdown::Both);
                record_audit_and_telemetry(
                    audit_log,
                    AuditEvent {
                        ts_secs: unix_time_secs(),
                        sandbox_id: cfg.sandbox_id.clone(),
                        target_host: host,
                        target_port: port,
                        sni: None,
                        resolved_ip: Some(initial_resolved_ip.to_string()),
                        binary_path: binary_opt.map(ToString::to_string),
                        allowed: false,
                        matched_rule: decision.matched_rule,
                        reason: format!("tls_sni_read_failed:{err}"),
                    },
                    start_ns,
                    started.elapsed().as_secs_f64() * 1000.0,
                );
                return;
            }
        };

        let norm_host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let parsed_sni = extract_tls_client_hello_sni_from_handshake(&hs_payload)
            .ok()
            .flatten();
        observed_sni = parsed_sni.clone();
        let sni_ok = parsed_sni
            .as_deref()
            .map(|s| s.trim_end_matches('.').eq_ignore_ascii_case(&norm_host))
            .unwrap_or(false);
        if !sni_ok {
            let _ = client_writer.finish();
            let _ = client_writer.inner_mut().shutdown_raw(Shutdown::Both);
            record_audit_and_telemetry(
                audit_log,
                AuditEvent {
                    ts_secs: unix_time_secs(),
                    sandbox_id: cfg.sandbox_id.clone(),
                    target_host: host,
                    target_port: port,
                    sni: observed_sni,
                    resolved_ip: Some(initial_resolved_ip.to_string()),
                    binary_path: binary_opt.map(ToString::to_string),
                    allowed: false,
                    matched_rule: decision.matched_rule,
                    reason: "tls_sni_mismatch".to_string(),
                },
                start_ns,
                started.elapsed().as_secs_f64() * 1000.0,
            );
            return;
        }
        raw_tls_buf
    } else {
        leftover
    };

    // Step 7: Dial either the chained upstream HTTP CONNECT proxy or validated direct IPs.
    let (mut upstream, connected_ip, upstream_leftover) = if let Some(ref up) = cfg.upstream_proxy {
        match dial_upstream_proxy(up, &host, port, binary_opt) {
            Ok((s, leftover_from_up)) => (s, initial_resolved_ip, leftover_from_up),
            Err(reason) => {
                let _ = client_writer.finish();
                let _ = client_writer.inner_mut().shutdown_raw(Shutdown::Both);
                record_audit_and_telemetry(
                    audit_log,
                    AuditEvent {
                        ts_secs: unix_time_secs(),
                        sandbox_id: cfg.sandbox_id.clone(),
                        target_host: host,
                        target_port: port,
                        sni: observed_sni,
                        resolved_ip: Some(initial_resolved_ip.to_string()),
                        binary_path: binary_opt.map(ToString::to_string),
                        allowed: false,
                        matched_rule: decision.matched_rule,
                        reason,
                    },
                    start_ns,
                    started.elapsed().as_secs_f64() * 1000.0,
                );
                return;
            }
        }
    } else {
        // Direct mode: IPv4-first, up to 6 candidates, 5s timeout each.
        let mut connected: Option<(TcpStream, IpAddr)> = None;
        let mut last_err: Option<io::Error> = None;
        let mut last_ip = initial_resolved_ip;
        for ip in ordered_ips.into_iter().take(6) {
            last_ip = ip;
            let addr = SocketAddr::new(ip, port);
            match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
                Ok(s) => {
                    connected = Some((s, ip));
                    break;
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }
        match connected {
            Some((s, ip)) => (s, ip, Vec::new()),
            None => {
                let err_str = last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "no_candidate_ips".to_string());
                let _ = client_writer.finish();
                let _ = client_writer.inner_mut().shutdown_raw(Shutdown::Both);
                record_audit_and_telemetry(
                    audit_log,
                    AuditEvent {
                        ts_secs: unix_time_secs(),
                        sandbox_id: cfg.sandbox_id.clone(),
                        target_host: host,
                        target_port: port,
                        sni: observed_sni,
                        resolved_ip: Some(last_ip.to_string()),
                        binary_path: binary_opt.map(ToString::to_string),
                        allowed: false,
                        matched_rule: decision.matched_rule,
                        reason: format!("upstream_connect_failed:{err_str}"),
                    },
                    start_ns,
                    started.elapsed().as_secs_f64() * 1000.0,
                );
                return;
            }
        }
    };

    if !initial_bytes.is_empty() && upstream.write_all(&initial_bytes).is_err() {
        let _ = client_writer.finish();
        let _ = client_writer.inner_mut().shutdown_raw(Shutdown::Both);
        return;
    }
    if !upstream_leftover.is_empty()
        && (client_writer.write_all(&upstream_leftover).is_err() || client_writer.flush().is_err())
    {
        let _ = client_writer.finish();
        let _ = client_writer.inner_mut().shutdown_raw(Shutdown::Both);
        return;
    }

    let _ = client_reader.inner_mut().set_read_timeout_raw(None);
    let _ = client_writer.inner_mut().set_write_timeout_raw(None);

    record_audit_and_telemetry(
        audit_log,
        AuditEvent {
            ts_secs: unix_time_secs(),
            sandbox_id: cfg.sandbox_id.clone(),
            target_host: host,
            target_port: port,
            sni: observed_sni,
            resolved_ip: Some(connected_ip.to_string()),
            binary_path: binary_opt.map(ToString::to_string),
            allowed: true,
            matched_rule: decision.matched_rule,
            reason: "allowed".to_string(),
        },
        start_ns,
        started.elapsed().as_secs_f64() * 1000.0,
    );

    let Ok(mut upstream_writer) = upstream.try_clone() else {
        return;
    };

    let c2u = std::thread::spawn(move || {
        let _ = io::copy(&mut client_reader, &mut upstream_writer);
        let _ = upstream_writer.shutdown(Shutdown::Write);
    });

    let _ = io::copy(&mut upstream, &mut client_writer);
    let _ = client_writer.finish();
    let _ = client_writer.inner_mut().shutdown_raw(Shutdown::Write);
    let _ = c2u.join();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_capability_token;
    use crate::tls_sni::tests::build_test_client_hello;
    use std::net::Ipv4Addr;

    fn make_hmac_connect(
        sandbox_id: &str,
        secret: &str,
        host: &str,
        port: u16,
        bin: &str,
        ts: u64,
    ) -> String {
        let canonical = format!("{sandbox_id}\n{host}:{port}\n{bin}\n{ts}");
        let sig = hmac_sha256_hex(secret.as_bytes(), canonical.as_bytes());
        format!(
            "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nX-GShell-Sandbox: {sandbox_id}\r\nX-GShell-Binary: {bin}\r\nX-GShell-Timestamp: {ts}\r\nX-GShell-Signature: {sig}\r\n\r\n"
        )
    }

    fn read_http_head<S: Read>(stream: &mut S) -> String {
        let mut buf = Vec::new();
        let mut b = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            if stream.read(&mut b).unwrap_or(0) == 0 {
                break;
            }
            buf.push(b[0]);
        }
        String::from_utf8_lossy(&buf).to_string()
    }

    #[test]
    fn test_uds_proxy_hmac_ssrf_and_gateway_tunnel() {
        let tmp = std::env::temp_dir().join(format!(
            "gshell-proxy-uds-{}",
            generate_capability_token().expect("rand")
        ));
        fs::create_dir_all(&tmp).expect("mkdir");
        let uds = tmp.join("egress.sock");

        // Local upstream echo server representing host gateway.
        let echo_listener = TcpListener::bind("127.0.0.1:0").expect("bind echo");
        let echo_port = echo_listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = echo_listener.accept() {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf) {
                    let _ = s.write_all(&buf[..n]);
                }
            }
        });

        let policy_yaml = format!(
            r#"
version: 1
network_policies:
  gw:
    endpoints:
      - host: host.openshell.internal
        port: {echo_port}
        allow_private: true
    binaries:
      - path: /usr/bin/curl
  ssrf_trap:
    endpoints:
      - host: 169.254.169.254
        port: 80
        allow_private: false
    binaries:
      - path: /usr/bin/curl
"#
        );
        let policy = Arc::new(PolicyManifest::from_yaml_str(&policy_yaml).expect("parse"));
        let secret = "deadbeefdeadbeefdeadbeefdeadbeef".to_string();
        let cfg = ProxySessionConfig {
            sandbox_id: "sb-uds-1".to_string(),
            policy,
            hmac_secret: secret.clone(),
            require_hmac: true,
            flags: FeatureFlags::default(),
            host_gateway_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            upstream_proxy: None,
        };
        let proxy = start_uds_proxy(&uds, cfg, None).expect("start uds proxy");
        let mode = fs::metadata(&uds).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // 0. Plaintext CONNECT (even with valid HMAC) must be rejected with 407 encryption_required.
        {
            let mut c = UnixStream::connect(&uds).expect("connect plaintext");
            let req = make_hmac_connect(
                "sb-uds-1",
                &secret,
                "host.gshell.internal",
                echo_port,
                "/usr/bin/curl",
                unix_time_secs(),
            );
            c.write_all(req.as_bytes()).expect("write plaintext");
            let head = read_http_head(&mut c);
            assert!(head.starts_with("HTTP/1.1 407"), "got {head}");
            assert!(head.contains("encryption_required"), "got {head}");
        }

        // 0b. Handshake with wrong secret must fail.
        {
            let c = UnixStream::connect(&uds).expect("connect wrong secret");
            let cw = c.try_clone().expect("clone");
            let res = crate::secure_channel::client_handshake(
                c,
                cw,
                "wrong-secret",
                ChannelPurpose::Egress,
            );
            assert!(res.is_err());
        }
        // Wait for the server thread to record the failed handshake audit event before subtest 1.
        for _ in 0..50 {
            if proxy.audit_events().len() >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        // 1. Bad HMAC inside encrypted channel -> 407.
        {
            let c = UnixStream::connect(&uds).expect("connect bad hmac");
            let cw = c.try_clone().expect("clone");
            let (mut crd, mut cwr) =
                crate::secure_channel::client_handshake(c, cw, &secret, ChannelPurpose::Egress)
                    .expect("hs");
            cwr.write_all(
                format!(
                    "CONNECT host.gshell.internal:{echo_port} HTTP/1.1\r\nX-GShell-Sandbox: sb-uds-1\r\nX-GShell-Binary: /usr/bin/curl\r\nX-GShell-Timestamp: {}\r\nX-GShell-Signature: 0000\r\n\r\n",
                    unix_time_secs()
                )
                .as_bytes(),
            )
            .expect("write");
            cwr.flush().expect("flush");
            let head = read_http_head(&mut crd);
            assert!(head.starts_with("HTTP/1.1 407"), "got {head}");
        }

        // 2. SSRF private IP with allow_private=false -> 403.
        {
            let c = UnixStream::connect(&uds).expect("connect ssrf");
            let cw = c.try_clone().expect("clone");
            let (mut crd, mut cwr) =
                crate::secure_channel::client_handshake(c, cw, &secret, ChannelPurpose::Egress)
                    .expect("hs");
            let req = make_hmac_connect(
                "sb-uds-1",
                &secret,
                "169.254.169.254",
                80,
                "/usr/bin/curl",
                unix_time_secs(),
            );
            cwr.write_all(req.as_bytes()).expect("write");
            cwr.flush().expect("flush");
            let head = read_http_head(&mut crd);
            assert!(head.starts_with("HTTP/1.1 403"), "got {head}");
            assert!(head.contains("ssrf_private_ip_blocked"));
        }

        // 3. Valid encrypted channel + HMAC + host.gshell.internal alias -> 200 and tunnel echo.
        {
            let c = UnixStream::connect(&uds).expect("connect gw");
            let cw = c.try_clone().expect("clone");
            let (mut crd, mut cwr) =
                crate::secure_channel::client_handshake(c, cw, &secret, ChannelPurpose::Egress)
                    .expect("hs");
            let req = make_hmac_connect(
                "sb-uds-1",
                &secret,
                "host.gshell.internal",
                echo_port,
                "/bin/curl",
                unix_time_secs(),
            );
            cwr.write_all(req.as_bytes()).expect("write");
            cwr.flush().expect("flush");
            let head = read_http_head(&mut crd);
            assert!(head.starts_with("HTTP/1.1 200"), "got {head}");
            cwr.write_all(b"ping-gw").expect("send payload");
            cwr.flush().expect("flush payload");
            let mut reply = [0u8; 7];
            crd.read_exact(&mut reply).expect("read reply");
            assert_eq!(&reply, b"ping-gw");
            let _ = cwr.finish();
        }

        let events = proxy.audit_events();
        assert_eq!(events.len(), 5);
        assert_eq!(events[0].reason, "egress_channel_unencrypted");
        assert_eq!(events[1].reason, "egress_channel_auth_failed");
        assert_eq!(events[2].reason, "hmac_auth_failed");
        assert_eq!(events[3].reason, "ssrf_private_ip_blocked");
        assert!(events[4].allowed);

        proxy.shutdown();
        fs::remove_dir_all(&tmp).expect("cleanup");
    }

    #[test]
    fn test_tcp_proxy_tls_sni_match_and_mismatch() {
        // Test full TLS SNI inspection over encrypted TCP proxy on port 443 via test DNS override
        // bound to a local mock server (allow_private: true on rule so loopback passes SSRF).
        let srv_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock tls");
        let srv_port = srv_listener.local_addr().expect("addr").port();
        drop(srv_listener);
        let _ = srv_port;

        let domain = "sni-test-443.example.com";
        set_test_dns_override(domain, IpAddr::V4(Ipv4Addr::LOCALHOST));

        let policy_yaml = r#"
version: 1
network_policies:
  tls_rule:
    endpoints:
      - host: sni-test-443.example.com
        port: 443
        allow_private: true
    binaries:
      - path: /usr/bin/curl
"#;
        let secret = "sni-channel-secret-0123456789abcdef".to_string();
        let policy = Arc::new(PolicyManifest::from_yaml_str(policy_yaml).expect("parse"));
        let cfg = ProxySessionConfig {
            sandbox_id: "sb-sni-1".to_string(),
            policy,
            hmac_secret: secret.clone(),
            require_hmac: false,
            flags: FeatureFlags::default(),
            host_gateway_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            upstream_proxy: None,
        };
        let proxy = start_tcp_proxy(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            cfg,
            None,
        )
        .expect("start tcp proxy");
        let addr = proxy.local_tcp_addr().expect("addr");

        // Send fragmented TLS ClientHello with mismatched SNI ("evil.example.org").
        let c = TcpStream::connect(addr).expect("connect tcp proxy");
        let cw = c.try_clone().expect("clone");
        let (mut crd, mut cwr) =
            crate::secure_channel::client_handshake(c, cw, &secret, ChannelPurpose::Egress)
                .expect("hs");
        cwr.write_all(
            format!("CONNECT {domain}:443 HTTP/1.1\r\nHost: {domain}:443\r\nX-GShell-Binary: /usr/bin/curl\r\n\r\n")
                .as_bytes(),
        )
        .expect("write connect");
        cwr.flush().expect("flush");
        let head = read_http_head(&mut crd);
        assert!(head.starts_with("HTTP/1.1 200"), "got {head}");

        let bad_ch = build_test_client_hello(Some("evil.example.org"));
        // Fragment record header to verify fragmented TLS header handling.
        cwr.write_all(&bad_ch[..3]).expect("write frag 1");
        cwr.flush().expect("flush frag 1");
        std::thread::sleep(Duration::from_millis(20));
        cwr.write_all(&bad_ch[3..]).expect("write frag 2");
        cwr.flush().expect("flush frag 2");
        let mut eof_buf = [0u8; 16];
        let n = crd.read(&mut eof_buf).unwrap_or(0);
        assert_eq!(n, 0, "proxy must drop tunnel on SNI mismatch");

        // Give worker thread a moment to push AuditEvent.
        std::thread::sleep(Duration::from_millis(50));
        let events = proxy.audit_events();
        assert_eq!(events.len(), 1);
        assert!(!events[0].allowed);
        assert_eq!(events[0].reason, "tls_sni_mismatch");
        assert_eq!(events[0].sni.as_deref(), Some("evil.example.org"));

        clear_test_dns_override(domain);
        proxy.shutdown();
    }

    #[test]
    fn test_order_candidate_ips_v4_first() {
        let v6_a: IpAddr = "2607:6bc0::10".parse().expect("v6_a");
        let v4_a: IpAddr = "160.79.104.10".parse().expect("v4_a");
        let v6_b: IpAddr = "2606:4700:4700::1111".parse().expect("v6_b");
        let v4_b: IpAddr = "1.1.1.1".parse().expect("v4_b");
        let ordered = order_candidate_ips_v4_first(&[v6_a, v4_a, v6_b, v4_b]);
        assert_eq!(ordered, vec![v4_a, v4_b, v6_a, v6_b]);
    }

    #[test]
    fn test_tcp_proxy_multi_record_client_hello_sni() {
        let domain = "multi-rec-sni.example.com";
        set_test_dns_override(domain, IpAddr::V4(Ipv4Addr::LOCALHOST));

        let policy_yaml = r#"
version: 1
network_policies:
  tls_rule:
    endpoints:
      - host: multi-rec-sni.example.com
        port: 443
        allow_private: true
    binaries:
      - path: /usr/bin/curl
"#;
        let secret = "multi-rec-secret-0123456789abcdef".to_string();
        let policy = Arc::new(PolicyManifest::from_yaml_str(policy_yaml).expect("parse"));
        let cfg = ProxySessionConfig {
            sandbox_id: "sb-multi-sni".to_string(),
            policy,
            hmac_secret: secret.clone(),
            require_hmac: false,
            flags: FeatureFlags::default(),
            host_gateway_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            upstream_proxy: None,
        };
        let proxy = start_tcp_proxy(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            cfg,
            None,
        )
        .expect("start tcp proxy");
        let addr = proxy.local_tcp_addr().expect("addr");

        // Helper wrapping a handshake fragment chunk inside a TLS 0x16 record.
        let wrap_record = |chunk: &[u8]| -> Vec<u8> {
            let mut rec = Vec::with_capacity(5 + chunk.len());
            rec.push(0x16);
            rec.extend_from_slice(&[0x03, 0x01]);
            rec.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            rec.extend_from_slice(chunk);
            rec
        };

        // 1. Valid multi-record ClientHello with matching SNI passes SNI inspection and reaches Step 7.
        let good_ch = build_test_client_hello(Some(domain));
        let good_hs = &good_ch[5..];
        let split = good_hs.len() / 2;
        let mut good_wire = wrap_record(&good_hs[..split]);
        good_wire.extend_from_slice(&wrap_record(&good_hs[split..]));
        {
            let c = TcpStream::connect(addr).expect("connect good");
            let cw = c.try_clone().expect("clone");
            let (mut crd, mut cwr) =
                crate::secure_channel::client_handshake(c, cw, &secret, ChannelPurpose::Egress)
                    .expect("hs");
            cwr.write_all(
                format!("CONNECT {domain}:443 HTTP/1.1\r\nHost: {domain}:443\r\nX-GShell-Binary: /usr/bin/curl\r\n\r\n")
                    .as_bytes(),
            )
            .expect("write connect");
            cwr.flush().expect("flush");
            let head = read_http_head(&mut crd);
            assert!(head.starts_with("HTTP/1.1 200"), "got {head}");
            cwr.write_all(&good_wire).expect("write multi-rec good");
            cwr.flush().expect("flush multi-rec good");
            let mut eof = [0u8; 8];
            let _ = crd.read(&mut eof);
        }

        // 2. Multi-record ClientHello with mismatched SNI is rejected with tls_sni_mismatch.
        let bad_ch = build_test_client_hello(Some("evil.example.org"));
        let bad_hs = &bad_ch[5..];
        let bad_split = bad_hs.len() / 3;
        let mut bad_wire = wrap_record(&bad_hs[..bad_split]);
        bad_wire.extend_from_slice(&wrap_record(&bad_hs[bad_split..]));
        {
            let c = TcpStream::connect(addr).expect("connect bad");
            let cw = c.try_clone().expect("clone");
            let (mut crd, mut cwr) =
                crate::secure_channel::client_handshake(c, cw, &secret, ChannelPurpose::Egress)
                    .expect("hs");
            cwr.write_all(
                format!("CONNECT {domain}:443 HTTP/1.1\r\nHost: {domain}:443\r\nX-GShell-Binary: /usr/bin/curl\r\n\r\n")
                    .as_bytes(),
            )
            .expect("write connect");
            cwr.flush().expect("flush");
            let head = read_http_head(&mut crd);
            assert!(head.starts_with("HTTP/1.1 200"), "got {head}");
            cwr.write_all(&bad_wire).expect("write multi-rec bad");
            cwr.flush().expect("flush multi-rec bad");
            let mut eof = [0u8; 8];
            assert_eq!(crd.read(&mut eof).unwrap_or(0), 0);
        }

        for _ in 0..40 {
            if proxy.audit_events().len() >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let events = proxy.audit_events();
        assert_eq!(events.len(), 2, "events: {events:?}");
        assert_eq!(events[0].sni.as_deref(), Some(domain));
        assert!(
            events[0].reason != "tls_sni_mismatch"
                && !events[0].reason.starts_with("tls_sni_read_failed"),
            "valid multi-record SNI must pass Step 6: {:?}",
            events[0]
        );
        assert_eq!(events[1].reason, "tls_sni_mismatch");
        assert_eq!(events[1].sni.as_deref(), Some("evil.example.org"));

        clear_test_dns_override(domain);
        proxy.shutdown();
    }

    #[test]
    fn test_upstream_proxy_config_debug_redacts_token() {
        let up = UpstreamProxyConfig {
            addr: "127.0.0.1:9999".to_string(),
            bearer_token: "super-secret-bearer-token".to_string(),
            send_binary_header: true,
        };
        let dbg = format!("{up:?}");
        assert!(dbg.contains("<redacted>"), "got {dbg}");
        assert!(!dbg.contains("super-secret-bearer-token"), "leaked: {dbg}");
    }

    #[test]
    fn test_sanitize_binary_header_rejects_control_chars_and_oversized() {
        assert_eq!(
            sanitize_binary_header("/usr/bin/curl"),
            Some("/usr/bin/curl")
        );
        assert_eq!(sanitize_binary_header(""), None);
        assert_eq!(sanitize_binary_header("/usr/bin/curl\r\nX-Evil: 1"), None);
        assert_eq!(sanitize_binary_header("/usr/bin/curl\n"), None);
        assert_eq!(sanitize_binary_header("/usr/bin/curl\0"), None);
        assert_eq!(sanitize_binary_header(&"a".repeat(513)), None);
        assert!(sanitize_binary_header(&"a".repeat(512)).is_some());
    }

    #[test]
    fn test_upstream_proxy_chaining_200_relay_and_rejections() {
        let domain = "chained-target.example.com";
        set_test_dns_override(domain, IpAddr::V4(Ipv4Addr::LOCALHOST));

        let policy_yaml = r#"
version: 1
network_policies:
  chained:
    endpoints:
      - host: chained-target.example.com
        port: 8443
        allow_private: true
    binaries:
      - path: /usr/bin/curl
"#;
        let secret = format!("chain-fixture-{}", "0".repeat(20));
        let bearer = "up-tok-9876543210".to_string();
        let policy = Arc::new(PolicyManifest::from_yaml_str(policy_yaml).expect("parse"));

        let spawn_mock_upstream = |status_line: &'static str| {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
            let addr = listener.local_addr().expect("mock addr");
            let captured = Arc::new(Mutex::new(String::new()));
            let captured_srv = Arc::clone(&captured);
            let join = std::thread::spawn(move || {
                if let Ok((mut s, _)) = listener.accept() {
                    let head = read_http_head(&mut s);
                    if let Ok(mut g) = captured_srv.lock() {
                        *g = head;
                    }
                    let resp = format!("{status_line}\r\nContent-Length: 0\r\n\r\n");
                    let _ = s.write_all(resp.as_bytes());
                    let _ = s.flush();
                    if status_line.contains(" 200 ") {
                        let mut buf = [0u8; 64];
                        if let Ok(n) = s.read(&mut buf) {
                            let _ = s.write_all(&buf[..n]);
                            let _ = s.flush();
                        }
                    }
                }
            });
            (addr, captured, join)
        };

        // 1. HTTP 200: verifies CONNECT, Proxy-Authorization, X-Penguin-Binary, and byte relay.
        let (up_addr, captured, up_join) =
            spawn_mock_upstream("HTTP/1.1 200 Connection Established");
        let cfg = ProxySessionConfig {
            sandbox_id: "sb-chain-200".to_string(),
            policy: Arc::clone(&policy),
            hmac_secret: secret.clone(),
            require_hmac: false,
            flags: FeatureFlags::default(),
            host_gateway_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            upstream_proxy: Some(UpstreamProxyConfig {
                addr: up_addr.to_string(),
                bearer_token: bearer.clone(),
                send_binary_header: true,
            }),
        };
        let proxy = start_tcp_proxy(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            cfg,
            None,
        )
        .expect("start proxy");
        let paddr = proxy.local_tcp_addr().expect("paddr");
        {
            let c = TcpStream::connect(paddr).expect("connect");
            let cw = c.try_clone().expect("clone");
            let (mut crd, mut cwr) =
                crate::secure_channel::client_handshake(c, cw, &secret, ChannelPurpose::Egress)
                    .expect("hs");
            cwr.write_all(
                format!(
                    "CONNECT {domain}:8443 HTTP/1.1\r\nHost: {domain}:8443\r\nX-GShell-Binary: /usr/bin/curl\r\n\r\n"
                )
                .as_bytes(),
            )
            .expect("write connect");
            cwr.flush().expect("flush");
            let head = read_http_head(&mut crd);
            assert!(head.starts_with("HTTP/1.1 200"), "got {head}");
            cwr.write_all(b"hello-chain").expect("write payload");
            cwr.flush().expect("flush payload");
            let mut reply = [0u8; 11];
            crd.read_exact(&mut reply).expect("read relay");
            assert_eq!(&reply, b"hello-chain");
            let _ = cwr.finish();
        }
        up_join.join().expect("up join");
        let got_head = captured.lock().expect("cap").clone();
        assert!(
            got_head.starts_with(&format!("CONNECT {domain}:8443 HTTP/1.1\r\n")),
            "got {got_head}"
        );
        assert!(
            got_head.contains(&format!("Proxy-Authorization: Bearer {bearer}\r\n")),
            "got {got_head}"
        );
        assert!(
            got_head.contains("X-Penguin-Binary: /usr/bin/curl\r\n"),
            "got {got_head}"
        );
        assert!(proxy.audit_events().iter().any(|e| e.allowed));
        proxy.shutdown();

        // 2. HTTP 403 & 407 fail loudly with upstream_proxy_rejected:<code>.
        for (status_line, expected_reason) in [
            ("HTTP/1.1 403 Forbidden", "upstream_proxy_rejected:403"),
            (
                "HTTP/1.1 407 Proxy Authentication Required",
                "upstream_proxy_rejected:407",
            ),
        ] {
            let (up_addr, _cap, up_join) = spawn_mock_upstream(status_line);
            let cfg = ProxySessionConfig {
                sandbox_id: "sb-chain-deny".to_string(),
                policy: Arc::clone(&policy),
                hmac_secret: secret.clone(),
                require_hmac: false,
                flags: FeatureFlags::default(),
                host_gateway_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                upstream_proxy: Some(UpstreamProxyConfig {
                    addr: up_addr.to_string(),
                    bearer_token: bearer.clone(),
                    send_binary_header: false,
                }),
            };
            let proxy = start_tcp_proxy(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                cfg,
                None,
            )
            .expect("start proxy");
            let paddr = proxy.local_tcp_addr().expect("paddr");
            {
                let c = TcpStream::connect(paddr).expect("connect");
                let cw = c.try_clone().expect("clone");
                let (mut crd, mut cwr) =
                    crate::secure_channel::client_handshake(c, cw, &secret, ChannelPurpose::Egress)
                        .expect("hs");
                cwr.write_all(
                    format!(
                        "CONNECT {domain}:8443 HTTP/1.1\r\nHost: {domain}:8443\r\nX-GShell-Binary: /usr/bin/curl\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .expect("write connect");
                cwr.flush().expect("flush");
                let _head = read_http_head(&mut crd);
                let mut eof = [0u8; 16];
                assert_eq!(crd.read(&mut eof).unwrap_or(0), 0);
            }
            up_join.join().expect("up join");
            for _ in 0..40 {
                if !proxy.audit_events().is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            let events = proxy.audit_events();
            assert_eq!(events.len(), 1, "events: {events:?}");
            assert!(!events[0].allowed);
            assert_eq!(events[0].reason, expected_reason);
            proxy.shutdown();
        }

        // 3. Malformed response fails loudly.
        let malformed_listener = TcpListener::bind("127.0.0.1:0").expect("bind malformed");
        let malformed_addr = malformed_listener.local_addr().expect("malformed addr");
        let mal_join = std::thread::spawn(move || {
            if let Ok((mut s, _)) = malformed_listener.accept() {
                let _ = read_http_head(&mut s);
                let _ = s.write_all(b"NOT_HTTP 200 OK\r\n\r\n");
            }
        });
        let mal_err = dial_upstream_proxy(
            &UpstreamProxyConfig {
                addr: malformed_addr.to_string(),
                bearer_token: bearer,
                send_binary_header: true,
            },
            domain,
            8443,
            Some("/usr/bin/curl\r\nX-Injected: 1"),
        )
        .expect_err("must reject malformed");
        assert!(
            mal_err.starts_with("upstream_proxy_malformed_response:"),
            "got {mal_err}"
        );
        mal_join.join().expect("mal join");

        clear_test_dns_override(domain);
    }
}
