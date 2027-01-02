//! Pure-std HTTP `CONNECT` bridge with `/proc` attribution and HMAC-SHA256 signing.
//!
//! Listens on loopback inside the sandbox, identifies the calling binary via
//! `proc_ident`, signs request metadata, and relays traffic to the host proxy.

use crate::proc_ident;
use crate::secure_channel;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const MAX_HEADER_BYTES: usize = 64 * 1024;
const UDS_CONNECT_RETRY_TIMEOUT: Duration = Duration::from_millis(2500);
const UDS_CONNECT_RETRY_STEP: Duration = Duration::from_millis(50);

/// Connects to an upstream Unix domain socket, retrying transient bind/restart
/// errors (`NotFound`, `ConnectionRefused`) for up to ~2.5s.
fn connect_uds_with_retry(path: &Path) -> io::Result<UnixStream> {
    connect_uds_with_retry_for(path, UDS_CONNECT_RETRY_TIMEOUT, UDS_CONNECT_RETRY_STEP)
}

/// Connects to a Unix domain socket, retrying `NotFound` and `ConnectionRefused`
/// every `step` until `max_wait` elapses; fails immediately on other errors.
fn connect_uds_with_retry_for(
    path: &Path,
    max_wait: Duration,
    step: Duration,
) -> io::Result<UnixStream> {
    let deadline = Instant::now() + max_wait;
    loop {
        match UnixStream::connect(path) {
            Ok(stream) => return Ok(stream),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                let now = Instant::now();
                if now >= deadline {
                    return Err(err);
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(step.min(remaining));
            }
            Err(err) => return Err(err),
        }
    }
}

/// Upstream proxy transport dialed by the in-guest bridge.
///
/// Supports either a host-mounted Unix domain socket (`runsc` / Linux) or a
/// loopback/gateway TCP socket (`sentrydarwin` / macOS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamTarget {
    /// Unix domain socket path inside the sandbox or bridged directory.
    Uds(PathBuf),
    /// Host:port TCP endpoint for the host egress proxy.
    Tcp(String),
}

/// Configuration for the local in-guest HTTP `CONNECT` attribution bridge.
///
/// Holds the listen address, upstream proxy endpoint, sandbox identifier, and
/// shared HMAC-SHA256 signing secret.
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    /// Local loopback `ip:port` to bind (`127.0.0.1:<port>`).
    pub listen_addr: String,
    /// Upstream host proxy transport (`UnixStream` or `TcpStream`).
    pub upstream: UpstreamTarget,
    /// Sandbox identifier injected into `X-GShell-Sandbox`.
    pub sandbox_id: String,
    /// Shared secret read from `GSHELL_HMAC_SECRET`.
    pub hmac_secret: String,
    /// Emit non-fatal bridge errors and proxy rejection lines to stderr.
    pub debug: bool,
}

/// Configuration for the local in-guest MCP loopback bridge.
#[derive(Debug, Clone)]
pub struct McpLocalBridgeConfig {
    /// Local loopback `ip:port` to bind (`127.0.0.1:0`).
    pub listen_addr: String,
    /// Upstream host MCP bridge endpoint (`UnixStream` or `TcpStream`).
    pub upstream: UpstreamTarget,
    /// Shared secret read from `GSHELL_HMAC_SECRET`.
    pub hmac_secret: String,
    /// `GSHELL_ENC_V1` domain purpose (`PURPOSE_MCP` or `PURPOSE_MCP_GATEWAY`).
    pub purpose: u8,
    /// Emit non-fatal MCP bridge errors to stderr when `true`.
    pub debug: bool,
}

/// Configuration for a policy-scoped in-guest loopback port forwarder.
///
/// Binds `listen_addr` inside the sandbox and tunnels raw TCP connections through
/// the encrypted host egress proxy as HMAC-signed `CONNECT host.gshell.internal:<target_port>`
/// requests with `/proc` binary attribution.
#[derive(Debug, Clone)]
pub struct LocalPortForwardConfig {
    /// Local loopback `ip:port` to bind inside the sandbox (e.g. `127.0.0.1:62625`).
    pub listen_addr: String,
    /// Target host loopback port forwarded to `host.gshell.internal:<target_port>`.
    pub target_port: u16,
    /// Upstream host proxy transport (`UnixStream` or `TcpStream`).
    pub upstream: UpstreamTarget,
    /// Sandbox identifier injected into `X-GShell-Sandbox`.
    pub sandbox_id: String,
    /// Shared secret read from `GSHELL_HMAC_SECRET`.
    pub hmac_secret: String,
    /// Emit non-fatal forwarder errors and proxy rejection lines to stderr.
    pub debug: bool,
}

/// Handle to a background local `CONNECT` bridge listener thread.
///
/// Returned by [`spawn_bridge`] after the TCP socket is bound and ready to
/// accept connections.
pub struct BridgeHandle {
    local_addr: SocketAddr,
    _accept_thread: thread::JoinHandle<()>,
}

impl BridgeHandle {
    /// Returns the actual bound loopback socket address of the bridge.
    ///
    /// Useful when binding port `0` in tests or inspecting the listening port.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

/// Computes the FIPS 180-4 SHA-256 digest of `data`.
///
/// Pure safe Rust implementation keeping `gshell-guest` free of external
/// crate dependencies.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut offset = 0usize;
    while data.len() - offset >= 64 {
        let mut block = [0u8; 64];
        block.copy_from_slice(&data[offset..offset + 64]);
        sha256_compress(&mut state, &block);
        offset += 64;
    }

    let rem = &data[offset..];
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_blocks = if rem.len() + 1 + 8 <= 64 { 1 } else { 2 };
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let len_pos = total_blocks * 64 - 8;
    pad[len_pos..len_pos + 8].copy_from_slice(&bit_len.to_be_bytes());
    for b in 0..total_blocks {
        let mut block = [0u8; 64];
        block.copy_from_slice(&pad[b * 64..(b + 1) * 64]);
        sha256_compress(&mut state, &block);
    }

    let mut out = [0u8; 32];
    for (i, w) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

/// Applies one 64-round FIPS 180-4 compression pass to `state`.
///
/// Mutates `state` in place for a single 64-byte padded message block.
fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, word) in w.iter_mut().take(16).enumerate() {
        *word = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Computes the RFC 2104 HMAC-SHA256 authentication tag for `message`.
///
/// Keys longer than the 64-byte SHA-256 block size are hashed first per spec.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + message.len());
    for b in k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    for (i, b) in k_block.iter().enumerate() {
        outer[i] = b ^ 0x5c;
    }
    outer[64..96].copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// Computes the lowercase hexadecimal RFC 2104 HMAC-SHA256 tag.
///
/// Used to populate the `X-GShell-Signature` header sent to `gshelld`.
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    let digest = hmac_sha256(key, message);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Validates bridge configuration and binds the loopback listener socket.
///
/// Fails loudly if `sandbox_id` or `hmac_secret` is empty or binding fails.
fn bind_bridge_listener(config: &BridgeConfig) -> Result<TcpListener, String> {
    if config.sandbox_id.trim().is_empty() {
        return Err("sandbox_id must not be empty".to_string());
    }
    if config.hmac_secret.is_empty() {
        return Err("GSHELL_HMAC_SECRET must not be empty".to_string());
    }
    let listener = TcpListener::bind(&config.listen_addr)
        .map_err(|e| format!("failed to bind bridge on {}: {e}", config.listen_addr))?;
    Ok(listener)
}

/// Binds the bridge synchronously and runs the accept loop in a background thread.
///
/// Guarantees the listening socket is ready before the caller spawns the child
/// sandbox process.
pub fn spawn_bridge(config: BridgeConfig) -> Result<BridgeHandle, String> {
    let listener = bind_bridge_listener(&config)?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read bridge local_addr: {e}"))?;
    let shared = Arc::new(config);
    let accept_thread = thread::spawn(move || accept_loop(listener, shared));
    Ok(BridgeHandle {
        local_addr,
        _accept_thread: accept_thread,
    })
}

/// Binds the bridge and serves `CONNECT` requests on the current thread forever.
///
/// Used by `gshell-guest --bridge-only` when running as a dedicated sidecar.
pub fn run_bridge(config: BridgeConfig) -> Result<(), String> {
    let listener = bind_bridge_listener(&config)?;
    accept_loop(listener, Arc::new(config));
    Ok(())
}

/// Binds the MCP loopback bridge and relays raw stdio-framed streams over `GSHELL_ENC_V1`.
///
/// Uses `secure_channel::PURPOSE_MCP` so traffic cannot be replayed against the egress proxy.
pub fn spawn_mcp_bridge(config: McpLocalBridgeConfig) -> Result<BridgeHandle, String> {
    if config.hmac_secret.is_empty() {
        return Err("GSHELL_HMAC_SECRET must not be empty".to_string());
    }
    let listener = TcpListener::bind(&config.listen_addr)
        .map_err(|e| format!("failed to bind MCP bridge on {}: {e}", config.listen_addr))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read MCP bridge local_addr: {e}"))?;
    let shared = Arc::new(config);
    let accept_thread = thread::spawn(move || mcp_accept_loop(listener, shared));
    Ok(BridgeHandle {
        local_addr,
        _accept_thread: accept_thread,
    })
}

/// Binds a policy-scoped loopback port forwarder and relays raw TCP via signed `CONNECT`.
///
/// Every accepted connection undergoes `/proc` binary attribution, `GSHELL_ENC_V1`
/// encryption, HMAC-SHA256 signing, and host egress policy enforcement.
pub fn spawn_local_port_forward(config: LocalPortForwardConfig) -> Result<BridgeHandle, String> {
    if config.sandbox_id.trim().is_empty() {
        return Err("GSHELL_SANDBOX_ID must not be empty".to_string());
    }
    if config.hmac_secret.is_empty() {
        return Err("GSHELL_HMAC_SECRET must not be empty".to_string());
    }
    if config.target_port == 0 {
        return Err("local forward target_port must be non-zero".to_string());
    }
    let listener = TcpListener::bind(&config.listen_addr).map_err(|e| {
        format!(
            "failed to bind local forward on {}: {e}",
            config.listen_addr
        )
    })?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read local forward local_addr: {e}"))?;
    let shared = Arc::new(config);
    let accept_thread = thread::spawn(move || local_forward_accept_loop(listener, shared));
    Ok(BridgeHandle {
        local_addr,
        _accept_thread: accept_thread,
    })
}

/// Handle to a background local Unix-domain-socket bridge listener thread.
///
/// Used inside the guest sandbox to present a `0600` Unix socket (for example
/// `<bot_root>/sock/orca.sock`) backed by an encrypted `GSHELL_ENC_V1` upstream.
pub struct UdsBridgeHandle {
    uds_path: PathBuf,
    stop: Arc<std::sync::atomic::AtomicBool>,
    accept_thread: Option<thread::JoinHandle<()>>,
}

impl Drop for UdsBridgeHandle {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = UnixStream::connect(&self.uds_path);
        if let Some(t) = self.accept_thread.take() {
            let _ = t.join();
        }
        let _ = std::fs::remove_file(&self.uds_path);
    }
}

/// Binds a `0600` Unix domain socket inside a `0700` directory and relays each
/// connection bidirectionally over `GSHELL_ENC_V1` with the given `purpose`.
pub fn spawn_uds_bridge(
    listen_uds: PathBuf,
    upstream: UpstreamTarget,
    hmac_secret: String,
    purpose: u8,
    debug: bool,
) -> Result<UdsBridgeHandle, String> {
    use std::os::unix::fs::PermissionsExt;

    if hmac_secret.is_empty() {
        return Err("GSHELL_HMAC_SECRET must not be empty".to_string());
    }
    let parent = listen_uds
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            format!(
                "listen UDS {} missing parent directory",
                listen_uds.display()
            )
        })?;
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("failed chmod 0700 {}: {e}", parent.display()))?;
    let _ = std::fs::remove_file(&listen_uds);
    let listener = UnixListener::bind(&listen_uds)
        .map_err(|e| format!("failed binding {}: {e}", listen_uds.display()))?;
    std::fs::set_permissions(&listen_uds, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("failed chmod 0600 {}: {e}", listen_uds.display()))?;

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_t = Arc::clone(&stop);
    let listen_clone = listen_uds.clone();
    let accept_thread = thread::spawn(move || {
        for conn in listener.incoming() {
            if stop_t.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            match conn {
                Ok(client) => {
                    let up = upstream.clone();
                    let secret = hmac_secret.clone();
                    let listen_path = listen_clone.clone();
                    thread::spawn(move || {
                        if let Err(err) = handle_uds_bridge_client(client, &up, &secret, purpose)
                            && debug
                        {
                            eprintln!(
                                "gshell-guest uds bridge {} error: {err}",
                                listen_path.display()
                            );
                        }
                    });
                }
                Err(err) => {
                    if debug {
                        eprintln!("gshell-guest uds bridge accept error: {err}");
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    });

    Ok(UdsBridgeHandle {
        uds_path: listen_uds,
        stop,
        accept_thread: Some(accept_thread),
    })
}

fn handle_uds_bridge_client(
    mut client: UnixStream,
    upstream: &UpstreamTarget,
    hmac_secret: &str,
    purpose: u8,
) -> Result<(), String> {
    match upstream {
        UpstreamTarget::Uds(path) => {
            let up = connect_uds_with_retry(path)
                .map_err(|e| format!("upstream UDS {} failed: {e}", path.display()))?;
            let up_wr = up
                .try_clone()
                .map_err(|e| format!("clone upstream uds failed: {e}"))?;
            let (mut up_rd, mut up_wr) =
                secure_channel::client_handshake(up, up_wr, hmac_secret, purpose).map_err(|e| {
                    format!("upstream UDS {} handshake failed: {e}", path.display())
                })?;
            let mut client_rd = client
                .try_clone()
                .map_err(|e| format!("clone client uds failed: {e}"))?;
            let c2u = thread::spawn(move || {
                let res = io::copy(&mut client_rd, &mut up_wr);
                let _ = up_wr.finish();
                let _ = up_wr.inner_mut().shutdown(Shutdown::Write);
                res
            });
            let u2c = io::copy(&mut up_rd, &mut client);
            let _ = client.shutdown(Shutdown::Write);
            let c2u_res = c2u
                .join()
                .map_err(|_| "uds bridge c2u thread panicked".to_string())?;
            if let Err(e) = u2c
                && !(c2u_res.is_ok() && is_benign_close_error(&e))
            {
                return Err(format!("upstream->client UDS relay error: {e}"));
            }
            if let Err(e) = c2u_res
                && !(is_benign_close_error(&e))
            {
                return Err(format!("client->upstream UDS relay error: {e}"));
            }
            Ok(())
        }
        UpstreamTarget::Tcp(addr) => {
            let up =
                TcpStream::connect(addr).map_err(|e| format!("upstream TCP {addr} failed: {e}"))?;
            let _ = up.set_nodelay(true);
            let up_wr = up
                .try_clone()
                .map_err(|e| format!("clone upstream tcp failed: {e}"))?;
            let (mut up_rd, mut up_wr) =
                secure_channel::client_handshake(up, up_wr, hmac_secret, purpose)
                    .map_err(|e| format!("upstream TCP {addr} handshake failed: {e}"))?;
            let mut client_rd = client
                .try_clone()
                .map_err(|e| format!("clone client uds failed: {e}"))?;
            let c2u = thread::spawn(move || {
                let res = io::copy(&mut client_rd, &mut up_wr);
                let _ = up_wr.finish();
                let _ = up_wr.inner_mut().shutdown(Shutdown::Write);
                res
            });
            let u2c = io::copy(&mut up_rd, &mut client);
            let _ = client.shutdown(Shutdown::Write);
            let c2u_res = c2u
                .join()
                .map_err(|_| "uds bridge c2u thread panicked".to_string())?;
            if let Err(e) = u2c
                && !(c2u_res.is_ok() && is_benign_close_error(&e))
            {
                return Err(format!("upstream TCP->client UDS relay error: {e}"));
            }
            if let Err(e) = c2u_res
                && !is_benign_close_error(&e)
            {
                return Err(format!("client UDS->upstream TCP relay error: {e}"));
            }
            Ok(())
        }
    }
}

/// Accepts local loopback connections and spawns one thread per forwarded TCP tunnel.
fn local_forward_accept_loop(listener: TcpListener, config: Arc<LocalPortForwardConfig>) {
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let cfg = Arc::clone(&config);
                thread::spawn(move || {
                    if let Err(err) = handle_local_forward_client(stream, &cfg)
                        && cfg.debug
                    {
                        eprintln!("gshell-guest local forward error: {err}");
                    }
                });
            }
            Err(err) => {
                if config.debug {
                    eprintln!("gshell-guest local forward accept error: {err}");
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// Tunnels a raw loopback TCP client through an authenticated host egress `CONNECT` stream.
fn handle_local_forward_client(
    mut client: TcpStream,
    config: &LocalPortForwardConfig,
) -> Result<(), String> {
    let _ = client.set_nodelay(true);
    let peer = client
        .peer_addr()
        .map_err(|e| format!("failed reading local forward peer_addr: {e}"))?;
    let exe_path = proc_ident::identify_peer_binary(peer)
        .map_err(|err| format!("binary attribution failed for {peer}: {err}"))?;
    let target = format!("host.gshell.internal:{}", config.target_port);
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let sig_payload = format!(
        "{}\n{}\n{}\n{}",
        config.sandbox_id, target, exe_path, timestamp
    );
    let signature = hmac_sha256_hex(config.hmac_secret.as_bytes(), sig_payload.as_bytes());
    let outbound = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nX-GShell-Sandbox: {}\r\nX-GShell-Binary: {exe_path}\r\nX-GShell-Timestamp: {timestamp}\r\nX-GShell-Signature: {signature}\r\n\r\n",
        config.sandbox_id
    );

    match &config.upstream {
        UpstreamTarget::Uds(path) => {
            let upstream = connect_uds_with_retry(path)
                .map_err(|e| format!("upstream UDS {} failed: {e}", path.display()))?;
            let up_writer = upstream
                .try_clone()
                .map_err(|e| format!("clone upstream uds failed: {e}"))?;
            let (mut up_rd, mut up_wr) = secure_channel::client_handshake(
                upstream,
                up_writer,
                &config.hmac_secret,
                secure_channel::PURPOSE_EGRESS,
            )
            .map_err(|e| {
                format!(
                    "upstream UDS {} secure handshake failed: {e}",
                    path.display()
                )
            })?;
            up_wr
                .write_all(outbound.as_bytes())
                .and_then(|_| up_wr.flush())
                .map_err(|e| format!("failed writing CONNECT head to upstream UDS: {e}"))?;
            let (resp_head, resp_trailing) = read_upstream_http_head(&mut up_rd)
                .map_err(|e| format!("failed reading CONNECT response from upstream UDS: {e}"))?;
            let (status_code, status_line, reason) = parse_http_response_meta(&resp_head);
            if status_code != 200 {
                if config.debug {
                    eprintln!(
                        "gshell-guest: local forward rejected CONNECT {target} ({status_line}, reason={}, binary={exe_path})",
                        reason.as_deref().unwrap_or("unknown")
                    );
                }
                let _ = client.shutdown(Shutdown::Both);
                let _ = up_wr.finish();
                let _ = up_wr.inner_mut().shutdown(Shutdown::Write);
                return Ok(());
            }
            if !resp_trailing.is_empty() {
                client
                    .write_all(&resp_trailing)
                    .and_then(|_| client.flush())
                    .map_err(|e| format!("failed writing trailing bytes to client: {e}"))?;
            }
            relay_uds_bidirectional(client, up_rd, up_wr)
        }
        UpstreamTarget::Tcp(addr) => {
            let upstream =
                TcpStream::connect(addr).map_err(|e| format!("upstream TCP {addr} failed: {e}"))?;
            let _ = upstream.set_nodelay(true);
            let up_writer = upstream
                .try_clone()
                .map_err(|e| format!("clone upstream tcp failed: {e}"))?;
            let (mut up_rd, mut up_wr) = secure_channel::client_handshake(
                upstream,
                up_writer,
                &config.hmac_secret,
                secure_channel::PURPOSE_EGRESS,
            )
            .map_err(|e| format!("upstream TCP {addr} secure handshake failed: {e}"))?;
            up_wr
                .write_all(outbound.as_bytes())
                .and_then(|_| up_wr.flush())
                .map_err(|e| format!("failed writing CONNECT head to upstream TCP: {e}"))?;
            let (resp_head, resp_trailing) = read_upstream_http_head(&mut up_rd)
                .map_err(|e| format!("failed reading CONNECT response from upstream TCP: {e}"))?;
            let (status_code, status_line, reason) = parse_http_response_meta(&resp_head);
            if status_code != 200 {
                if config.debug {
                    eprintln!(
                        "gshell-guest: local forward rejected CONNECT {target} ({status_line}, reason={}, binary={exe_path})",
                        reason.as_deref().unwrap_or("unknown")
                    );
                }
                let _ = client.shutdown(Shutdown::Both);
                let _ = up_wr.finish();
                let _ = up_wr.inner_mut().shutdown(Shutdown::Write);
                return Ok(());
            }
            if !resp_trailing.is_empty() {
                client
                    .write_all(&resp_trailing)
                    .and_then(|_| client.flush())
                    .map_err(|e| format!("failed writing trailing bytes to client: {e}"))?;
            }
            relay_tcp_bidirectional(client, up_rd, up_wr)
        }
    }
}

/// Accepts local MCP loopback connections and relays each through an encrypted upstream channel.
fn mcp_accept_loop(listener: TcpListener, config: Arc<McpLocalBridgeConfig>) {
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let cfg = Arc::clone(&config);
                thread::spawn(move || {
                    if let Err(err) = handle_mcp_client(stream, &cfg)
                        && cfg.debug
                    {
                        eprintln!("gshell-guest MCP bridge error: {err}");
                    }
                });
            }
            Err(err) => {
                if config.debug {
                    eprintln!("gshell-guest MCP bridge accept error: {err}");
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// Bridges a single loopback MCP client stream to the encrypted host MCP UDS/TCP upstream.
fn handle_mcp_client(client: TcpStream, config: &McpLocalBridgeConfig) -> Result<(), String> {
    let _ = client.set_nodelay(true);
    match &config.upstream {
        UpstreamTarget::Uds(path) => {
            let upstream = connect_uds_with_retry(path)
                .map_err(|e| format!("upstream MCP UDS {} failed: {e}", path.display()))?;
            let up_writer = upstream
                .try_clone()
                .map_err(|e| format!("clone upstream MCP uds failed: {e}"))?;
            let (up_rd, up_wr) = secure_channel::client_handshake(
                upstream,
                up_writer,
                &config.hmac_secret,
                config.purpose,
            )
            .map_err(|e| {
                format!(
                    "upstream MCP UDS {} secure handshake failed: {e}",
                    path.display()
                )
            })?;
            relay_uds_bidirectional(client, up_rd, up_wr)
        }
        UpstreamTarget::Tcp(addr) => {
            let upstream = TcpStream::connect(addr)
                .map_err(|e| format!("upstream MCP TCP {addr} failed: {e}"))?;
            let _ = upstream.set_nodelay(true);
            let up_writer = upstream
                .try_clone()
                .map_err(|e| format!("clone upstream MCP tcp failed: {e}"))?;
            let (up_rd, up_wr) = secure_channel::client_handshake(
                upstream,
                up_writer,
                &config.hmac_secret,
                config.purpose,
            )
            .map_err(|e| format!("upstream MCP TCP {addr} secure handshake failed: {e}"))?;
            relay_tcp_bidirectional(client, up_rd, up_wr)
        }
    }
}

/// Accepts incoming loopback proxy connections and spawns one thread per tunnel.
///
/// Logs accept errors to stderr and continues serving remaining clients.
fn accept_loop(listener: TcpListener, config: Arc<BridgeConfig>) {
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let cfg = Arc::clone(&config);
                thread::spawn(move || {
                    if let Err(err) = handle_client(stream, &cfg)
                        && cfg.debug
                    {
                        eprintln!("gshell-guest bridge connection error: {err}");
                    }
                });
            }
            Err(err) => {
                if config.debug {
                    eprintln!("gshell-guest bridge accept error: {err}");
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// Handles one client HTTP `CONNECT` tunnel request and relays bytes upstream.
///
/// Rejects non-`CONNECT` methods with `405`, attributes the calling binary via
/// `/proc`, signs the request, and forwards traffic to the upstream host proxy.
fn handle_client(mut client: TcpStream, config: &BridgeConfig) -> Result<(), String> {
    let peer = client
        .peer_addr()
        .map_err(|e| format!("failed to read peer_addr: {e}"))?;
    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));

    let (head_bytes, trailing) = match read_http_head(&mut client) {
        Ok(parts) => parts,
        Err(msg) => {
            let _ = write_http_error(&mut client, "400 Bad Request", &msg);
            return Err(msg);
        }
    };
    let _ = client.set_read_timeout(None);

    let head_str = match std::str::from_utf8(&head_bytes) {
        Ok(s) => s,
        Err(_) => {
            let _ = write_http_error(&mut client, "400 Bad Request", "non-UTF8 HTTP headers");
            return Err("non-UTF8 HTTP headers".to_string());
        }
    };
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty() || target.is_empty() || version.is_empty() || parts.next().is_some() {
        let _ = write_http_error(&mut client, "400 Bad Request", "malformed request line");
        return Err(format!("malformed request line: {request_line:?}"));
    }
    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = write_http_error(
            &mut client,
            "405 Method Not Allowed",
            "only CONNECT is supported",
        );
        return Ok(());
    }
    let validated_target = match validate_connect_target(target) {
        Ok(t) => t,
        Err(msg) => {
            let _ = write_http_error(&mut client, "400 Bad Request", &msg);
            return Err(msg);
        }
    };

    let exe_path = match proc_ident::identify_peer_binary(peer) {
        Ok(p) => p,
        Err(err) => {
            let _ = write_http_error(
                &mut client,
                "403 Forbidden",
                &format!("binary attribution failed: {err}"),
            );
            return Err(format!("binary attribution failed for {peer}: {err}"));
        }
    };

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let sig_payload = format!(
        "{}\n{}\n{}\n{}",
        config.sandbox_id, validated_target, exe_path, timestamp
    );
    let signature = hmac_sha256_hex(config.hmac_secret.as_bytes(), sig_payload.as_bytes());

    let mut outbound = String::new();
    outbound.push_str(&format!("CONNECT {validated_target} {version}\r\n"));
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, _)) = line.split_once(':')
            && name.trim().to_ascii_lowercase().starts_with("x-gshell-")
        {
            continue;
        }
        outbound.push_str(line);
        outbound.push_str("\r\n");
    }
    outbound.push_str(&format!("X-GShell-Sandbox: {}\r\n", config.sandbox_id));
    outbound.push_str(&format!("X-GShell-Binary: {exe_path}\r\n"));
    outbound.push_str(&format!("X-GShell-Timestamp: {timestamp}\r\n"));
    outbound.push_str(&format!("X-GShell-Signature: {signature}\r\n"));
    outbound.push_str("\r\n");

    match &config.upstream {
        UpstreamTarget::Uds(path) => {
            let upstream = match connect_uds_with_retry(path) {
                Ok(u) => u,
                Err(err) => {
                    let _ = write_http_error(
                        &mut client,
                        "502 Bad Gateway",
                        &format!("upstream UDS connect failed: {err}"),
                    );
                    return Err(format!("upstream UDS {} failed: {err}", path.display()));
                }
            };
            let up_writer = upstream
                .try_clone()
                .map_err(|e| format!("clone upstream uds failed: {e}"))?;
            let (mut up_rd, mut up_wr) = match secure_channel::client_handshake(
                upstream,
                up_writer,
                &config.hmac_secret,
                secure_channel::PURPOSE_EGRESS,
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    let _ = write_http_error(
                        &mut client,
                        "502 Bad Gateway",
                        &format!("upstream UDS secure handshake failed: {err}"),
                    );
                    return Err(format!(
                        "upstream UDS {} secure handshake failed: {err}",
                        path.display()
                    ));
                }
            };
            up_wr
                .write_all(outbound.as_bytes())
                .and_then(|_| up_wr.write_all(&trailing))
                .and_then(|_| up_wr.flush())
                .map_err(|e| format!("failed writing CONNECT head to upstream UDS: {e}"))?;
            let (resp_head, resp_trailing) = read_upstream_http_head(&mut up_rd)
                .map_err(|e| format!("failed reading CONNECT response from upstream UDS: {e}"))?;
            client
                .write_all(&resp_head)
                .and_then(|_| client.write_all(&resp_trailing))
                .and_then(|_| client.flush())
                .map_err(|e| format!("failed forwarding CONNECT response to client: {e}"))?;
            let (status_code, status_line, reason) = parse_http_response_meta(&resp_head);
            if status_code != 200 {
                if config.debug {
                    eprintln!(
                        "gshell-guest: proxy rejected CONNECT {validated_target} ({status_line}, reason={}, binary={exe_path})",
                        reason.as_deref().unwrap_or("unknown")
                    );
                }
                let _ = client.shutdown(Shutdown::Both);
                let _ = up_wr.finish();
                let _ = up_wr.inner_mut().shutdown(Shutdown::Write);
                return Ok(());
            }
            relay_uds_bidirectional(client, up_rd, up_wr)
        }
        UpstreamTarget::Tcp(addr) => {
            let upstream = match TcpStream::connect(addr) {
                Ok(t) => t,
                Err(err) => {
                    let _ = write_http_error(
                        &mut client,
                        "502 Bad Gateway",
                        &format!("upstream TCP connect failed: {err}"),
                    );
                    return Err(format!("upstream TCP {addr} failed: {err}"));
                }
            };
            let up_writer = upstream
                .try_clone()
                .map_err(|e| format!("clone upstream tcp failed: {e}"))?;
            let (mut up_rd, mut up_wr) = match secure_channel::client_handshake(
                upstream,
                up_writer,
                &config.hmac_secret,
                secure_channel::PURPOSE_EGRESS,
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    let _ = write_http_error(
                        &mut client,
                        "502 Bad Gateway",
                        &format!("upstream TCP secure handshake failed: {err}"),
                    );
                    return Err(format!(
                        "upstream TCP {addr} secure handshake failed: {err}"
                    ));
                }
            };
            up_wr
                .write_all(outbound.as_bytes())
                .and_then(|_| up_wr.write_all(&trailing))
                .and_then(|_| up_wr.flush())
                .map_err(|e| format!("failed writing CONNECT head to upstream TCP: {e}"))?;
            let (resp_head, resp_trailing) = read_upstream_http_head(&mut up_rd)
                .map_err(|e| format!("failed reading CONNECT response from upstream TCP: {e}"))?;
            client
                .write_all(&resp_head)
                .and_then(|_| client.write_all(&resp_trailing))
                .and_then(|_| client.flush())
                .map_err(|e| format!("failed forwarding CONNECT response to client: {e}"))?;
            let (status_code, status_line, reason) = parse_http_response_meta(&resp_head);
            if status_code != 200 {
                if config.debug {
                    eprintln!(
                        "gshell-guest: proxy rejected CONNECT {validated_target} ({status_line}, reason={}, binary={exe_path})",
                        reason.as_deref().unwrap_or("unknown")
                    );
                }
                let _ = client.shutdown(Shutdown::Both);
                let _ = up_wr.finish();
                let _ = up_wr.inner_mut().shutdown(Shutdown::Write);
                return Ok(());
            }
            relay_tcp_bidirectional(client, up_rd, up_wr)
        }
    }
}

/// Reads an HTTP request head up to `\r\n\r\n` and returns `(head, trailing)`.
///
/// Caps header accumulation at `MAX_HEADER_BYTES` to prevent unbounded memory
/// growth on malformed requests.
fn read_http_head(stream: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(pos) = find_header_end(&buf) {
            let head = buf[..pos].to_vec();
            let trailing = buf[pos + 4..].to_vec();
            return Ok((head, trailing));
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err("HTTP request headers exceeded 64 KiB".to_string());
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("failed reading HTTP request: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF before end of HTTP headers".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Finds the byte offset of the `\r\n\r\n` HTTP header terminator in `buf`.
///
/// Returns `None` until the complete header block has been buffered.
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Validates a `CONNECT` authority target (`host:port` or `[ipv6]:port`).
///
/// Rejects control characters, missing ports, and port `0` before signing.
fn validate_connect_target(target: &str) -> Result<String, String> {
    if target.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err("invalid characters in CONNECT target".to_string());
    }
    let (host, port_str) = target
        .rsplit_once(':')
        .ok_or_else(|| format!("CONNECT target missing port: {target}"))?;
    if host.is_empty() {
        return Err(format!("CONNECT target missing host: {target}"));
    }
    if host.starts_with('[') && !host.ends_with(']') {
        return Err(format!("unclosed IPv6 bracket in CONNECT target: {target}"));
    }
    if !host.starts_with('[') && host.contains(':') {
        return Err(format!("unbracketed IPv6 host in CONNECT target: {target}"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in CONNECT target: {target}"))?;
    if port == 0 {
        return Err("CONNECT port must be non-zero".to_string());
    }
    Ok(format!("{host}:{port}"))
}

/// Sends a concise HTTP error response with `Connection: close`.
///
/// Used when rejecting malformed requests, unsupported methods, or failed
/// upstream/attribution lookups.
fn write_http_error(stream: &mut TcpStream, status: &str, body: &str) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

/// Reads an upstream HTTP response head up to `\r\n\r\n` (capped at 16 KiB).
///
/// Returns `(raw_head_including_crlfcrlf, trailing_bytes)` so responses can be
/// inspected for status/reason and forwarded verbatim to the local client.
fn read_upstream_http_head<R: Read>(upstream: &mut R) -> Result<(Vec<u8>, Vec<u8>), String> {
    const MAX_RESP_HEAD_BYTES: usize = 16 * 1024;
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        if let Some(pos) = find_header_end(&buf) {
            let head_end = pos + 4;
            let raw_head = buf[..head_end].to_vec();
            let trailing = buf[head_end..].to_vec();
            return Ok((raw_head, trailing));
        }
        if buf.len() >= MAX_RESP_HEAD_BYTES {
            return Err("upstream HTTP response headers exceeded 16 KiB".to_string());
        }
        let n = upstream
            .read(&mut byte)
            .map_err(|e| format!("failed reading upstream HTTP response: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF before end of upstream HTTP headers".to_string());
        }
        buf.push(byte[0]);
    }
}

/// Parses `(status_code, status_line, x_gshell_reason)` from a raw HTTP response head.
fn parse_http_response_meta(raw_head: &[u8]) -> (u16, String, Option<String>) {
    let text = String::from_utf8_lossy(raw_head);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("").trim().to_string();
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut reason = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("x-gshell-reason")
        {
            let val = v.trim();
            if !val.is_empty() {
                reason = Some(val.to_string());
            }
        }
    }
    (status_code, status_line, reason)
}

/// Returns `true` for expected peer disconnect errors during tunnel teardown.
fn is_benign_close_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof
    )
}

/// Relays bytes bidirectionally between a client `TcpStream` and encrypted TCP upstream.
///
/// Emits an authenticated EOF frame upstream via `SecureWriter::finish` and
/// propagates half-close (`Shutdown::Write`) in each direction.
fn relay_tcp_bidirectional(
    mut client: TcpStream,
    mut upstream_rd: secure_channel::SecureReader<TcpStream>,
    mut upstream_wr: secure_channel::SecureWriter<TcpStream>,
) -> Result<(), String> {
    let mut client_rd = client
        .try_clone()
        .map_err(|e| format!("clone client tcp failed: {e}"))?;
    let c2u = thread::spawn(move || {
        let res = io::copy(&mut client_rd, &mut upstream_wr);
        let _ = upstream_wr.finish();
        let _ = upstream_wr.inner_mut().shutdown(Shutdown::Write);
        res
    });
    let u2c = io::copy(&mut upstream_rd, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    let c2u_res = c2u
        .join()
        .map_err(|_| "client->upstream relay thread panicked".to_string())?;
    let u2c_ok = u2c.is_ok();
    let c2u_ok = c2u_res.is_ok();
    if let Err(e) = u2c
        && !(c2u_ok && is_benign_close_error(&e))
    {
        return Err(format!("upstream->client relay error: {e}"));
    }
    if let Err(e) = c2u_res
        && !(u2c_ok && is_benign_close_error(&e))
    {
        return Err(format!("client->upstream relay error: {e}"));
    }
    Ok(())
}

/// Relays bytes bidirectionally between a client `TcpStream` and encrypted UDS upstream.
///
/// Emits an authenticated EOF frame upstream via `SecureWriter::finish` and
/// propagates half-close (`Shutdown::Write`) in each direction.
fn relay_uds_bidirectional(
    mut client: TcpStream,
    mut upstream_rd: secure_channel::SecureReader<UnixStream>,
    mut upstream_wr: secure_channel::SecureWriter<UnixStream>,
) -> Result<(), String> {
    let mut client_rd = client
        .try_clone()
        .map_err(|e| format!("clone client tcp failed: {e}"))?;
    let c2u = thread::spawn(move || {
        let res = io::copy(&mut client_rd, &mut upstream_wr);
        let _ = upstream_wr.finish();
        let _ = upstream_wr.inner_mut().shutdown(Shutdown::Write);
        res
    });
    let u2c = io::copy(&mut upstream_rd, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    let c2u_res = c2u
        .join()
        .map_err(|_| "client->upstream UDS relay thread panicked".to_string())?;
    let u2c_ok = u2c.is_ok();
    let c2u_ok = c2u_res.is_ok();
    if let Err(e) = u2c
        && !(c2u_ok && is_benign_close_error(&e))
    {
        return Err(format!("upstream UDS->client relay error: {e}"));
    }
    if let Err(e) = c2u_res
        && !(u2c_ok && is_benign_close_error(&e))
    {
        return Err(format!("client->upstream UDS relay error: {e}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn hex_digest(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[test]
    fn test_fips_sha256_and_rfc4231_hmac_vectors() {
        assert_eq!(
            hex_digest(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_digest(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Key longer than 64 bytes (hashed down first)
        let long_key = [0xaa_u8; 131];
        assert_eq!(
            hmac_sha256_hex(
                &long_key,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_bridge_rejects_non_connect_and_signs_tcp_upstream() {
        let upstream = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
        let upstream_addr = upstream.local_addr().expect("upstream addr");
        let secret = "super-secret-hmac-key-0123456789".to_string();
        let expected_secret = secret.clone();

        let bridge = spawn_bridge(BridgeConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            upstream: UpstreamTarget::Tcp(upstream_addr.to_string()),
            sandbox_id: "gs-test123".to_string(),
            hmac_secret: secret,
            debug: false,
        })
        .expect("spawn bridge");
        let bridge_addr = bridge.local_addr();

        // 1. Non-CONNECT must return 405 Method Not Allowed.
        let mut bad_client = TcpStream::connect(bridge_addr).expect("connect");
        bad_client
            .write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .expect("write GET");
        let mut resp = String::new();
        bad_client.read_to_string(&mut resp).expect("read 405");
        assert!(resp.starts_with("HTTP/1.1 405"), "got: {resp}");

        // 2. CONNECT must complete encrypted handshake, sign headers, and relay duplex bytes.
        let srv_secret = expected_secret.clone();
        let up_thread = thread::spawn(move || {
            let (sock, _) = upstream.accept().expect("accept upstream");
            let sock_wr = sock.try_clone().expect("clone sock");
            let (mut s_rd, mut s_wr) = secure_channel::server_handshake(
                sock,
                sock_wr,
                &srv_secret,
                secure_channel::PURPOSE_EGRESS,
            )
            .expect("server handshake");
            let mut buf = [0u8; 4096];
            let n = s_rd.read(&mut buf).expect("read CONNECT");
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            s_wr.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .expect("write 200");
            s_wr.flush().expect("flush 200");
            let mut ping = [0u8; 4];
            s_rd.read_exact(&mut ping).expect("read ping");
            assert_eq!(&ping, b"ping");
            s_wr.write_all(b"pong").expect("write pong");
            s_wr.finish().expect("finish pong");
            req
        });

        let mut client = TcpStream::connect(bridge_addr).expect("connect bridge");
        client
            .write_all(
                b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\nX-GShell-Sandbox: spoofed\r\n\r\n",
            )
            .expect("write CONNECT");

        let mut head_buf = Vec::new();
        let mut byte = [0u8; 1];
        while !head_buf.ends_with(b"\r\n\r\n") {
            client.read_exact(&mut byte).expect("read 200 header byte");
            head_buf.push(byte[0]);
        }
        assert!(String::from_utf8_lossy(&head_buf).starts_with("HTTP/1.1 200"));

        client.write_all(b"ping").expect("write ping");
        let mut pong = [0u8; 4];
        client.read_exact(&mut pong).expect("read pong");
        assert_eq!(&pong, b"pong");
        drop(client);

        let received_req = up_thread.join().expect("join upstream");
        assert!(!received_req.contains("spoofed"));

        let mut sandbox_hdr = String::new();
        let mut binary_hdr = String::new();
        let mut ts_hdr = String::new();
        let mut sig_hdr = String::new();
        for line in received_req.split("\r\n") {
            if let Some((k, v)) = line.split_once(':') {
                match k.trim() {
                    "X-GShell-Sandbox" => sandbox_hdr = v.trim().to_string(),
                    "X-GShell-Binary" => binary_hdr = v.trim().to_string(),
                    "X-GShell-Timestamp" => ts_hdr = v.trim().to_string(),
                    "X-GShell-Signature" => sig_hdr = v.trim().to_string(),
                    _ => {}
                }
            }
        }
        assert_eq!(sandbox_hdr, "gs-test123");
        let expected_bin = proc_ident::normalize_exe_path(
            &std::env::current_exe().expect("exe").to_string_lossy(),
        );
        assert_eq!(binary_hdr, expected_bin);
        let payload = format!("gs-test123\napi.anthropic.com:443\n{binary_hdr}\n{ts_hdr}");
        assert_eq!(
            sig_hdr,
            hmac_sha256_hex(expected_secret.as_bytes(), payload.as_bytes())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_bridge_relays_over_uds_upstream() {
        let sock_path =
            std::env::temp_dir().join(format!("gshell-guest-test-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let uds_listener = UnixListener::bind(&sock_path).expect("bind uds");

        let bridge = spawn_bridge(BridgeConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            upstream: UpstreamTarget::Uds(sock_path.clone()),
            sandbox_id: "gs-uds".to_string(),
            hmac_secret: "uds-secret".to_string(),
            debug: false,
        })
        .expect("spawn uds bridge");

        let up_thread = thread::spawn(move || {
            let (sock, _) = uds_listener.accept().expect("accept uds");
            let sock_wr = sock.try_clone().expect("clone uds");
            let (mut s_rd, mut s_wr) = secure_channel::server_handshake(
                sock,
                sock_wr,
                "uds-secret",
                secure_channel::PURPOSE_EGRESS,
            )
            .expect("uds server handshake");
            let mut buf = [0u8; 2048];
            let n = s_rd.read(&mut buf).expect("read uds req");
            assert!(String::from_utf8_lossy(&buf[..n]).contains("X-GShell-Sandbox: gs-uds"));
            s_wr.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nhello")
                .expect("write uds 200");
            s_wr.finish().expect("finish uds");
        });

        let mut client = TcpStream::connect(bridge.local_addr()).expect("connect");
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .expect("write CONNECT");
        let mut resp = String::new();
        client.read_to_string(&mut resp).expect("read response");
        assert!(resp.contains("HTTP/1.1 200 Connection Established"));
        assert!(resp.ends_with("hello"));

        up_thread.join().expect("join uds thread");
        let _ = std::fs::remove_file(&sock_path);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_bridge_rejects_wrong_upstream_psk() {
        let upstream = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
        let upstream_addr = upstream.local_addr().expect("addr");
        let bridge = spawn_bridge(BridgeConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            upstream: UpstreamTarget::Tcp(upstream_addr.to_string()),
            sandbox_id: "gs-badpsk".to_string(),
            hmac_secret: "client-secret".to_string(),
            debug: false,
        })
        .expect("spawn bridge");

        let srv = thread::spawn(move || {
            let (sock, _) = upstream.accept().expect("accept");
            let sock_wr = sock.try_clone().expect("clone");
            assert!(
                secure_channel::server_handshake(
                    sock,
                    sock_wr,
                    "different-server-secret",
                    secure_channel::PURPOSE_EGRESS,
                )
                .is_err()
            );
        });

        let mut client = TcpStream::connect(bridge.local_addr()).expect("connect");
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .expect("write CONNECT");
        let mut resp = String::new();
        client.read_to_string(&mut resp).expect("read 502");
        assert!(resp.starts_with("HTTP/1.1 502"), "got: {resp}");
        srv.join().expect("join srv");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_bridge_forwards_403_cleanly_without_relay_error() {
        let sock_path =
            std::env::temp_dir().join(format!("gshell-guest-403-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let uds_listener = UnixListener::bind(&sock_path).expect("bind uds");

        let srv = thread::spawn(move || {
            let (sock, _) = uds_listener.accept().expect("accept uds");
            let sock_wr = sock.try_clone().expect("clone uds");
            let (mut s_rd, mut s_wr) = secure_channel::server_handshake(
                sock,
                sock_wr,
                "deny-secret",
                secure_channel::PURPOSE_EGRESS,
            )
            .expect("uds server handshake");
            let mut buf = [0u8; 2048];
            let _ = s_rd.read(&mut buf).expect("read CONNECT");
            let deny = b"HTTP/1.1 403 Forbidden\r\nX-GShell-Reason: binary_not_allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            s_wr.write_all(deny).expect("write 403");
            s_wr.finish().expect("finish 403");
        });

        let bridge = TcpListener::bind("127.0.0.1:0").expect("bind bridge");
        let bridge_addr = bridge.local_addr().expect("bridge addr");
        let cfg = BridgeConfig {
            listen_addr: bridge_addr.to_string(),
            upstream: UpstreamTarget::Uds(sock_path.clone()),
            sandbox_id: "gs-403".to_string(),
            hmac_secret: "deny-secret".to_string(),
            debug: false,
        };
        let handle_thread = thread::spawn(move || {
            let (client_sock, _) = bridge.accept().expect("accept client");
            handle_client(client_sock, &cfg)
        });

        let mut client = TcpStream::connect(bridge_addr).expect("connect");
        client
            .write_all(
                b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n",
            )
            .expect("write CONNECT");
        let mut resp = String::new();
        client.read_to_string(&mut resp).expect("read 403");
        drop(client);

        let res = handle_thread.join().expect("join handle_client");
        assert!(res.is_ok(), "403 must return cleanly: {res:?}");
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "got: {resp}");
        assert!(
            resp.contains("X-GShell-Reason: binary_not_allowed"),
            "got: {resp}"
        );

        srv.join().expect("join srv");
        let _ = std::fs::remove_file(&sock_path);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_mcp_bridge_roundtrip_over_uds() {
        let sock_path =
            std::env::temp_dir().join(format!("gshell-guest-mcp-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let uds_listener = UnixListener::bind(&sock_path).expect("bind mcp uds");

        let bridge = spawn_mcp_bridge(McpLocalBridgeConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            upstream: UpstreamTarget::Uds(sock_path.clone()),
            hmac_secret: "mcp-secret".to_string(),
            purpose: secure_channel::PURPOSE_MCP,
            debug: false,
        })
        .expect("spawn mcp bridge");

        let srv = thread::spawn(move || {
            let (sock, _) = uds_listener.accept().expect("accept mcp uds");
            let sock_wr = sock.try_clone().expect("clone mcp uds");
            let (mut s_rd, mut s_wr) = secure_channel::server_handshake(
                sock,
                sock_wr,
                "mcp-secret",
                secure_channel::PURPOSE_MCP,
            )
            .expect("mcp server handshake");
            let mut buf = [0u8; 256];
            let n = s_rd.read(&mut buf).expect("read req");
            assert_eq!(&buf[..n], b"{\"method\":\"initialize\"}\n");
            s_wr.write_all(b"{\"ok\":true}\n").expect("write resp");
            s_wr.finish().expect("finish resp");
        });

        let mut client = TcpStream::connect(bridge.local_addr()).expect("connect mcp bridge");
        client
            .write_all(b"{\"method\":\"initialize\"}\n")
            .expect("write client req");
        client.flush().expect("flush client req");
        client.shutdown(Shutdown::Write).expect("shutdown write");
        let mut resp = String::new();
        client.read_to_string(&mut resp).expect("read client resp");
        assert_eq!(resp, "{\"ok\":true}\n");
        srv.join().expect("join mcp srv");

        // Wrong PSK must fail handshake cleanly without returning server data.
        let bad_listener = UnixListener::bind(
            std::env::temp_dir().join(format!("gshell-guest-mcp-bad-{}.sock", std::process::id())),
        )
        .expect("bind bad uds");
        let bad_sock =
            std::env::temp_dir().join(format!("gshell-guest-mcp-bad-{}.sock", std::process::id()));
        let bad_bridge = spawn_mcp_bridge(McpLocalBridgeConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            upstream: UpstreamTarget::Uds(bad_sock.clone()),
            hmac_secret: "wrong-mcp-secret".to_string(),
            purpose: secure_channel::PURPOSE_MCP,
            debug: false,
        })
        .expect("spawn bad mcp bridge");
        let bad_srv = thread::spawn(move || {
            let (sock, _) = bad_listener.accept().expect("accept bad uds");
            let sock_wr = sock.try_clone().expect("clone bad uds");
            assert!(
                secure_channel::server_handshake(
                    sock,
                    sock_wr,
                    "right-mcp-secret",
                    secure_channel::PURPOSE_MCP,
                )
                .is_err()
            );
        });
        let mut bad_client = TcpStream::connect(bad_bridge.local_addr()).expect("connect bad");
        let _ = bad_client.write_all(b"hello\n");
        let _ = bad_client.shutdown(Shutdown::Write);
        let mut bad_resp = String::new();
        let _ = bad_client.read_to_string(&mut bad_resp);
        assert!(bad_resp.is_empty(), "got unexpected data: {bad_resp:?}");
        bad_srv.join().expect("join bad srv");

        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_file(&bad_sock);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_local_port_forward_signs_connect_and_relays() {
        let upstream = TcpListener::bind("127.0.0.1:0").expect("bind mock proxy");
        let up_addr = upstream.local_addr().expect("up addr").to_string();
        let fwd = spawn_local_port_forward(LocalPortForwardConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            target_port: 62625,
            upstream: UpstreamTarget::Tcp(up_addr),
            sandbox_id: "sb-fwd-1".to_string(),
            hmac_secret: "fwd-secret".to_string(),
            debug: false,
        })
        .expect("spawn local forward");

        let srv = thread::spawn(move || {
            let (sock, _) = upstream.accept().expect("accept upstream");
            let sock_wr = sock.try_clone().expect("clone upstream");
            let (mut s_rd, mut s_wr) = secure_channel::server_handshake(
                sock,
                sock_wr,
                "fwd-secret",
                secure_channel::PURPOSE_EGRESS,
            )
            .expect("server handshake");
            let mut req_buf = [0u8; 2048];
            let n = s_rd.read(&mut req_buf).expect("read CONNECT");
            let req = String::from_utf8_lossy(&req_buf[..n]);
            assert!(
                req.starts_with("CONNECT host.gshell.internal:62625 HTTP/1.1\r\n"),
                "unexpected CONNECT line: {req:?}"
            );
            assert!(req.contains("X-GShell-Sandbox: sb-fwd-1\r\n"));
            assert!(req.contains("X-GShell-Binary: /"));
            assert!(req.contains("X-GShell-Signature: "));
            s_wr.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .expect("write 200");
            s_wr.flush().expect("flush 200");

            let mut body = [0u8; 128];
            let bn = s_rd.read(&mut body).expect("read tunneled body");
            assert_eq!(&body[..bn], b"GET /v1/models HTTP/1.1\r\n\r\n");
            s_wr.write_all(b"HTTP/1.1 200 OK\r\n\r\n{}")
                .expect("write tunneled resp");
            s_wr.finish().expect("finish");
            let _ = s_wr.inner_mut().shutdown(Shutdown::Write);
            let mut drain = [0u8; 16];
            let _ = s_rd.read(&mut drain);
        });

        let mut client = TcpStream::connect(fwd.local_addr()).expect("connect forward");
        client
            .write_all(b"GET /v1/models HTTP/1.1\r\n\r\n")
            .expect("write req");
        client.flush().expect("flush req");
        client.shutdown(Shutdown::Write).expect("shutdown write");
        let mut resp = String::new();
        client.read_to_string(&mut resp).expect("read resp");
        srv.join().expect("join srv");
        assert_eq!(resp, "HTTP/1.1 200 OK\r\n\r\n{}");
    }

    #[test]
    fn test_connect_uds_with_retry_succeeds_after_delayed_bind() {
        let sock_path =
            std::env::temp_dir().join(format!("gshell-guest-retry-ok-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);

        let bind_path = sock_path.clone();
        let binder = thread::spawn(move || {
            thread::sleep(Duration::from_millis(150));
            let listener = UnixListener::bind(&bind_path).expect("bind delayed uds");
            let (_conn, _) = listener.accept().expect("accept delayed uds");
        });

        let stream = connect_uds_with_retry(&sock_path).expect("retry should succeed after bind");
        drop(stream);
        binder.join().expect("join binder");
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn test_connect_uds_with_retry_times_out_on_missing_socket() {
        let sock_path = std::env::temp_dir().join(format!(
            "gshell-guest-retry-timeout-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock_path);

        let start = Instant::now();
        let err = connect_uds_with_retry_for(
            &sock_path,
            Duration::from_millis(150),
            Duration::from_millis(25),
        )
        .expect_err("missing socket should time out");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(start.elapsed() >= Duration::from_millis(140));
    }

    #[test]
    fn test_connect_uds_with_retry_fails_immediately_on_non_transient_error() {
        let bad_path = Path::new("/dev/null/gshell-guest-non-transient.sock");
        let start = Instant::now();
        let err =
            connect_uds_with_retry_for(bad_path, Duration::from_secs(5), Duration::from_millis(50))
                .expect_err("non-transient error should fail immediately");
        assert!(!matches!(
            err.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
        ));
        assert!(start.elapsed() < Duration::from_millis(500));
    }
}
