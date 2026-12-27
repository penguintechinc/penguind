//! User-space sandbox egress proxy, TLS ClientHello SNI inspector, and
//! version-manager binary path expansion (replacing the movable part of
//! `experiments/gvisor-sandbox`'s `gshelld`).
//!
//! Zero `unsafe` code: HTTP `CONNECT`, DNS-pinned SSRF checking, TLS SNI
//! parsing, and bidirectional relay are all implemented in safe Rust.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, mpsc};
use tokio_util::sync::CancellationToken;

use crate::client::AuditEvent;
use crate::error::AiSandboxError;
use crate::policy::{EffectivePolicy, check_egress, host_matches, new_uuid_v4, now_utc_z};

const CONNECT_HEADER_MAX_BYTES: usize = 8192;
const TLS_PEEK_MAX_BYTES: usize = 4096;

/// Running per-sandbox egress proxy handle.
pub struct SandboxEgressProxy {
    /// Loopback address (`127.0.0.1:<port>`) the sandbox connects to.
    pub listen_addr: SocketAddr,
    cancel: CancellationToken,
}

impl SandboxEgressProxy {
    /// Stops the proxy listener and active tunnels for this sandbox.
    pub fn stop(&self) {
        self.cancel.cancel();
    }
}

/// Starts a loopback HTTP `CONNECT` egress proxy for `sandbox_id`.
///
/// Every outbound connection is:
/// 1. Resolved once via DNS (`tokio::net::lookup_host`).
/// 2. Checked against `policy` using the **exact resolved IP** (`check_egress`),
///    preventing DNS rebinding and private/metadata SSRF.
/// 3. Connected directly to that checked `SocketAddr`.
/// 4. On port 443 (when `policy.gvisor.enforce_tls_sni` is true), inspected for
///    a TLS ClientHello whose SNI matches the `CONNECT` hostname.
/// 5. Recorded as an [`AuditEvent`] sent to `audit_tx`.
pub async fn start_egress_proxy(
    sandbox_id: String,
    policy: Arc<RwLock<EffectivePolicy>>,
    audit_tx: mpsc::UnboundedSender<AuditEvent>,
) -> Result<SandboxEgressProxy, AiSandboxError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let listen_addr = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let loop_cancel = cancel.clone();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = loop_cancel.cancelled() => break,
                res = listener.accept() => {
                    if let Ok((stream, _peer)) = res {
                        let sbx = sandbox_id.clone();
                        let pol = Arc::clone(&policy);
                        let tx = audit_tx.clone();
                        tokio::spawn(async move {
                            let _ = handle_connect_client(stream, &sbx, pol, tx).await;
                        });
                    }
                }
            }
        }
    });

    Ok(SandboxEgressProxy {
        listen_addr,
        cancel,
    })
}

async fn handle_connect_client(
    mut client: TcpStream,
    sandbox_id: &str,
    policy_lock: Arc<RwLock<EffectivePolicy>>,
    audit_tx: mpsc::UnboundedSender<AuditEvent>,
) -> Result<(), AiSandboxError> {
    let mut buf = vec![0u8; CONNECT_HEADER_MAX_BYTES];
    let mut total = 0usize;
    let header_end;
    loop {
        if total >= buf.len() {
            let _ = write_http_error(&mut client, 400, "header_too_large").await;
            return Ok(());
        }
        let n = client.read(&mut buf[total..]).await?;
        if n == 0 {
            return Ok(());
        }
        total += n;
        if let Some(pos) = find_header_end(&buf[..total]) {
            header_end = pos;
            break;
        }
    }

    let (host, port) = match parse_http_connect(&buf[..header_end]) {
        Some(parsed) => parsed,
        None => {
            let _ = write_http_error(&mut client, 400, "invalid_connect_request").await;
            return Ok(());
        }
    };

    let policy = policy_lock.read().await.clone();
    let has_matching_rule = policy
        .network
        .endpoints
        .iter()
        .any(|r| r.port == port && host_matches(&r.host, &host));
    if !has_matching_rule {
        emit_audit(
            &audit_tx,
            sandbox_id,
            Some(&host),
            port,
            false,
            Some("no_matching_endpoint_rule"),
            None,
        );
        let _ = write_http_error(&mut client, 403, "no_matching_endpoint_rule").await;
        return Ok(());
    }

    let mut addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(iter) => iter.collect(),
        Err(_) => {
            emit_audit(
                &audit_tx,
                sandbox_id,
                Some(&host),
                port,
                false,
                Some("dns_resolution_failed"),
                None,
            );
            let _ = write_http_error(&mut client, 502, "dns_resolution_failed").await;
            return Ok(());
        }
    };
    // Prefer IPv4 first, matching gshell's multi-IP connect order.
    addrs.sort_by_key(|a| !a.is_ipv4());

    let Some(chosen) = addrs.first().copied() else {
        emit_audit(
            &audit_tx,
            sandbox_id,
            Some(&host),
            port,
            false,
            Some("no_resolved_addresses"),
            None,
        );
        let _ = write_http_error(&mut client, 502, "no_resolved_addresses").await;
        return Ok(());
    };

    let decision = check_egress(&policy, &host, port, chosen.ip(), None);
    if !decision.allowed {
        emit_audit(
            &audit_tx,
            sandbox_id,
            Some(&host),
            port,
            false,
            Some(&decision.reason),
            decision.matched_rule.as_deref(),
        );
        let _ = write_http_error(&mut client, 403, &decision.reason).await;
        return Ok(());
    }

    let mut upstream = match TcpStream::connect(chosen).await {
        Ok(s) => s,
        Err(_) => {
            emit_audit(
                &audit_tx,
                sandbox_id,
                Some(&host),
                port,
                false,
                Some("upstream_connect_failed"),
                decision.matched_rule.as_deref(),
            );
            let _ = write_http_error(&mut client, 502, "upstream_connect_failed").await;
            return Ok(());
        }
    };

    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;

    // Flush any pipelined bytes sent after the CONNECT headers.
    let leftover = &buf[header_end..total];
    if port == 443 && policy.gvisor.enforce_tls_sni {
        let mut hello = Vec::with_capacity(TLS_PEEK_MAX_BYTES);
        hello.extend_from_slice(leftover);
        if hello.len() < 5 {
            let mut tmp = [0u8; TLS_PEEK_MAX_BYTES];
            let n = client.read(&mut tmp).await?;
            if n == 0 {
                return Ok(());
            }
            hello.extend_from_slice(&tmp[..n]);
        }
        let sni = parse_tls_client_hello_sni(&hello);
        let sni_ok = sni.as_deref().is_some_and(|s| host_matches(&host, s));
        if !sni_ok {
            emit_audit(
                &audit_tx,
                sandbox_id,
                Some(&host),
                port,
                false,
                Some("tls_sni_mismatch"),
                decision.matched_rule.as_deref(),
            );
            return Ok(());
        }
        upstream.write_all(&hello).await?;
    } else if !leftover.is_empty() {
        upstream.write_all(leftover).await?;
    }

    emit_audit(
        &audit_tx,
        sandbox_id,
        Some(&host),
        port,
        true,
        Some("allowed"),
        decision.matched_rule.as_deref(),
    );

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

fn emit_audit(
    tx: &mpsc::UnboundedSender<AuditEvent>,
    sandbox_id: &str,
    host: Option<&str>,
    port: u16,
    allowed: bool,
    reason: Option<&str>,
    matched_rule: Option<&str>,
) {
    let _ = tx.send(AuditEvent {
        event_id: new_uuid_v4(),
        occurred_at: now_utc_z(),
        sandbox_id: sandbox_id.to_string(),
        host: host.map(ToOwned::to_owned),
        port,
        allowed,
        reason: reason.map(ToOwned::to_owned),
        binary_path: None,
        matched_rule: matched_rule.map(ToOwned::to_owned),
    });
}

async fn write_http_error(stream: &mut TcpStream, code: u16, reason: &str) -> std::io::Result<()> {
    let msg = format!(
        "HTTP/1.1 {code} Forbidden\r\nX-GShell-Reason: {reason}\r\nConnection: close\r\n\r\n"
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

/// Extracts the Server Name Indication (SNI) hostname from a TLS ClientHello
/// record, or returns `None` if the bytes are not a valid ClientHello with SNI.
pub fn parse_tls_client_hello_sni(data: &[u8]) -> Option<String> {
    // TLS record header: type=0x16 (Handshake), version(2), len(2)
    if data.len() < 9 || data[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let record = data.get(5..5 + rec_len)?;
    // Handshake header: type=0x01 (ClientHello), len(3)
    if record.len() < 4 || record[0] != 0x01 {
        return None;
    }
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

/// Expands version-manager (`rustup`, `nvm`, `pyenv`) binary paths under
/// read-only mounts for endpoints that already allow the launcher binary,
/// and refuses any trusted tool folder that is covered by a `read_write` mount.
///
/// Per `2026-12-24-ai-sandbox-design.md` ("Host tools and version managers").
pub fn expand_version_manager_binaries(
    policy: &mut EffectivePolicy,
    home_dir: &Path,
) -> Result<(), AiSandboxError> {
    let tool_roots = [
        home_dir.join(".rustup").join("toolchains"),
        home_dir.join(".cargo").join("bin"),
        home_dir.join(".nvm").join("versions").join("node"),
        home_dir.join(".pyenv").join("versions"),
    ];

    for rw in &policy.filesystem.read_write {
        let rw_path = expand_home(rw, home_dir);
        for root in &tool_roots {
            if root.starts_with(&rw_path) || rw_path.starts_with(root) {
                return Err(AiSandboxError::Policy(format!(
                    "trusted tool folder '{}' cannot be mounted read-write",
                    root.display()
                )));
            }
        }
    }

    let cargo_launcher = home_dir
        .join(".cargo")
        .join("bin")
        .to_string_lossy()
        .to_string();
    for rule in &mut policy.network.endpoints {
        if rule.binaries.is_empty() {
            continue;
        }
        let mut extra = BTreeSet::new();
        for bin in &rule.binaries {
            if bin.starts_with(&cargo_launcher)
                && let Some(name) = Path::new(bin).file_name().and_then(|n| n.to_str())
            {
                let toolchains_dir = home_dir.join(".rustup").join("toolchains");
                if let Ok(entries) = std::fs::read_dir(&toolchains_dir) {
                    for entry in entries.flatten() {
                        let candidate = entry.path().join("bin").join(name);
                        if candidate.is_file() {
                            extra.insert(candidate.to_string_lossy().to_string());
                        }
                    }
                }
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
        assert!(expand_version_manager_binaries(&mut pol, home.path()).is_err());
    }

    #[test]
    fn expands_rustup_toolchain_binaries_when_ro() {
        let home = TempDir::new().unwrap();
        let bin = home.path().join(".rustup/toolchains/stable/bin/cargo");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, b"").unwrap();

        let launcher = home.path().join(".cargo/bin/cargo");
        let mut pol = EffectivePolicy::default();
        pol.network.endpoints.push(EndpointRule {
            host: "crates.io".to_string(),
            port: 443,
            binaries: vec![launcher.to_string_lossy().to_string()],
            allow_private: false,
        });

        expand_version_manager_binaries(&mut pol, home.path()).unwrap();
        assert!(
            pol.network.endpoints[0]
                .binaries
                .contains(&bin.to_string_lossy().to_string())
        );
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
        let (tx, mut rx) = mpsc::unbounded_channel();
        let proxy = start_egress_proxy("sbx-test".to_string(), lock, tx)
            .await
            .unwrap();

        // 1. Denied host gets 403 + X-GShell-Reason.
        let mut c1 = TcpStream::connect(proxy.listen_addr).await.unwrap();
        c1.write_all(b"CONNECT evil.example.com:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut resp1 = vec![0u8; 256];
        let n1 = c1.read(&mut resp1).await.unwrap();
        assert!(String::from_utf8_lossy(&resp1[..n1]).contains("403"));
        let ev1 = rx.recv().await.unwrap();
        assert!(!ev1.allowed);

        // 2. Allowed loopback endpoint relays bytes.
        let mut c2 = TcpStream::connect(proxy.listen_addr).await.unwrap();
        let req2 = format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n", up_addr.port());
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
}
