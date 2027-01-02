//! Linux `/proc`-based binary attribution for local TCP proxy clients.
//!
//! Maps a peer loopback `SocketAddr` through `/proc/net/tcp{,6}` to its socket
//! inode, scans `/proc/<pid>/fd/*` for `socket:[<inode>]`, and resolves `/proc/<pid>/exe`.

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

/// Identifies the executable path of the local process owning `peer`.
///
/// Queries `/proc/net/tcp` and `/proc/net/tcp6` for the matching socket inode,
/// locates the owning process under `/proc/<pid>/fd`, and strips `" (deleted)"`.
pub fn identify_peer_binary(peer: SocketAddr) -> Result<String, String> {
    let inode = find_socket_inode(peer)?;
    let pid = find_pid_by_socket_inode(Path::new("/proc"), inode)?;
    read_pid_exe(Path::new("/proc"), pid)
}

/// Resolves the kernel socket inode number for a local peer endpoint.
///
/// Reads `/proc/net/tcp` for IPv4 addresses and `/proc/net/tcp6` for IPv6 or
/// dual-stack IPv4-mapped peers.
fn find_socket_inode(peer: SocketAddr) -> Result<u64, String> {
    match peer {
        SocketAddr::V4(v4) => {
            let tcp = fs::read_to_string("/proc/net/tcp")
                .map_err(|e| format!("failed to read /proc/net/tcp: {e}"))?;
            if let Some(inode) = find_socket_inode_in_proc_net(&tcp, SocketAddr::V4(v4), false) {
                return Ok(inode);
            }
            if let Ok(tcp6) = fs::read_to_string("/proc/net/tcp6") {
                let mapped = SocketAddr::V6(std::net::SocketAddrV6::new(
                    v4.ip().to_ipv6_mapped(),
                    v4.port(),
                    0,
                    0,
                ));
                if let Some(inode) = find_socket_inode_in_proc_net(&tcp6, mapped, true) {
                    return Ok(inode);
                }
            }
            Err(format!("no socket inode found in /proc/net/tcp for {peer}"))
        }
        SocketAddr::V6(v6) => {
            let tcp6 = fs::read_to_string("/proc/net/tcp6")
                .map_err(|e| format!("failed to read /proc/net/tcp6: {e}"))?;
            if let Some(inode) = find_socket_inode_in_proc_net(&tcp6, SocketAddr::V6(v6), true) {
                return Ok(inode);
            }
            if let Some(v4_ip) = v6.ip().to_ipv4_mapped()
                && let Ok(tcp) = fs::read_to_string("/proc/net/tcp")
            {
                let v4_addr = SocketAddr::new(IpAddr::V4(v4_ip), v6.port());
                if let Some(inode) = find_socket_inode_in_proc_net(&tcp, v4_addr, false) {
                    return Ok(inode);
                }
            }
            Err(format!(
                "no socket inode found in /proc/net/tcp6 for {peer}"
            ))
        }
    }
}

/// Searches the text of `/proc/net/tcp` or `/proc/net/tcp6` for `peer`'s inode.
///
/// Prefers `ESTABLISHED` (`01`) sockets over other non-listening states and
/// ignores zero inodes belonging to closed kernel sockets.
pub fn find_socket_inode_in_proc_net(content: &str, peer: SocketAddr, is_v6: bool) -> Option<u64> {
    let mut fallback: Option<u64> = None;
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let local = cols[1];
        let state = cols[3];
        if state == "0A" {
            continue;
        }
        let Some(parsed_local) = parse_proc_addr(local, is_v6) else {
            continue;
        };
        if parsed_local != peer {
            continue;
        }
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        if state == "01" {
            return Some(inode);
        }
        if fallback.is_none() {
            fallback = Some(inode);
        }
    }
    fallback
}

/// Parses a `/proc/net/tcp` or `/proc/net/tcp6` `HEXIP:HEXPORT` field.
///
/// Uses host-native word decoding matching Linux `seq_printf("%08X:%04X")`
/// little-endian integer formatting on x86_64/arm64 hosts.
fn parse_proc_addr(field: &str, is_v6: bool) -> Option<SocketAddr> {
    let (ip_hex, port_hex) = field.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_v6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        let ip = Ipv4Addr::from(raw.to_ne_bytes());
        Some(SocketAddr::new(IpAddr::V4(ip), port))
    } else {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let chunk = &ip_hex[i * 8..(i + 1) * 8];
            let word = u32::from_str_radix(chunk, 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
        }
        Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(bytes)), port))
    }
}

/// Scans `<proc_root>/<pid>/fd/*` readlinks for `socket:[<inode>]`.
///
/// Skips transient or permission-restricted process entries rather than failing
/// the whole lookup when unrelated processes exit mid-scan.
fn find_pid_by_socket_inode(proc_root: &Path, inode: u64) -> Result<u32, String> {
    let needle = format!("socket:[{inode}]");
    let entries = fs::read_dir(proc_root)
        .map_err(|e| format!("failed to read {}: {e}", proc_root.display()))?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path())
                && target.to_string_lossy() == needle
            {
                return Ok(pid);
            }
        }
    }
    Err(format!(
        "no process in {} owns socket inode {inode}",
        proc_root.display()
    ))
}

/// Reads `<proc_root>/<pid>/exe` and strips any `" (deleted)"` kernel suffix.
///
/// Fails loudly if the executable symlink cannot be read or resolves empty.
fn read_pid_exe(proc_root: &Path, pid: u32) -> Result<String, String> {
    let exe_path = proc_root.join(pid.to_string()).join("exe");
    let target = fs::read_link(&exe_path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            format!("process {pid} exited before exe attribution")
        } else {
            format!("failed to readlink {}: {e}", exe_path.display())
        }
    })?;
    let raw = target.to_string_lossy().into_owned();
    let cleaned = normalize_exe_path(&raw);
    if cleaned.is_empty() {
        return Err(format!("empty exe path for pid {pid}"));
    }
    Ok(cleaned)
}

/// Strips the `" (deleted)"` suffix appended by Linux when an executable is unlinked.
///
/// Preserves the underlying path string so policy binary allowlists remain stable.
pub fn normalize_exe_path(raw: &str) -> String {
    raw.strip_suffix(" (deleted)").unwrap_or(raw).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn test_synthetic_proc_net_tcp_parsing() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0C38 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 105 1 00000000 100 0 0 10 0
   1: 0100007F:C350 0100007F:0C38 06 00000000:00000000 03:00000578 00000000     0        0 0 3 00000000
   2: 0100007F:C350 0100007F:0C38 01 00000000:00000000 00:00000000 00000000  1000        0 987654 1 00000000 20 4 30 10 -1
";
        let peer: SocketAddr = "127.0.0.1:50000".parse().expect("valid addr");
        let inode = find_socket_inode_in_proc_net(sample, peer, false);
        assert_eq!(inode, Some(987654));

        let listen_only: SocketAddr = "127.0.0.1:3128".parse().expect("valid addr");
        assert_eq!(
            find_socket_inode_in_proc_net(sample, listen_only, false),
            None
        );
    }

    #[test]
    fn test_synthetic_proc_net_tcp6_parsing_and_deleted_suffix() {
        let sample6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:D431 00000000000000000000000001000000:0C38 01 00000000:00000000 00:00000000 00000000  1000        0 445566 1 00000000 20 4 30 10 -1
";
        let peer6: SocketAddr = "[::1]:54321".parse().expect("valid v6 addr");
        assert_eq!(
            find_socket_inode_in_proc_net(sample6, peer6, true),
            Some(445566)
        );
        assert_eq!(
            normalize_exe_path("/usr/bin/python3.13 (deleted)"),
            "/usr/bin/python3.13"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_real_loopback_peer_attribution_linux() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let client = TcpStream::connect(addr).expect("connect loopback");
        let (server_sock, peer_addr) = listener.accept().expect("accept loopback");
        assert_eq!(peer_addr, client.local_addr().expect("client local addr"));

        let detected = identify_peer_binary(peer_addr).expect("identify current test binary");
        let expected = normalize_exe_path(
            &std::env::current_exe()
                .expect("current_exe")
                .to_string_lossy(),
        );
        assert_eq!(detected, expected);

        drop(server_sock);
        drop(client);
    }
}
