//! Which local user owns the other end of a loopback TCP connection.
//!
//! Linux only: read from `/proc/net/tcp` and `/proc/net/tcp6`, which list
//! every socket of this network namespace with its owner's UID. The answer is
//! `None` unless it is certain; callers treat that as a refusal.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const TABLES: [&str; 2] = ["/proc/net/tcp", "/proc/net/tcp6"];
/// A table read while sockets come and go can miss a row.
const ATTEMPTS: usize = 3;
const ESTABLISHED: &str = "01";

/// UID owning the socket whose own address is `peer` and which is connected
/// to `local`.
pub(crate) fn peer_uid(peer: SocketAddr, local: SocketAddr) -> Option<u32> {
    for _ in 0..ATTEMPTS {
        let mut found = Vec::new();
        for path in TABLES {
            match std::fs::read_to_string(path) {
                Ok(table) => found.extend(owners(&table, peer, local).ok()?),
                // A kernel without IPv6 has no second table.
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return None,
            }
        }
        if let Some(first) = found.first() {
            return found.iter().all(|uid| uid == first).then_some(*first);
        }
    }
    None
}

/// A row that does not have the expected shape.
#[derive(Debug, PartialEq, Eq)]
struct Malformed;

/// UIDs of the established sockets in `table` going from `peer` to `local`.
/// Sockets without an inode (closed by their process, or in `TIME_WAIT`) are
/// listed as UID 0 whoever made them, so they never count.
fn owners(table: &str, peer: SocketAddr, local: SocketAddr) -> Result<Vec<u32>, Malformed> {
    let wanted = (canonical(peer), canonical(local));
    let mut found = Vec::new();
    for row in table.lines().skip(1) {
        let fields: Vec<&str> = row.split_ascii_whitespace().collect();
        let [_, from, to, state, _, _, _, uid, _, inode, ..] = fields[..] else {
            return Err(Malformed);
        };
        let ends = (parse_address(from)?, parse_address(to)?);
        let uid: u32 = uid.parse().map_err(|_| Malformed)?;
        let inode: u64 = inode.parse().map_err(|_| Malformed)?;
        if ends == wanted && state == ESTABLISHED && inode != 0 {
            found.push(uid);
        }
    }
    Ok(found)
}

/// An IPv4-mapped IPv6 address compares equal to the IPv4 address.
fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

/// `ADDRESS:PORT` as the kernel prints it: the address as 32-bit words in the
/// machine's own byte order, the port as a number, all in hex.
fn parse_address(text: &str) -> Result<SocketAddr, Malformed> {
    let (ip, port) = text.split_once(':').ok_or(Malformed)?;
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    if !hex(ip) || !hex(port) || port.len() != 4 {
        return Err(Malformed);
    }
    let port = u16::from_str_radix(port, 16).map_err(|_| Malformed)?;
    let word = |at: usize| -> Result<[u8; 4], Malformed> {
        let digits = ip.get(at..at + 8).ok_or(Malformed)?;
        let value = u32::from_str_radix(digits, 16).map_err(|_| Malformed)?;
        Ok(value.to_ne_bytes())
    };
    let ip = match ip.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(0)?)),
        32 => {
            let mut bytes = [0u8; 16];
            for (i, chunk) in bytes.chunks_mut(4).enumerate() {
                chunk.copy_from_slice(&word(i * 8)?);
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return Err(Malformed),
    };
    Ok(canonical(SocketAddr::new(ip, port)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str =
        "  sl  local_address rem_address st tx rx tr tm retrnsmt uid timeout inode\n";

    /// A row as printed on a little-endian machine.
    fn row(from: &str, to: &str, state: &str, uid: u32, inode: u64) -> String {
        format!(
            "  1: {from} {to} {state} 00000000:00000000 00:00000000 00000000 {uid} 0 {inode} 1\n"
        )
    }

    const CLIENT: &str = "0100007F:9C40";
    const SERVER: &str = "0100007F:1F90";

    fn ends() -> (SocketAddr, SocketAddr) {
        (
            "127.0.0.1:40000".parse().unwrap(),
            "127.0.0.1:8080".parse().unwrap(),
        )
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn only_an_established_owned_row_of_the_client_end_counts() {
        let (peer, local) = ends();
        let table = [
            HEADER.to_string(),
            row(SERVER, CLIENT, "01", 1, 10),
            row(CLIENT, SERVER, "01", 1000, 11),
            row(CLIENT, SERVER, "06", 0, 0),
            row(CLIENT, SERVER, "04", 0, 0),
            row(CLIENT, SERVER, "01", 0, 0),
        ]
        .concat();
        assert_eq!(owners(&table, peer, local), Ok(vec![1000]));
        // An IPv6 socket connected to the IPv4 address.
        let mapped = "0000000000000000FFFF00000100007F";
        let table = format!(
            "{HEADER}{}",
            row(
                &format!("{mapped}:9C40"),
                &format!("{mapped}:1F90"),
                "01",
                7,
                12
            )
        );
        assert_eq!(owners(&table, peer, local), Ok(vec![7]));
    }

    #[test]
    fn a_table_that_cannot_be_read_exactly_is_not_used() {
        let (peer, local) = ends();
        for bad in [
            "short row",
            "1: 0100007F 0100007F:1F90 01 a b c 5 0 1",
            "1: +100007F:9C40 0100007F:1F90 01 a b c 5 0 1",
            "1: 0100007F:9C40 0100007F:1F90 01 a b c -1 0 1",
            "1: 0100007F00:9C40 0100007F:1F90 01 a b c 5 0 1",
        ] {
            let table = format!("{HEADER}{bad}\n");
            assert_eq!(owners(&table, peer, local), Err(Malformed), "{bad}");
        }
    }

    #[tokio::test]
    async fn the_kernel_reports_this_process_for_its_own_connections() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(local).await.unwrap();
        let (_server, peer) = listener.accept().await.unwrap();
        let me = nix::unistd::geteuid().as_raw();
        assert_eq!(peer_uid(peer, local), Some(me));
        let nobody_there = "127.0.0.1:1".parse().unwrap();
        assert_eq!(peer_uid(nobody_there, local), None);
        drop(client);
    }
}
