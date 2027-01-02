//! TLS ClientHello SNI extraction and SSRF non-global IP classification.
//!
//! Inspects initial TLS bytes on port 443 tunnels to enforce SNI/host parity
//! and blocks RFC 1918/link-local/loopback/ULA/CGNAT/metadata IP addresses.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Extracts the `server_name` (SNI) hostname from a reassembled TLS `ClientHello` handshake payload.
///
/// Expects `frag` to begin with handshake type `0x01` followed by the 24-bit length.
/// Returns `Ok(Some(hostname))` when present, `Ok(None)` for a valid
/// `ClientHello` lacking SNI, or `Err` if malformed or truncated.
pub fn extract_tls_client_hello_sni_from_handshake(frag: &[u8]) -> Result<Option<String>, String> {
    if frag.len() < 4 {
        return Err("truncated TLS handshake header".to_string());
    }
    if frag[0] != 0x01 {
        return Err(format!(
            "expected TLS ClientHello handshake 0x01, got 0x{:02x}",
            frag[0]
        ));
    }
    let hs_len = ((frag[1] as usize) << 16) | ((frag[2] as usize) << 8) | (frag[3] as usize);
    if frag.len() < 4 + hs_len {
        return Err("truncated TLS ClientHello payload".to_string());
    }

    let ch = &frag[4..4 + hs_len];
    // Minimum ClientHello: legacy_version (2) + random (32) + session_id_len (1).
    let mut pos = 0usize;
    if ch.len() < 35 {
        return Err("ClientHello too short".to_string());
    }
    pos += 2 + 32;

    let session_id_len = ch[pos] as usize;
    pos += 1;
    if pos + session_id_len > ch.len() {
        return Err("ClientHello session_id out of bounds".to_string());
    }
    pos += session_id_len;

    if pos + 2 > ch.len() {
        return Err("ClientHello missing cipher_suites length".to_string());
    }
    let cipher_suites_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
    pos += 2;
    if cipher_suites_len < 2
        || !cipher_suites_len.is_multiple_of(2)
        || pos + cipher_suites_len > ch.len()
    {
        return Err("ClientHello invalid cipher_suites length".to_string());
    }
    pos += cipher_suites_len;

    if pos + 1 > ch.len() {
        return Err("ClientHello missing compression_methods length".to_string());
    }
    let comp_len = ch[pos] as usize;
    pos += 1;
    if comp_len < 1 || pos + comp_len > ch.len() {
        return Err("ClientHello invalid compression_methods length".to_string());
    }
    pos += comp_len;

    if pos == ch.len() {
        return Ok(None);
    }
    if pos + 2 > ch.len() {
        return Err("ClientHello truncated extensions length".to_string());
    }
    let exts_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len > ch.len() {
        return Err("ClientHello extensions exceed message bounds".to_string());
    }

    let exts_end = pos + exts_len;
    while pos < exts_end {
        if pos + 4 > exts_end {
            return Err("truncated TLS extension header".to_string());
        }
        let ext_type = u16::from_be_bytes([ch[pos], ch[pos + 1]]);
        let ext_len = u16::from_be_bytes([ch[pos + 2], ch[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts_end {
            return Err("TLS extension exceeds extensions bounds".to_string());
        }
        if ext_type == 0x0000 {
            let ext = &ch[pos..pos + ext_len];
            if ext.len() < 2 {
                return Err("truncated SNI extension".to_string());
            }
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            if 2 + list_len > ext.len() {
                return Err("SNI server_name_list exceeds extension bounds".to_string());
            }
            let mut lpos = 2usize;
            let lend = 2 + list_len;
            while lpos < lend {
                if lpos + 3 > lend {
                    return Err("truncated SNI list entry".to_string());
                }
                let name_type = ext[lpos];
                let name_len = u16::from_be_bytes([ext[lpos + 1], ext[lpos + 2]]) as usize;
                lpos += 3;
                if lpos + name_len > lend {
                    return Err("SNI host_name exceeds list bounds".to_string());
                }
                if name_type == 0x00 {
                    let s = std::str::from_utf8(&ext[lpos..lpos + name_len])
                        .map_err(|_| "SNI host_name is not valid UTF-8".to_string())?;
                    if s.is_empty() {
                        return Err("SNI host_name must not be empty".to_string());
                    }
                    return Ok(Some(s.to_string()));
                }
                lpos += name_len;
            }
        }
        pos += ext_len;
    }

    Ok(None)
}

/// Extracts the `server_name` (SNI) hostname from a single TLS `ClientHello` record.
///
/// Validates the 5-byte TLS record header (`0x16`, `0x03`, `0x00..=0x04`) and delegates
/// handshake payload parsing to [`extract_tls_client_hello_sni_from_handshake`].
pub fn extract_tls_client_hello_sni(buf: &[u8]) -> Result<Option<String>, String> {
    if buf.len() < 5 {
        return Err("truncated TLS record header".to_string());
    }
    if buf[0] != 0x16 {
        return Err(format!(
            "expected TLS handshake record 0x16, got 0x{:02x}",
            buf[0]
        ));
    }
    // Accept TLS 1.0..1.3 record versions (0x0300..=0x0304).
    if buf[1] != 0x03 || buf[2] > 0x04 {
        return Err(format!(
            "unsupported TLS record version 0x{:02x}{:02x}",
            buf[1], buf[2]
        ));
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if record_len < 4 {
        return Err("TLS record too short for handshake header".to_string());
    }
    if buf.len() < 5 + record_len {
        return Err("truncated TLS handshake record payload".to_string());
    }

    extract_tls_client_hello_sni_from_handshake(&buf[5..5 + record_len])
}

/// Returns `true` if `ip` belongs to a non-global, private, loopback, or reserved range.
///
/// Blocks IPv4 RFC 1918/6598/5737/3927/loopback/multicast/reserved ranges,
/// IPv6 `::`, `::1`, ULA `fc00::/7`, link-local `fe80::/10`, multicast `ff00::/8`,
/// and IPv4-mapped/compatible IPv6 addresses targeting non-global IPv4s.
pub fn is_non_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_global_ipv4(v4),
        IpAddr::V6(v6) => is_non_global_ipv6(v6),
    }
}

/// Classifies an IPv4 address against special-use and private CIDR blocks.
fn is_non_global_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 0 // 0.0.0.0/8 ("this" network)
        || o[0] == 10 // 10.0.0.0/8 (RFC 1918)
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 (CGNAT RFC 6598)
        || o[0] == 127 // 127.0.0.0/8 (loopback)
        || (o[0] == 169 && o[1] == 254) // 169.254.0.0/16 (link-local / cloud metadata)
        || (o[0] == 172 && (16..=31).contains(&o[1])) // 172.16.0.0/12 (RFC 1918)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 (IETF protocol assignments)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // 192.0.2.0/24 (TEST-NET-1)
        || (o[0] == 192 && o[1] == 168) // 192.168.0.0/16 (RFC 1918)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 (benchmarking)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // 198.51.100.0/24 (TEST-NET-2)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // 203.0.113.0/24 (TEST-NET-3)
        || o[0] >= 224 // 224.0.0.0/4 (multicast) + 240.0.0.0/4 (reserved & broadcast)
}

/// Classifies an IPv6 address against special-use ranges and embedded IPv4 addresses.
fn is_non_global_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_unspecified() || v6.is_loopback() {
        return true;
    }
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_non_global_ipv4(mapped);
    }
    let seg = v6.segments();
    // IPv4-compatible IPv6 ::w.x.y.z (::/96)
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        let compat = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        return is_non_global_ipv4(compat);
    }
    (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
        || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (seg[0] & 0xff00) == 0xff00 // ff00::/8 multicast
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a valid TLS ClientHello record with optional SNI hostname.
    pub(crate) fn build_test_client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(name) = sni {
            let nb = name.as_bytes();
            let list_len = (3 + nb.len()) as u16;
            let ext_len = 2 + list_len;
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.push(0x00); // host_name
            exts.extend_from_slice(&(nb.len() as u16).to_be_bytes());
            exts.extend_from_slice(nb);
        } else {
            // Add a dummy ALPN/supported_versions-like empty extension.
            exts.extend_from_slice(&0x0017u16.to_be_bytes());
            exts.extend_from_slice(&0u16.to_be_bytes());
        }

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
        ch.extend_from_slice(&[0x42u8; 32]); // random
        ch.push(0); // session_id_len = 0
        ch.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len = 2
        ch.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        ch.push(1); // compression_methods_len = 1
        ch.push(0); // null compression
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);

        let hs_len = ch.len();
        let mut hs = vec![
            0x01, // ClientHello
            ((hs_len >> 16) & 0xff) as u8,
            ((hs_len >> 8) & 0xff) as u8,
            (hs_len & 0xff) as u8,
        ];
        hs.extend_from_slice(&ch);

        let mut rec = Vec::new();
        rec.push(0x16); // Handshake
        rec.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record layer
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn test_extract_tls_client_hello_sni_cases() {
        let with_sni = build_test_client_hello(Some("api.anthropic.com"));
        assert_eq!(
            extract_tls_client_hello_sni(&with_sni).expect("parse sni"),
            Some("api.anthropic.com".to_string())
        );

        let no_sni = build_test_client_hello(None);
        assert_eq!(
            extract_tls_client_hello_sni(&no_sni).expect("parse no sni"),
            None
        );

        assert!(extract_tls_client_hello_sni(&with_sni[..10]).is_err());
        assert!(extract_tls_client_hello_sni(b"GET / HTTP/1.1\r\n").is_err());
    }

    #[test]
    fn test_extract_tls_client_hello_sni_from_handshake_direct() {
        let with_sni = build_test_client_hello(Some("api.anthropic.com"));
        assert_eq!(
            extract_tls_client_hello_sni_from_handshake(&with_sni[5..]).expect("parse hs sni"),
            Some("api.anthropic.com".to_string())
        );

        let no_sni = build_test_client_hello(None);
        assert_eq!(
            extract_tls_client_hello_sni_from_handshake(&no_sni[5..]).expect("parse hs no sni"),
            None
        );

        assert!(extract_tls_client_hello_sni_from_handshake(&[0x01, 0x00]).is_err());
        assert!(extract_tls_client_hello_sni_from_handshake(&[0x02, 0x00, 0x00, 0x00]).is_err());
    }

    #[test]
    fn test_non_global_ip_ranges() {
        let blocked = [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.5",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().expect("parse blocked ip");
            assert!(is_non_global_ip(ip), "expected {s} to be non-global");
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.254",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "140.82.121.3",
            "2606:4700:4700::1111",
            "::ffff:1.1.1.1",
        ];
        for s in allowed {
            let ip: IpAddr = s.parse().expect("parse allowed ip");
            assert!(!is_non_global_ip(ip), "expected {s} to be global");
        }
    }
}
