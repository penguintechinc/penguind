//! Pure-std `GSHELL_ENC_V1` mutual auth and ChaCha20-Poly1305 encrypted channel.
//!
//! Matches `gshell_core::secure_channel` byte-for-byte with zero external crates
//! so `gshell-guest` authenticates and encrypts its upstream `egress.sock`/TCP
//! proxy tunnel against `gshelld`.

use crate::bridge::{hmac_sha256, sha256};
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};

const MAGIC: [u8; 4] = *b"GSH1";
#[cfg(test)]
const ERR_MAGIC: [u8; 4] = *b"GERR";
const MAX_FRAME_PLAINTEXT: usize = 16 * 1024;
const TAG_LEN: usize = 16;

/// Wire purpose identifier for the sandbox egress proxy tunnel (`0x02`).
pub const PURPOSE_EGRESS: u8 = 0x02;
const DOMAIN_EGRESS: &[u8] = b"gshell-egress-tunnel-v1";
/// Wire purpose identifier for the host-side `penguintech-safe-fetch` MCP tunnel (`0x03`).
pub const PURPOSE_MCP: u8 = 0x03;
const DOMAIN_MCP: &[u8] = b"gshell-mcp-safe-fetch-v1";
/// Wire purpose identifier for the multiplexed host MCP gateway tunnel (`0x04`).
pub const PURPOSE_MCP_GATEWAY: u8 = 0x04;
const DOMAIN_MCP_GATEWAY: &[u8] = b"gshell-mcp-gateway-v1";
/// Wire purpose identifier for the host-side git commit/tag signing proxy (`0x05`).
pub const PURPOSE_GIT_SIGN: u8 = 0x05;
const DOMAIN_GIT_SIGN: &[u8] = b"gshell-git-sign-v1";
/// Wire purpose identifier for the host-side Kubernetes API proxy (`0x06`).
pub const PURPOSE_KUBE_PROXY: u8 = 0x06;
const DOMAIN_KUBE_PROXY: &[u8] = b"gshell-kube-proxy-v1";
/// Wire purpose identifier for the host-side Orca bot runtime RPC proxy (`0x07`).
pub const PURPOSE_ORCA_BOT_RPC: u8 = 0x07;
const DOMAIN_ORCA_BOT_RPC: &[u8] = b"gshell-orca-bot-rpc-v1";
/// Wire purpose identifier for the host-side Orca bot MCP bridge (`0x08`).
pub const PURPOSE_ORCA_BOT_MCP: u8 = 0x08;
const DOMAIN_ORCA_BOT_MCP: &[u8] = b"gshell-orca-bot-mcp-v1";
/// Wire purpose identifier for the host-side HTTPS git credential proxy (`0x09`).
pub const PURPOSE_GIT_CRED: u8 = 0x09;
const DOMAIN_GIT_CRED: &[u8] = b"gshell-git-cred-v1";

/// Errors returned during the `GSHELL_ENC_V1` mutual authentication handshake.
///
/// Separates non-protocol peers (`InvalidMagic`) from proof mismatches and I/O errors.
#[derive(Debug)]
pub enum HandshakeError {
    /// First four wire bytes did not equal `b"GSH1"`.
    InvalidMagic([u8; 4]),
    /// Purpose byte, reserved header bytes, or HMAC proof failed validation.
    AuthFailed(String),
    /// Underlying socket or `/dev/urandom` I/O failure.
    Io(io::Error),
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(bytes) => write!(f, "invalid GSHELL_ENC_V1 magic: {:02x?}", bytes),
            Self::AuthFailed(msg) => write!(f, "GSHELL_ENC_V1 auth failed: {msg}"),
            Self::Io(err) => write!(f, "GSHELL_ENC_V1 I/O error: {err}"),
        }
    }
}

impl From<io::Error> for HandshakeError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Reads 32 CSPRNG bytes from `/dev/urandom` for handshake nonces.
fn random_bytes_32() -> io::Result<[u8; 32]> {
    let mut file = File::open("/dev/urandom")?;
    let mut buf = [0u8; 32];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

/// Compares two equal-length-expected byte slices in constant time.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Parses one ASCII hex digit into its 4-bit numeric value.
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Normalizes a shared secret into a 32-byte key (64-char hex or SHA-256 hash).
fn derive_psk_bytes(secret: &str) -> [u8; 32] {
    let bytes = secret.as_bytes();
    if bytes.len() == 64 {
        let mut out = [0u8; 32];
        let mut ok = true;
        for i in 0..32 {
            match (hex_nibble(bytes[i * 2]), hex_nibble(bytes[i * 2 + 1])) {
                (Some(hi), Some(lo)) => out[i] = (hi << 4) | lo,
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            return out;
        }
    }
    sha256(bytes)
}

/// Computes RFC 5869 `HKDF-Extract(salt, ikm)` with HMAC-SHA256.
fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let zero_salt = [0u8; 32];
    let key = if salt.is_empty() { &zero_salt } else { salt };
    hmac_sha256(key, ikm)
}

/// Computes RFC 5869 `HKDF-Expand(prk, info, out_len)` with HMAC-SHA256.
fn hkdf_sha256_expand(prk: &[u8; 32], info: &[u8], out_len: usize) -> Result<Vec<u8>, String> {
    const HASH_LEN: usize = 32;
    if out_len > 255 * HASH_LEN {
        return Err(format!("HKDF output length {out_len} exceeds 8160 bytes"));
    }
    let blocks = out_len.div_ceil(HASH_LEN);
    let mut okm = Vec::with_capacity(blocks * HASH_LEN);
    let mut prev: Vec<u8> = Vec::new();
    for counter in 1..=blocks {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(info);
        msg.push(counter as u8);
        let t = hmac_sha256(prk, &msg);
        okm.extend_from_slice(&t);
        prev = t.to_vec();
    }
    okm.truncate(out_len);
    Ok(okm)
}

/// Performs one RFC 8439 ChaCha20 quarter round.
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// Generates one 64-byte RFC 8439 ChaCha20 keystream block.
fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut initial = [0u32; 16];
    initial[0] = 0x6170_7865;
    initial[1] = 0x3320_646e;
    initial[2] = 0x7962_2d32;
    initial[3] = 0x6b20_6574;
    for i in 0..8 {
        initial[4 + i] =
            u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    initial[12] = counter;
    for i in 0..3 {
        initial[13 + i] = u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ]);
    }

    let mut working = initial;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Applies the RFC 8439 ChaCha20 stream cipher in place.
fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut counter = initial_counter;
    for chunk in data.chunks_mut(64) {
        let stream = chacha20_block(key, counter, nonce);
        for (dst, &ks) in chunk.iter_mut().zip(stream.iter()) {
            *dst ^= ks;
        }
        counter = counter.wrapping_add(1);
    }
}

/// Computes an RFC 8439 Poly1305 authenticator tag using 5x 26-bit limbs.
fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&otk[0..16]);
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;

    let r0 =
        (u32::from_le_bytes([r_bytes[0], r_bytes[1], r_bytes[2], r_bytes[3]]) & 0x3ff_ffff) as u128;
    let r1 = ((u32::from_le_bytes([r_bytes[3], r_bytes[4], r_bytes[5], r_bytes[6]]) >> 2)
        & 0x3ff_ffff) as u128;
    let r2 = ((u32::from_le_bytes([r_bytes[6], r_bytes[7], r_bytes[8], r_bytes[9]]) >> 4)
        & 0x3ff_ffff) as u128;
    let r3 = ((u32::from_le_bytes([r_bytes[9], r_bytes[10], r_bytes[11], r_bytes[12]]) >> 6)
        & 0x3ff_ffff) as u128;
    let r4 = ((u32::from_le_bytes([r_bytes[12], r_bytes[13], r_bytes[14], r_bytes[15]]) >> 8)
        & 0x3ff_ffff) as u128;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let mut h0: u64 = 0;
    let mut h1: u64 = 0;
    let mut h2: u64 = 0;
    let mut h3: u64 = 0;
    let mut h4: u64 = 0;

    for chunk in msg.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        let hibit: u32 = if chunk.len() == 16 {
            1 << 24
        } else {
            block[chunk.len()] = 1;
            0
        };

        h0 += (u32::from_le_bytes([block[0], block[1], block[2], block[3]]) & 0x3ff_ffff) as u64;
        h1 += ((u32::from_le_bytes([block[3], block[4], block[5], block[6]]) >> 2) & 0x3ff_ffff)
            as u64;
        h2 += ((u32::from_le_bytes([block[6], block[7], block[8], block[9]]) >> 4) & 0x3ff_ffff)
            as u64;
        h3 += ((u32::from_le_bytes([block[9], block[10], block[11], block[12]]) >> 6) & 0x3ff_ffff)
            as u64;
        h4 += ((u32::from_le_bytes([block[12], block[13], block[14], block[15]]) >> 8) | hibit)
            as u64;

        let d0 = (h0 as u128) * r0
            + (h1 as u128) * s4
            + (h2 as u128) * s3
            + (h3 as u128) * s2
            + (h4 as u128) * s1;
        let mut d1 = (h0 as u128) * r1
            + (h1 as u128) * r0
            + (h2 as u128) * s4
            + (h3 as u128) * s3
            + (h4 as u128) * s2;
        let mut d2 = (h0 as u128) * r2
            + (h1 as u128) * r1
            + (h2 as u128) * r0
            + (h3 as u128) * s4
            + (h4 as u128) * s3;
        let mut d3 = (h0 as u128) * r3
            + (h1 as u128) * r2
            + (h2 as u128) * r1
            + (h3 as u128) * r0
            + (h4 as u128) * s4;
        let mut d4 = (h0 as u128) * r4
            + (h1 as u128) * r3
            + (h2 as u128) * r2
            + (h3 as u128) * r1
            + (h4 as u128) * r0;

        let mut c = (d0 >> 26) as u64;
        h0 = (d0 & 0x3ff_ffff) as u64;
        d1 += c as u128;
        c = (d1 >> 26) as u64;
        h1 = (d1 & 0x3ff_ffff) as u64;
        d2 += c as u128;
        c = (d2 >> 26) as u64;
        h2 = (d2 & 0x3ff_ffff) as u64;
        d3 += c as u128;
        c = (d3 >> 26) as u64;
        h3 = (d3 & 0x3ff_ffff) as u64;
        d4 += c as u128;
        c = (d4 >> 26) as u64;
        h4 = (d4 & 0x3ff_ffff) as u64;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ff_ffff;
        h1 += c;
    }

    let mut c = h1 >> 26;
    h1 &= 0x3ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x3ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x3ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x3ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ff_ffff;
    h1 += c;

    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x3ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x3ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x3ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x3ff_ffff;
    let mut g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mut mask = (g4 >> 63).wrapping_sub(1);
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    g4 &= mask;
    mask = !mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    let w0 = (h0 | (h1 << 26)) & 0xffff_ffff;
    let w1 = ((h1 >> 6) | (h2 << 20)) & 0xffff_ffff;
    let w2 = ((h2 >> 12) | (h3 << 14)) & 0xffff_ffff;
    let w3 = ((h3 >> 18) | (h4 << 8)) & 0xffff_ffff;

    let s0 = u32::from_le_bytes([otk[16], otk[17], otk[18], otk[19]]) as u64;
    let s1_w = u32::from_le_bytes([otk[20], otk[21], otk[22], otk[23]]) as u64;
    let s2_w = u32::from_le_bytes([otk[24], otk[25], otk[26], otk[27]]) as u64;
    let s3_w = u32::from_le_bytes([otk[28], otk[29], otk[30], otk[31]]) as u64;

    let mut out = [0u8; 16];
    let mut f = w0 + s0;
    out[0..4].copy_from_slice(&(f as u32).to_le_bytes());
    f = (f >> 32) + w1 + s1_w;
    out[4..8].copy_from_slice(&(f as u32).to_le_bytes());
    f = (f >> 32) + w2 + s2_w;
    out[8..12].copy_from_slice(&(f as u32).to_le_bytes());
    f = (f >> 32) + w3 + s3_w;
    out[12..16].copy_from_slice(&(f as u32).to_le_bytes());
    out
}

/// Computes the RFC 8439 Section 2.8 AEAD Poly1305 tag over `aad` and `ciphertext`.
fn poly1305_aead_tag(otk: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let aad_pad = (16 - (aad.len() % 16)) % 16;
    let ct_pad = (16 - (ciphertext.len() % 16)) % 16;
    let mut mac_input = Vec::with_capacity(aad.len() + aad_pad + ciphertext.len() + ct_pad + 16);
    mac_input.extend_from_slice(aad);
    mac_input.resize(mac_input.len() + aad_pad, 0);
    mac_input.extend_from_slice(ciphertext);
    mac_input.resize(mac_input.len() + ct_pad, 0);
    mac_input.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_input.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    poly1305_mac(otk, &mac_input)
}

/// Encrypts and authenticates `plaintext` with RFC 8439 ChaCha20-Poly1305.
fn chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let otk_block = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);

    let mut ciphertext = plaintext.to_vec();
    chacha20_xor(key, 1, nonce, &mut ciphertext);
    let tag = poly1305_aead_tag(&otk, aad, &ciphertext);
    (ciphertext, tag)
}

/// Verifies and decrypts `ciphertext` with RFC 8439 ChaCha20-Poly1305.
fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, String> {
    let otk_block = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);

    let expected = poly1305_aead_tag(&otk, aad, ciphertext);
    if !constant_time_eq(&expected, tag) {
        return Err("AEAD authentication tag mismatch".to_string());
    }
    let mut plaintext = ciphertext.to_vec();
    chacha20_xor(key, 1, nonce, &mut plaintext);
    Ok(plaintext)
}

/// Builds the 12-byte AEAD nonce from directional IV prefix and record sequence.
fn build_nonce(iv_prefix: &[u8; 4], seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(iv_prefix);
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

/// Builds the 12-byte AAD binding sequence number and plaintext length.
fn build_aad(seq: u64, plaintext_len: u32) -> [u8; 12] {
    let mut aad = [0u8; 12];
    aad[0..8].copy_from_slice(&seq.to_be_bytes());
    aad[8..12].copy_from_slice(&plaintext_len.to_be_bytes());
    aad
}

/// Returns the domain label associated with `purpose`.
fn domain_for(purpose: u8) -> Result<&'static [u8], HandshakeError> {
    match purpose {
        PURPOSE_EGRESS => Ok(DOMAIN_EGRESS),
        PURPOSE_MCP => Ok(DOMAIN_MCP),
        PURPOSE_MCP_GATEWAY => Ok(DOMAIN_MCP_GATEWAY),
        PURPOSE_GIT_SIGN => Ok(DOMAIN_GIT_SIGN),
        PURPOSE_KUBE_PROXY => Ok(DOMAIN_KUBE_PROXY),
        PURPOSE_ORCA_BOT_RPC => Ok(DOMAIN_ORCA_BOT_RPC),
        PURPOSE_ORCA_BOT_MCP => Ok(DOMAIN_ORCA_BOT_MCP),
        PURPOSE_GIT_CRED => Ok(DOMAIN_GIT_CRED),
        other => Err(HandshakeError::AuthFailed(format!(
            "unsupported channel purpose byte: 0x{other:02x}"
        ))),
    }
}

/// Computes the client hello HMAC-SHA256 proof.
fn compute_client_proof(
    psk: &[u8; 32],
    domain: &[u8],
    purpose: u8,
    client_nonce: &[u8; 32],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(domain.len() + 14 + 1 + 32);
    msg.extend_from_slice(domain);
    msg.extend_from_slice(b"|client-hello|");
    msg.push(purpose);
    msg.extend_from_slice(client_nonce);
    hmac_sha256(psk, &msg)
}

/// Computes the server hello HMAC-SHA256 proof.
fn compute_server_proof(
    psk: &[u8; 32],
    domain: &[u8],
    purpose: u8,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(domain.len() + 14 + 1 + 64);
    msg.extend_from_slice(domain);
    msg.extend_from_slice(b"|server-hello|");
    msg.push(purpose);
    msg.extend_from_slice(client_nonce);
    msg.extend_from_slice(server_nonce);
    hmac_sha256(psk, &msg)
}

/// Directional ChaCha20-Poly1305 session keys derived via HKDF-SHA256.
struct SessionKeys {
    c2s_key: [u8; 32],
    s2c_key: [u8; 32],
    c2s_iv: [u8; 4],
    s2c_iv: [u8; 4],
}

/// Expands directional client/server keys and IV prefixes from both nonces.
fn derive_session_keys(
    psk: &[u8; 32],
    domain: &[u8],
    purpose: u8,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> Result<SessionKeys, HandshakeError> {
    let mut salt = [0u8; 64];
    salt[0..32].copy_from_slice(client_nonce);
    salt[32..64].copy_from_slice(server_nonce);

    let mut info = Vec::with_capacity(domain.len() + 14 + 1);
    info.extend_from_slice(domain);
    info.extend_from_slice(b"|session-keys|");
    info.push(purpose);

    let prk = hkdf_sha256_extract(&salt, psk);
    let okm = hkdf_sha256_expand(&prk, &info, 72)
        .map_err(|e| HandshakeError::AuthFailed(format!("key expansion failed: {e}")))?;

    let mut c2s_key = [0u8; 32];
    let mut s2c_key = [0u8; 32];
    let mut c2s_iv = [0u8; 4];
    let mut s2c_iv = [0u8; 4];
    c2s_key.copy_from_slice(&okm[0..32]);
    s2c_key.copy_from_slice(&okm[32..64]);
    c2s_iv.copy_from_slice(&okm[64..68]);
    s2c_iv.copy_from_slice(&okm[68..72]);

    Ok(SessionKeys {
        c2s_key,
        s2c_key,
        c2s_iv,
        s2c_iv,
    })
}

/// Authenticated decrypting reader for `GSHELL_ENC_V1` upstream proxy streams.
///
/// Rejects tampered frames and unauthenticated truncation on EOF.
pub struct SecureReader<R> {
    inner: R,
    key: [u8; 32],
    iv_prefix: [u8; 4],
    seq: u64,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl<R> SecureReader<R> {
    /// Creates a new decrypting reader starting at sequence `0`.
    fn new(inner: R, key: [u8; 32], iv_prefix: [u8; 4]) -> Self {
        Self {
            inner,
            key,
            iv_prefix,
            seq: 0,
            buf: Vec::new(),
            pos: 0,
            eof: false,
        }
    }
}

impl<R: Read> Read for SecureReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.buf.len() {
            if self.eof {
                return Ok(0);
            }
            let mut len_buf = [0u8; 4];
            if let Err(err) = self.inner.read_exact(&mut len_buf) {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("unauthenticated stream termination: {err}"),
                ));
            }
            let pt_len = u32::from_be_bytes(len_buf) as usize;
            if pt_len > MAX_FRAME_PLAINTEXT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("encrypted frame length {pt_len} exceeds limit"),
                ));
            }
            let mut body = vec![0u8; pt_len + TAG_LEN];
            self.inner.read_exact(&mut body)?;

            let seq = self.seq;
            self.seq = self.seq.checked_add(1).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "receive sequence overflow")
            })?;

            let nonce = build_nonce(&self.iv_prefix, seq);
            let aad = build_aad(seq, pt_len as u32);
            let (ct, tag_slice) = body.split_at(pt_len);
            let mut tag = [0u8; TAG_LEN];
            tag.copy_from_slice(tag_slice);

            let pt = chacha20_poly1305_open(&self.key, &nonce, &aad, ct, &tag).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("encrypted frame verification failed: {err}"),
                )
            })?;

            if pt.is_empty() {
                self.eof = true;
                return Ok(0);
            }
            self.buf = pt;
            self.pos = 0;
        }

        let avail = self.buf.len() - self.pos;
        let to_copy = avail.min(out.len());
        out[..to_copy].copy_from_slice(&self.buf[self.pos..self.pos + to_copy]);
        self.pos += to_copy;
        Ok(to_copy)
    }
}

/// Authenticated encrypting writer for `GSHELL_ENC_V1` upstream proxy streams.
///
/// Chunks writes into <=16 KiB AEAD frames and emits an authenticated EOF record
/// on [`finish`](Self::finish).
pub struct SecureWriter<W> {
    inner: W,
    key: [u8; 32],
    iv_prefix: [u8; 4],
    seq: u64,
    finished: bool,
}

impl<W> SecureWriter<W> {
    /// Creates a new encrypting writer starting at sequence `0`.
    fn new(inner: W, key: [u8; 32], iv_prefix: [u8; 4]) -> Self {
        Self {
            inner,
            key,
            iv_prefix,
            seq: 0,
            finished: false,
        }
    }

    /// Returns a mutable reference to the underlying socket handle.
    pub fn inner_mut(&mut self) -> &mut W {
        &mut self.inner
    }
}

impl<W: Write> SecureWriter<W> {
    /// Encrypts and writes one framed AEAD record.
    fn write_frame(&mut self, plaintext: &[u8]) -> io::Result<()> {
        let seq = self.seq;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| io::Error::other("send sequence overflow"))?;
        let nonce = build_nonce(&self.iv_prefix, seq);
        let len_u32 = plaintext.len() as u32;
        let aad = build_aad(seq, len_u32);
        let (ct, tag) = chacha20_poly1305_seal(&self.key, &nonce, &aad, plaintext);

        self.inner.write_all(&len_u32.to_be_bytes())?;
        self.inner.write_all(&ct)?;
        self.inner.write_all(&tag)?;
        Ok(())
    }

    /// Writes the authenticated zero-length EOF record and flushes the stream.
    pub fn finish(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.write_frame(&[])?;
        self.inner.flush()
    }
}

impl<W: Write> Write for SecureWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.finished {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "cannot write after SecureWriter::finish",
            ));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        for chunk in buf.chunks(MAX_FRAME_PLAINTEXT) {
            self.write_frame(chunk)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Runs the client side of the `GSHELL_ENC_V1` mutual handshake.
///
/// Authenticates both peers with `secret` and returns directional AEAD halves.
pub fn client_handshake<S>(
    mut reader_half: S,
    mut writer_half: S,
    secret: &str,
    purpose: u8,
) -> Result<(SecureReader<S>, SecureWriter<S>), HandshakeError>
where
    S: Read + Write,
{
    let domain = domain_for(purpose)?;
    let psk = derive_psk_bytes(secret);
    let client_nonce = random_bytes_32()?;
    let client_proof = compute_client_proof(&psk, domain, purpose, &client_nonce);

    let mut hello = [0u8; 72];
    hello[0..4].copy_from_slice(&MAGIC);
    hello[4] = purpose;
    hello[5..8].copy_from_slice(&[0, 0, 0]);
    hello[8..40].copy_from_slice(&client_nonce);
    hello[40..72].copy_from_slice(&client_proof);

    writer_half.write_all(&hello)?;
    writer_half.flush()?;

    let mut magic = [0u8; 4];
    reader_half.read_exact(&mut magic)?;
    if magic != MAGIC {
        return Err(HandshakeError::InvalidMagic(magic));
    }
    let mut rest = [0u8; 64];
    reader_half.read_exact(&mut rest)?;
    let mut server_nonce = [0u8; 32];
    let mut server_proof = [0u8; 32];
    server_nonce.copy_from_slice(&rest[0..32]);
    server_proof.copy_from_slice(&rest[32..64]);

    let expected_server = compute_server_proof(&psk, domain, purpose, &client_nonce, &server_nonce);
    if !constant_time_eq(&server_proof, &expected_server) {
        return Err(HandshakeError::AuthFailed(
            "server HMAC proof mismatch".to_string(),
        ));
    }

    let keys = derive_session_keys(&psk, domain, purpose, &client_nonce, &server_nonce)?;
    Ok((
        SecureReader::new(reader_half, keys.s2c_key, keys.s2c_iv),
        SecureWriter::new(writer_half, keys.c2s_key, keys.c2s_iv),
    ))
}

/// Runs the server side of the `GSHELL_ENC_V1` mutual handshake in unit tests.
#[cfg(test)]
pub(crate) fn server_handshake<S>(
    mut reader_half: S,
    mut writer_half: S,
    secret: &str,
    purpose: u8,
) -> Result<(SecureReader<S>, SecureWriter<S>), HandshakeError>
where
    S: Read + Write,
{
    let domain = domain_for(purpose)?;
    let mut magic = [0u8; 4];
    reader_half.read_exact(&mut magic)?;
    if magic != MAGIC {
        return Err(HandshakeError::InvalidMagic(magic));
    }
    let mut rest = [0u8; 68];
    reader_half.read_exact(&mut rest)?;
    if rest[0] != purpose || rest[1..4] != [0, 0, 0] {
        let _ = writer_half.write_all(&ERR_MAGIC);
        let _ = writer_half.flush();
        return Err(HandshakeError::AuthFailed(
            "purpose or reserved header mismatch".to_string(),
        ));
    }
    let mut client_nonce = [0u8; 32];
    let mut client_proof = [0u8; 32];
    client_nonce.copy_from_slice(&rest[4..36]);
    client_proof.copy_from_slice(&rest[36..68]);

    let psk = derive_psk_bytes(secret);
    let expected_client = compute_client_proof(&psk, domain, purpose, &client_nonce);
    if !constant_time_eq(&client_proof, &expected_client) {
        let _ = writer_half.write_all(&ERR_MAGIC);
        let _ = writer_half.flush();
        return Err(HandshakeError::AuthFailed(
            "client HMAC proof mismatch".to_string(),
        ));
    }

    let server_nonce = random_bytes_32()?;
    let server_proof = compute_server_proof(&psk, domain, purpose, &client_nonce, &server_nonce);
    let mut reply = [0u8; 68];
    reply[0..4].copy_from_slice(&MAGIC);
    reply[4..36].copy_from_slice(&server_nonce);
    reply[36..68].copy_from_slice(&server_proof);
    writer_half.write_all(&reply)?;
    writer_half.flush()?;

    let keys = derive_session_keys(&psk, domain, purpose, &client_nonce, &server_nonce)?;
    Ok((
        SecureReader::new(reader_half, keys.c2s_key, keys.c2s_iv),
        SecureWriter::new(writer_half, keys.s2c_key, keys.s2c_iv),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn decode_hex_vec(hex: &str) -> Vec<u8> {
        let b = hex.as_bytes();
        let mut out = Vec::with_capacity(b.len() / 2);
        for i in (0..b.len()).step_by(2) {
            out.push((hex_nibble(b[i]).expect("hi") << 4) | hex_nibble(b[i + 1]).expect("lo"));
        }
        out
    }

    #[test]
    fn test_guest_rfc8439_and_rfc5869_vectors() {
        let ikm = [0x0bu8; 22];
        let salt = decode_hex_vec("000102030405060708090a0b0c");
        let info = decode_hex_vec("f0f1f2f3f4f5f6f7f8f9");
        let prk = hkdf_sha256_extract(&salt, &ikm);
        let okm = hkdf_sha256_expand(&prk, &info, 42).expect("expand");
        assert_eq!(
            hex_encode(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );

        let poly_key_v =
            decode_hex_vec("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        let mut poly_key = [0u8; 32];
        poly_key.copy_from_slice(&poly_key_v);
        assert_eq!(
            hex_encode(&poly1305_mac(
                &poly_key,
                b"Cryptographic Forum Research Group"
            )),
            "a8061dc1305136c6c22b8baf0c0127a9"
        );

        let aead_key_v =
            decode_hex_vec("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let mut aead_key = [0u8; 32];
        aead_key.copy_from_slice(&aead_key_v);
        let aead_nonce_v = decode_hex_vec("070000004041424344454647");
        let mut aead_nonce = [0u8; 12];
        aead_nonce.copy_from_slice(&aead_nonce_v);
        let aad = decode_hex_vec("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let (ct, tag) = chacha20_poly1305_seal(&aead_key, &aead_nonce, &aad, pt);
        assert_eq!(hex_encode(&tag), "1ae10b594f09e26a7e902ecbd0600691");
        assert_eq!(
            chacha20_poly1305_open(&aead_key, &aead_nonce, &aad, &ct, &tag)
                .expect("open")
                .as_slice(),
            pt.as_slice()
        );
    }

    #[test]
    fn test_guest_client_rejects_wrong_server_proof() {
        let (c_sock, s_sock) = UnixStream::pair().expect("pair");
        let srv = std::thread::spawn(move || {
            let s_wr = s_sock.try_clone().expect("clone s");
            assert!(server_handshake(s_sock, s_wr, "wrong-server-key", PURPOSE_EGRESS).is_err());
        });
        let c_wr = c_sock.try_clone().expect("clone c");
        let res = client_handshake(c_sock, c_wr, "client-key", PURPOSE_EGRESS);
        assert!(matches!(res, Err(HandshakeError::InvalidMagic(ERR_MAGIC))));
        srv.join().expect("join");
    }
}
