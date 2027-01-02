//! Pure safe Rust SHA-256, HMAC-SHA256, constant-time compare, and CSPRNG helpers.
//!
//! Implemented directly against FIPS 180-4 and RFC 2104 so the workspace stays
//! compatible with `rustc 1.75.0` without pulling external crypto crates.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Streaming FIPS 180-4 SHA-256 hasher.
///
/// Supports incremental hashing for large OCI blobs and rootfs files without
/// buffering the full payload in memory.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    /// Creates a new SHA-256 hasher initialized to the FIPS 180-4 IV.
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Creates a new SHA-256 hasher initialized with the standard constants.
    ///
    /// Call [`update`](Self::update) with input chunks and [`finalize`](Self::finalize)
    /// to obtain the 32-byte digest.
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    /// Feeds arbitrary bytes into the SHA-256 compression state.
    ///
    /// Processes full 64-byte blocks immediately and buffers any trailing bytes.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            compress(&mut self.state, &block);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            compress(&mut self.state, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Completes padding and emits the 32-byte SHA-256 digest.
    ///
    /// Consumes the hasher so finalized state cannot be reused accidentally.
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            compress(&mut self.state, &block);
            self.buf.fill(0);
        } else {
            self.buf[self.buf_len..56].fill(0);
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Applies the SHA-256 compression function to one 64-byte message block.
///
/// Updates `state` in place using the 64-round FIPS 180-4 schedule.
fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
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
            .wrapping_add(K[i])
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

/// Computes the raw 32-byte SHA-256 digest of a byte slice.
///
/// Convenience wrapper around [`Sha256`] for in-memory buffers.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Encodes arbitrary bytes as lowercase hexadecimal.
///
/// Used for SHA-256 digests, HMAC signatures, and capability tokens.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Computes the lowercase hex-encoded SHA-256 digest of a byte slice.
///
/// Returns a 64-character hexadecimal string.
pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

/// Streams a file from disk and returns its lowercase hex SHA-256 digest.
///
/// Reads in 64 KiB chunks so large OCI layer tarballs and tool binaries stay
/// well within memory limits.
pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

/// Computes RFC 2104 HMAC-SHA256 over `msg` using `key`.
///
/// Keys longer than the 64-byte block size are hashed first per the RFC.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// Computes the lowercase hex-encoded HMAC-SHA256 signature of `msg`.
///
/// Returns a 64-character hexadecimal string.
pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    hex_encode(&hmac_sha256(key, msg))
}

/// Compares two byte slices in constant time to prevent timing side channels.
///
/// Returns `false` immediately only if lengths differ; otherwise XOR-folds
/// every byte before returning.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Generates a 256-bit CSPRNG byte array from `/dev/urandom`.
///
/// Used for per-connection handshake nonces and capability token derivation.
pub fn random_bytes_32() -> io::Result<[u8; 32]> {
    let mut file = File::open("/dev/urandom")?;
    let mut buf = [0u8; 32];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

/// Generates a 256-bit CSPRNG capability token from `/dev/urandom`.
///
/// Returns 64 lowercase hexadecimal characters suitable for per-sandbox HMAC
/// authentication between `gshell-guest` and `gshelld`.
pub fn generate_capability_token() -> io::Result<String> {
    Ok(hex_encode(&random_bytes_32()?))
}

/// Decodes a 64-character hexadecimal string into a 32-byte key buffer.
///
/// Returns `None` if the input length is not 64 or contains non-hex characters.
pub fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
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

/// Normalizes a shared secret string into a 32-byte pre-shared key.
///
/// Decodes 64-char hex capability tokens directly; hashes arbitrary passphrases
/// with SHA-256 so all keys entering HKDF/HMAC have uniform 256-bit width.
pub fn derive_psk_bytes(secret: &str) -> [u8; 32] {
    hex_decode_32(secret).unwrap_or_else(|| sha256(secret.as_bytes()))
}

/// Computes RFC 5869 `HKDF-Extract(salt, ikm)` using HMAC-SHA256.
///
/// Substitutes a 32-byte zero salt when `salt` is empty per Section 2.2.
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let zero_salt = [0u8; 32];
    let key = if salt.is_empty() { &zero_salt } else { salt };
    hmac_sha256(key, ikm)
}

/// Computes RFC 5869 `HKDF-Expand(prk, info, out_len)` using HMAC-SHA256.
///
/// Rejects output lengths exceeding `255 * 32` bytes per Section 2.3.
pub fn hkdf_sha256_expand(prk: &[u8; 32], info: &[u8], out_len: usize) -> Result<Vec<u8>, String> {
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

/// Performs one RFC 8439 ChaCha20 quarter round on `state[a, b, c, d]`.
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

/// Generates one 64-byte RFC 8439 Section 2.3 ChaCha20 keystream block.
///
/// Combines the 256-bit key, 32-bit block counter, and 96-bit nonce through
/// 20 rounds (10 column/diagonal double-rounds).
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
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

/// Applies the RFC 8439 Section 2.4 ChaCha20 stream cipher in place.
///
/// XORs `data` with consecutive 64-byte blocks starting at `initial_counter`.
pub fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut counter = initial_counter;
    for chunk in data.chunks_mut(64) {
        let stream = chacha20_block(key, counter, nonce);
        for (dst, &ks) in chunk.iter_mut().zip(stream.iter()) {
            *dst ^= ks;
        }
        counter = counter.wrapping_add(1);
    }
}

/// Computes an RFC 8439 Section 2.5 Poly1305 authenticator tag in constant time.
///
/// Uses a 5x 26-bit limb radix representation modulo `2^130 - 5` with no
/// secret-dependent branches.
pub fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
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

/// Computes the RFC 8439 Section 2.8 Poly1305 input buffer for AEAD framing.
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

/// Encrypts and authenticates `plaintext` using RFC 8439 `AEAD_CHACHA20_POLY1305`.
///
/// Derives the one-time Poly1305 key from counter `0`, encrypts with counter `1`,
/// and returns `(ciphertext, tag)`.
pub fn chacha20_poly1305_seal(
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

/// Authenticates and decrypts `ciphertext` using RFC 8439 `AEAD_CHACHA20_POLY1305`.
///
/// Verifies the Poly1305 tag in constant time before decrypting so unauthenticated
/// plaintext is never released.
pub fn chacha20_poly1305_open(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_fips_vectors() {
        let cases = [
            (
                b"".as_slice(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc".as_slice(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".as_slice(),
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ];
        for (input, want) in cases {
            assert_eq!(sha256_hex(input), want);
        }
        // Long streaming input crossing multiple 64-byte blocks.
        let mut h = Sha256::new();
        for _ in 0..1000 {
            h.update(&[b'a'; 1000]);
        }
        assert_eq!(
            hex_encode(&h.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn test_hmac_sha256_rfc4231_vectors() {
        // Test Case 1
        let k1 = [0x0bu8; 20];
        assert_eq!(
            hmac_sha256_hex(&k1, b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Test Case 2
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Long key > 64 bytes (Test Case 6)
        let k6 = [0xaau8; 131];
        assert_eq!(
            hmac_sha256_hex(
                &k6,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn test_constant_time_eq_and_token() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abc", b"abcd"));

        let t1 = generate_capability_token().expect("token 1");
        let t2 = generate_capability_token().expect("token 2");
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert_ne!(t1, t2);
        assert!(t1.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_sha256_file() {
        let dir = std::env::temp_dir().join(format!(
            "gshell-crypto-test-{}",
            generate_capability_token().expect("rand")
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("sample.bin");
        std::fs::write(&path, b"abc").expect("write");
        let digest = sha256_file(&path).expect("sha256_file");
        std::fs::remove_dir_all(&dir).expect("cleanup");
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    fn decode_hex_vec(hex: &str) -> Vec<u8> {
        let b = hex.as_bytes();
        let mut out = Vec::with_capacity(b.len() / 2);
        for i in (0..b.len()).step_by(2) {
            let hi = hex_nibble(b[i]).expect("hi");
            let lo = hex_nibble(b[i + 1]).expect("lo");
            out.push((hi << 4) | lo);
        }
        out
    }

    #[test]
    fn test_hkdf_sha256_rfc5869_vector() {
        let ikm = [0x0bu8; 22];
        let salt = decode_hex_vec("000102030405060708090a0b0c");
        let info = decode_hex_vec("f0f1f2f3f4f5f6f7f8f9");
        let prk = hkdf_sha256_extract(&salt, &ikm);
        assert_eq!(
            hex_encode(&prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let okm = hkdf_sha256_expand(&prk, &info, 42).expect("expand");
        assert_eq!(
            hex_encode(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
        assert!(hkdf_sha256_expand(&prk, &info, 255 * 32 + 1).is_err());
    }

    #[test]
    fn test_chacha20_poly1305_rfc8439_vectors_and_tamper() {
        // RFC 8439 Section 2.3.2 block function vector.
        let key_vec =
            decode_hex_vec("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_vec);
        let nonce_vec = decode_hex_vec("000000090000004a00000000");
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&nonce_vec);
        let block = chacha20_block(&key, 1, &nonce);
        assert_eq!(hex_encode(&block[..16]), "10f1e7e4d13b5915500fdd1fa32071c4");
        assert_eq!(hex_encode(&block[56..64]), "cbd083e8a2503c4e");

        // RFC 8439 Section 2.4.2 encryption vector (Sunscreen).
        let nonce2_vec = decode_hex_vec("000000000000004a00000000");
        let mut nonce2 = [0u8; 12];
        nonce2.copy_from_slice(&nonce2_vec);
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut ct2 = pt.to_vec();
        chacha20_xor(&key, 1, &nonce2, &mut ct2);
        assert_eq!(hex_encode(&ct2[..16]), "6e2e359a2568f98041ba0728dd0d6981");

        // RFC 8439 Section 2.5.2 Poly1305 vector.
        let poly_key_vec =
            decode_hex_vec("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        let mut poly_key = [0u8; 32];
        poly_key.copy_from_slice(&poly_key_vec);
        let mac = poly1305_mac(&poly_key, b"Cryptographic Forum Research Group");
        assert_eq!(hex_encode(&mac), "a8061dc1305136c6c22b8baf0c0127a9");

        // RFC 8439 Section 2.8.2 AEAD vector.
        let aead_key_vec =
            decode_hex_vec("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let mut aead_key = [0u8; 32];
        aead_key.copy_from_slice(&aead_key_vec);
        let aead_nonce_vec = decode_hex_vec("070000004041424344454647");
        let mut aead_nonce = [0u8; 12];
        aead_nonce.copy_from_slice(&aead_nonce_vec);
        let aad = decode_hex_vec("50515253c0c1c2c3c4c5c6c7");
        let (ct, tag) = chacha20_poly1305_seal(&aead_key, &aead_nonce, &aad, pt);
        assert_eq!(hex_encode(&tag), "1ae10b594f09e26a7e902ecbd0600691");
        let opened = chacha20_poly1305_open(&aead_key, &aead_nonce, &aad, &ct, &tag)
            .expect("open valid AEAD");
        assert_eq!(opened.as_slice(), pt.as_slice());

        // Tampering with ciphertext, tag, or AAD must fail loudly.
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0x01;
        assert!(chacha20_poly1305_open(&aead_key, &aead_nonce, &aad, &bad_ct, &tag).is_err());
        let mut bad_tag = tag;
        bad_tag[15] ^= 0x80;
        assert!(chacha20_poly1305_open(&aead_key, &aead_nonce, &aad, &ct, &bad_tag).is_err());
        let mut bad_aad = aad.clone();
        bad_aad[0] ^= 0xff;
        assert!(chacha20_poly1305_open(&aead_key, &aead_nonce, &bad_aad, &ct, &tag).is_err());
    }

    #[test]
    fn test_derive_psk_bytes() {
        let tok = generate_capability_token().expect("tok");
        let raw = hex_decode_32(&tok).expect("decode 64-hex");
        assert_eq!(derive_psk_bytes(&tok), raw);
        assert_eq!(derive_psk_bytes("passphrase"), sha256(b"passphrase"));
    }
}
