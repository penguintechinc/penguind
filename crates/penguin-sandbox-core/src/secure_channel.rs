//! `GSHELL_ENC_V1` mutually authenticated ChaCha20-Poly1305 encrypted byte stream.
//!
//! Performs a mutual HMAC-SHA256 challenge-response handshake, derives distinct
//! directional keys via HKDF-SHA256, and frames all traffic as sequence-bound
//! `AEAD_CHACHA20_POLY1305` records with authenticated EOF markers.

use crate::crypto::{
    chacha20_poly1305_open, chacha20_poly1305_seal, constant_time_eq, derive_psk_bytes,
    hkdf_sha256_expand, hkdf_sha256_extract, hmac_sha256, random_bytes_32,
};
use std::fmt;
use std::io::{self, Read, Write};

const MAGIC: [u8; 4] = *b"GSH1";
const ERR_MAGIC: [u8; 4] = *b"GERR";
const MAX_FRAME_PLAINTEXT: usize = 16 * 1024;
const TAG_LEN: usize = 16;

/// Domain-separated channel purpose enforced during the `GSHELL_ENC_V1` handshake.
///
/// Prevents a key or transcript from one socket role from being replayed on another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelPurpose {
    /// Host control IPC socket (`gshelld.sock`).
    Control,
    /// Per-sandbox HTTP `CONNECT` egress proxy (`egress.sock` or TCP).
    Egress,
    /// Host-side `penguintech-safe-fetch` MCP stdio tunnel (`mcp.sock` or TCP).
    McpSafeFetch,
    /// Multiplexed host MCP gateway tunnel (`mcp-gateway.sock` or TCP) for `mcp_servers:`.
    McpGateway,
    /// Host-side git commit/tag signing proxy tunnel (`git-sign.sock` or TCP).
    GitSign,
    /// Host-side Kubernetes API proxy tunnel (`kube.sock` or TCP).
    KubeProxy,
    /// Host-side allowlisted Orca bot runtime RPC proxy (`orca-bot-rpc.sock` or TCP).
    OrcaBotRpc,
    /// Host-side Orca bot MCP execution bridge (`orca-bot-mcp.sock` or TCP).
    OrcaBotMcp,
    /// Host-side HTTPS git credential proxy (`git-cred.sock` or TCP).
    GitCred,
}

impl ChannelPurpose {
    /// Returns the single-byte wire identifier for this channel purpose.
    fn wire_byte(self) -> u8 {
        match self {
            Self::Control => 0x01,
            Self::Egress => 0x02,
            Self::McpSafeFetch => 0x03,
            Self::McpGateway => 0x04,
            Self::GitSign => 0x05,
            Self::KubeProxy => 0x06,
            Self::OrcaBotRpc => 0x07,
            Self::OrcaBotMcp => 0x08,
            Self::GitCred => 0x09,
        }
    }

    /// Returns the domain separation label mixed into handshake HMACs and HKDF info.
    fn domain(self) -> &'static [u8] {
        match self {
            Self::Control => b"gshell-control-ipc-v1",
            Self::Egress => b"gshell-egress-tunnel-v1",
            Self::McpSafeFetch => b"gshell-mcp-safe-fetch-v1",
            Self::McpGateway => b"gshell-mcp-gateway-v1",
            Self::GitSign => b"gshell-git-sign-v1",
            Self::KubeProxy => b"gshell-kube-proxy-v1",
            Self::OrcaBotRpc => b"gshell-orca-bot-rpc-v1",
            Self::OrcaBotMcp => b"gshell-orca-bot-mcp-v1",
            Self::GitCred => b"gshell-git-cred-v1",
        }
    }
}

/// Errors returned during the `GSHELL_ENC_V1` mutual authentication handshake.
///
/// Distinguishes non-protocol/plaintext peers (`InvalidMagic`) from failed proofs
/// (`AuthFailed`) and transport errors (`Io`).
#[derive(Debug)]
pub enum HandshakeError {
    /// First four wire bytes did not match `b"GSH1"`.
    InvalidMagic([u8; 4]),
    /// Purpose byte, reserved bytes, or HMAC proof failed validation.
    AuthFailed(String),
    /// Underlying socket read/write failure or CSPRNG error.
    Io(io::Error),
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(bytes) => {
                write!(f, "invalid GSHELL_ENC_V1 magic: {:02x?}", bytes)
            }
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

/// Builds the 12-byte AEAD nonce from a 4-byte directional IV prefix and 64-bit sequence.
fn build_nonce(iv_prefix: &[u8; 4], seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(iv_prefix);
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

/// Builds the 12-byte sequence- and length-bound AAD authenticated with each record.
fn build_aad(seq: u64, plaintext_len: u32) -> [u8; 12] {
    let mut aad = [0u8; 12];
    aad[0..8].copy_from_slice(&seq.to_be_bytes());
    aad[8..12].copy_from_slice(&plaintext_len.to_be_bytes());
    aad
}

/// Computes the client hello HMAC proof binding domain, purpose, and client nonce.
fn compute_client_proof(
    psk: &[u8; 32],
    purpose: ChannelPurpose,
    client_nonce: &[u8; 32],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(purpose.domain().len() + 14 + 1 + 32);
    msg.extend_from_slice(purpose.domain());
    msg.extend_from_slice(b"|client-hello|");
    msg.push(purpose.wire_byte());
    msg.extend_from_slice(client_nonce);
    hmac_sha256(psk, &msg)
}

/// Computes the server hello HMAC proof binding domain, purpose, and both nonces.
fn compute_server_proof(
    psk: &[u8; 32],
    purpose: ChannelPurpose,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(purpose.domain().len() + 14 + 1 + 64);
    msg.extend_from_slice(purpose.domain());
    msg.extend_from_slice(b"|server-hello|");
    msg.push(purpose.wire_byte());
    msg.extend_from_slice(client_nonce);
    msg.extend_from_slice(server_nonce);
    hmac_sha256(psk, &msg)
}

/// Directional session key pair derived via HKDF-SHA256 from both handshake nonces.
struct SessionKeys {
    c2s_key: [u8; 32],
    s2c_key: [u8; 32],
    c2s_iv: [u8; 4],
    s2c_iv: [u8; 4],
}

/// Derives distinct client-to-server and server-to-client ChaCha20-Poly1305 keys.
fn derive_session_keys(
    psk: &[u8; 32],
    purpose: ChannelPurpose,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> Result<SessionKeys, HandshakeError> {
    let mut salt = [0u8; 64];
    salt[0..32].copy_from_slice(client_nonce);
    salt[32..64].copy_from_slice(server_nonce);

    let mut info = Vec::with_capacity(purpose.domain().len() + 14 + 1);
    info.extend_from_slice(purpose.domain());
    info.extend_from_slice(b"|session-keys|");
    info.push(purpose.wire_byte());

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

/// Authenticated decrypting reader over a `GSHELL_ENC_V1` framed byte stream.
///
/// Rejects tampered frames, sequence reordering, and unauthenticated truncation
/// (requiring an authenticated zero-length EOF record).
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
    /// Creates a new decrypting reader starting at sequence number `0`.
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

    /// Returns a mutable reference to the underlying stream handle.
    pub fn inner_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Consumes the wrapper and returns the underlying stream handle.
    pub fn into_inner(self) -> R {
        self.inner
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

/// Authenticated encrypting writer over a `GSHELL_ENC_V1` framed byte stream.
///
/// Chunks writes into frames up to `MAX_FRAME_PLAINTEXT` bytes and emits an
/// authenticated zero-length EOF frame via [`finish`](Self::finish).
pub struct SecureWriter<W> {
    inner: W,
    key: [u8; 32],
    iv_prefix: [u8; 4],
    seq: u64,
    finished: bool,
}

impl<W> SecureWriter<W> {
    /// Creates a new encrypting writer starting at sequence number `0`.
    fn new(inner: W, key: [u8; 32], iv_prefix: [u8; 4]) -> Self {
        Self {
            inner,
            key,
            iv_prefix,
            seq: 0,
            finished: false,
        }
    }

    /// Returns a mutable reference to the underlying stream handle.
    pub fn inner_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    /// Consumes the wrapper and returns the underlying stream handle.
    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> SecureWriter<W> {
    /// Encrypts and writes a single framed record to the underlying stream.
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

    /// Writes the authenticated zero-length EOF marker and flushes the stream.
    ///
    /// Idempotent when invoked more than once on the same writer.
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
/// Sends `ClientHello` with a CSPRNG nonce and HMAC proof, verifies `ServerHello`
/// in constant time, and returns directional AEAD reader/writer halves.
pub fn client_handshake<S>(
    mut reader_half: S,
    mut writer_half: S,
    secret: &str,
    purpose: ChannelPurpose,
) -> Result<(SecureReader<S>, SecureWriter<S>), HandshakeError>
where
    S: Read + Write,
{
    let psk = derive_psk_bytes(secret);
    let client_nonce = random_bytes_32()?;
    let client_proof = compute_client_proof(&psk, purpose, &client_nonce);

    let mut hello = [0u8; 72];
    hello[0..4].copy_from_slice(&MAGIC);
    hello[4] = purpose.wire_byte();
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

    let expected_server = compute_server_proof(&psk, purpose, &client_nonce, &server_nonce);
    if !constant_time_eq(&server_proof, &expected_server) {
        return Err(HandshakeError::AuthFailed(
            "server HMAC proof mismatch".to_string(),
        ));
    }

    let keys = derive_session_keys(&psk, purpose, &client_nonce, &server_nonce)?;
    Ok((
        SecureReader::new(reader_half, keys.s2c_key, keys.s2c_iv),
        SecureWriter::new(writer_half, keys.c2s_key, keys.c2s_iv),
    ))
}

/// Runs the server side of the `GSHELL_ENC_V1` mutual handshake.
///
/// Reads the 4-byte magic first so plaintext peers fail immediately with
/// [`HandshakeError::InvalidMagic`], verifies the client HMAC proof, replies
/// with `ServerHello`, and returns directional AEAD reader/writer halves.
pub fn server_handshake<S>(
    mut reader_half: S,
    mut writer_half: S,
    secret: &str,
    purpose: ChannelPurpose,
) -> Result<(SecureReader<S>, SecureWriter<S>), HandshakeError>
where
    S: Read + Write,
{
    let mut magic = [0u8; 4];
    reader_half.read_exact(&mut magic)?;
    if magic != MAGIC {
        return Err(HandshakeError::InvalidMagic(magic));
    }

    let mut rest = [0u8; 68];
    reader_half.read_exact(&mut rest)?;
    if rest[0] != purpose.wire_byte() || rest[1..4] != [0, 0, 0] {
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
    let expected_client = compute_client_proof(&psk, purpose, &client_nonce);
    if !constant_time_eq(&client_proof, &expected_client) {
        let _ = writer_half.write_all(&ERR_MAGIC);
        let _ = writer_half.flush();
        return Err(HandshakeError::AuthFailed(
            "client HMAC proof mismatch".to_string(),
        ));
    }

    let server_nonce = random_bytes_32()?;
    let server_proof = compute_server_proof(&psk, purpose, &client_nonce, &server_nonce);
    let mut reply = [0u8; 68];
    reply[0..4].copy_from_slice(&MAGIC);
    reply[4..36].copy_from_slice(&server_nonce);
    reply[36..68].copy_from_slice(&server_proof);
    writer_half.write_all(&reply)?;
    writer_half.flush()?;

    let keys = derive_session_keys(&psk, purpose, &client_nonce, &server_nonce)?;
    Ok((
        SecureReader::new(reader_half, keys.c2s_key, keys.c2s_iv),
        SecureWriter::new(writer_half, keys.s2c_key, keys.s2c_iv),
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::crypto::generate_capability_token;
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    #[test]
    fn test_encrypted_channel_large_roundtrip_and_eof() {
        let secret = generate_capability_token().expect("secret");
        let (c_sock, s_sock) = UnixStream::pair().expect("pair");
        let c_secret = secret.clone();
        let s_secret = secret;

        let payload: Vec<u8> = (0..(MAX_FRAME_PLAINTEXT * 2 + 137))
            .map(|i| (i % 251) as u8)
            .collect();
        let payload_srv = payload.clone();

        let srv = std::thread::spawn(move || {
            let s_wr = s_sock.try_clone().expect("clone s");
            let (mut rd, mut wr) =
                server_handshake(s_sock, s_wr, &s_secret, ChannelPurpose::Control)
                    .expect("server handshake");
            let mut got = Vec::new();
            rd.read_to_end(&mut got).expect("server read");
            assert_eq!(got, payload_srv);
            wr.write_all(b"secret-reply-payload").expect("server write");
            wr.finish().expect("server finish");
            let _ = wr.inner_mut().shutdown(Shutdown::Write);
        });

        let c_wr = c_sock.try_clone().expect("clone c");
        let (mut rd, mut wr) = client_handshake(c_sock, c_wr, &c_secret, ChannelPurpose::Control)
            .expect("client handshake");
        wr.write_all(&payload).expect("client write");
        wr.finish().expect("client finish");
        let _ = wr.inner_mut().shutdown(Shutdown::Write);

        let mut reply = String::new();
        rd.read_to_string(&mut reply).expect("client read");
        assert_eq!(reply, "secret-reply-payload");
        srv.join().expect("join");
    }

    #[test]
    fn test_rejects_wrong_secret_and_plaintext_magic() {
        let (c_sock, s_sock) = UnixStream::pair().expect("pair");
        let srv = std::thread::spawn(move || {
            let s_wr = s_sock.try_clone().expect("clone s");
            let res = server_handshake(s_sock, s_wr, "server-secret", ChannelPurpose::Egress);
            assert!(matches!(res, Err(HandshakeError::AuthFailed(_))));
        });
        let c_wr = c_sock.try_clone().expect("clone c");
        let res = client_handshake(c_sock, c_wr, "wrong-secret", ChannelPurpose::Egress);
        assert!(matches!(res, Err(HandshakeError::InvalidMagic(ERR_MAGIC))));
        srv.join().expect("join");

        // Plaintext HTTP bytes must fail immediately with InvalidMagic.
        let (mut c_plain, s_plain) = UnixStream::pair().expect("pair plain");
        let srv2 = std::thread::spawn(move || {
            let s_wr = s_plain.try_clone().expect("clone s2");
            let res = server_handshake(s_plain, s_wr, "sec", ChannelPurpose::Egress);
            assert!(matches!(res, Err(HandshakeError::InvalidMagic(m)) if &m == b"CONN"));
        });
        c_plain.write_all(b"CONN").expect("write 4 bytes");
        srv2.join().expect("join2");
    }

    #[test]
    fn test_wire_confidentiality_tamper_and_truncation() {
        let needle = b"TOP-SECRET-TOKEN-VALUE-998877";
        let mut wire = Vec::new();
        let key = [0x42u8; 32];
        let iv = [0x11, 0x22, 0x33, 0x44];
        {
            let mut writer = SecureWriter::new(&mut wire, key, iv);
            writer.write_all(needle).expect("write");
            writer.finish().expect("finish");
        }
        assert!(
            !wire.windows(needle.len()).any(|w| w == needle),
            "plaintext leaked onto wire"
        );

        // Tampered ciphertext byte must fail.
        let mut tampered = wire.clone();
        tampered[6] ^= 0x01;
        let mut rd = SecureReader::new(io::Cursor::new(tampered), key, iv);
        let mut out = Vec::new();
        assert!(rd.read_to_end(&mut out).is_err());

        // Dropping the authenticated EOF frame must trigger UnexpectedEof.
        let truncated = wire[..wire.len() - (4 + TAG_LEN)].to_vec();
        let mut rd_trunc = SecureReader::new(io::Cursor::new(truncated), key, iv);
        let mut out_trunc = Vec::new();
        let err = rd_trunc
            .read_to_end(&mut out_trunc)
            .expect_err("expected truncation error");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn test_mcp_safe_fetch_purpose_roundtrip_and_domain_separation() {
        let secret = generate_capability_token().expect("secret");
        let (c_sock, s_sock) = UnixStream::pair().expect("pair");
        let c_secret = secret.clone();
        let s_secret = secret.clone();

        let srv = std::thread::spawn(move || {
            let s_wr = s_sock.try_clone().expect("clone s");
            let (mut rd, mut wr) =
                server_handshake(s_sock, s_wr, &s_secret, ChannelPurpose::McpSafeFetch)
                    .expect("mcp server handshake");
            let mut got = Vec::new();
            rd.read_to_end(&mut got).expect("mcp read");
            assert_eq!(got, b"{\"method\":\"initialize\"}\n");
            wr.write_all(b"{\"result\":\"ok\"}\n").expect("mcp write");
            wr.finish().expect("mcp finish");
            let _ = wr.inner_mut().shutdown(Shutdown::Write);
        });

        let c_wr = c_sock.try_clone().expect("clone c");
        let (mut rd, mut wr) =
            client_handshake(c_sock, c_wr, &c_secret, ChannelPurpose::McpSafeFetch)
                .expect("mcp client handshake");
        wr.write_all(b"{\"method\":\"initialize\"}\n")
            .expect("client write");
        wr.finish().expect("client finish");
        let _ = wr.inner_mut().shutdown(Shutdown::Write);

        let mut reply = String::new();
        rd.read_to_string(&mut reply).expect("client read");
        assert_eq!(reply, "{\"result\":\"ok\"}\n");
        srv.join().expect("join");

        // Egress purpose must be rejected by an McpSafeFetch server listener.
        let (c2, s2) = UnixStream::pair().expect("pair2");
        let srv_secret = secret.clone();
        let srv2 = std::thread::spawn(move || {
            let s_wr = s2.try_clone().expect("clone s2");
            let res = server_handshake(s2, s_wr, &srv_secret, ChannelPurpose::McpSafeFetch);
            assert!(matches!(res, Err(HandshakeError::AuthFailed(_))));
        });
        let c2_wr = c2.try_clone().expect("clone c2");
        let err = client_handshake(c2, c2_wr, &secret, ChannelPurpose::Egress);
        assert!(matches!(err, Err(HandshakeError::InvalidMagic(ERR_MAGIC))));
        srv2.join().expect("join2");

        // McpSafeFetch must also be rejected by an McpGateway server listener.
        let (c3, s3) = UnixStream::pair().expect("pair3");
        let srv_secret3 = secret.clone();
        let srv3 = std::thread::spawn(move || {
            let s_wr = s3.try_clone().expect("clone s3");
            let res = server_handshake(s3, s_wr, &srv_secret3, ChannelPurpose::McpGateway);
            assert!(matches!(res, Err(HandshakeError::AuthFailed(_))));
        });
        let c3_wr = c3.try_clone().expect("clone c3");
        let err3 = client_handshake(c3, c3_wr, &secret, ChannelPurpose::McpSafeFetch);
        assert!(matches!(err3, Err(HandshakeError::InvalidMagic(ERR_MAGIC))));
        srv3.join().expect("join3");
    }
}
