//! Post-quantum hybrid key exchange for WireGuard using NIST FIPS 203
//! ML-KEM-1024 via `aws-lc-rs` (already in the workspace; zero `unsafe`,
//! zero `ring`, zero new crates).
//!
//! No static preshared key (PSK) is configured or persisted anywhere. On each
//! `connect` or `rotate`, the client generates a fresh ephemeral ML-KEM-1024
//! keypair, sends its public encapsulation key to the manager in HTTP headers
//! on `GET /api/v1/config`, decapsulates the manager's ciphertext, and mixes
//! the resulting 32-byte key (bound to both WireGuard Curve25519 public keys
//! via HKDF-SHA256) into WireGuard's `Noise_IKpsk2` PSK slot.

use std::fmt;

use aws_lc_rs::hkdf;
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, ML_KEM_1024};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::Key;

/// Wire identifier for the ML-KEM-1024 post-quantum KEM algorithm.
pub const PQ_KEM_ALGORITHM_NAME: &str = "ml-kem-1024";
/// Length of an ML-KEM-1024 encapsulation (public) key in bytes.
pub const PQ_KEM_PUBLIC_KEY_LEN: usize = 1568;
/// Length of an ML-KEM-1024 ciphertext in bytes.
pub const PQ_KEM_CIPHERTEXT_LEN: usize = 1568;
/// HTTP request header naming the client's offered PQ KEM algorithm.
pub const HEADER_KEM_ALGORITHM: &str = "x-penguin-kem-algorithm";
/// HTTP request header carrying the base64-encoded ephemeral KEM public key.
pub const HEADER_KEM_PUBLIC_KEY: &str = "x-penguin-kem-public-key";
/// Length of the HKDF-derived WireGuard `Noise_IKpsk2` session key in bytes.
const PQ_SESSION_KEY_LEN: usize = 32;
/// Domain-separation label for deriving the WireGuard session key.
const HKDF_INFO_LABEL: &[u8] = b"penguind-tobogganing-ml-kem-1024-v1";

/// Errors raised during ephemeral ML-KEM-1024 key generation, decapsulation,
/// or session-key derivation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PqError {
    /// Failed to generate an ephemeral ML-KEM-1024 keypair or export its
    /// encapsulation key.
    #[error("ML-KEM-1024 key generation failed")]
    KeyGen,
    /// The manager's ciphertext was not valid standard base64.
    #[error("invalid ML-KEM-1024 ciphertext base64: {0}")]
    InvalidBase64(String),
    /// The decoded ciphertext length did not match ML-KEM-1024 (1568 bytes).
    #[error("invalid ML-KEM-1024 ciphertext length {actual}, expected {expected}")]
    InvalidCiphertextLength { actual: usize, expected: usize },
    /// `aws-lc-rs` rejected the ciphertext during decapsulation.
    #[error("ML-KEM-1024 decapsulation failed")]
    Decapsulate,
    /// HKDF-SHA256 expansion of the shared secret failed.
    #[error("ML-KEM-1024 session key derivation failed")]
    KeyDerivation,
}

/// Ephemeral 32-byte post-quantum session key derived from ML-KEM-1024 and
/// bound to the client and server WireGuard public keys.
///
/// Populated exclusively by [`MlKemExchange::decapsulate`] — never loaded as
/// a static preshared key. Zeroized on drop and redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PqSessionKey([u8; PQ_SESSION_KEY_LEN]);

impl PqSessionKey {
    /// Borrows the derived 32-byte key for injection into WireGuard's
    /// `Noise_IKpsk2` slot.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; PQ_SESSION_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for PqSessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PqSessionKey(<redacted>)")
    }
}

/// One-shot ephemeral ML-KEM-1024 key exchange state.
///
/// Consumed by [`MlKemExchange::decapsulate`] so the decapsulation key cannot
/// accidentally be reused across sessions.
pub struct MlKemExchange {
    dk: DecapsulationKey,
    public_key_b64: String,
}

impl MlKemExchange {
    /// Generates a fresh ephemeral ML-KEM-1024 keypair using `aws-lc-rs`.
    pub fn generate() -> Result<Self, PqError> {
        let dk = DecapsulationKey::generate(&ML_KEM_1024).map_err(|_| PqError::KeyGen)?;
        let ek = dk.encapsulation_key().map_err(|_| PqError::KeyGen)?;
        let ek_bytes = ek.key_bytes().map_err(|_| PqError::KeyGen)?;
        if ek_bytes.as_ref().len() != PQ_KEM_PUBLIC_KEY_LEN {
            return Err(PqError::KeyGen);
        }
        let public_key_b64 = BASE64_STANDARD.encode(ek_bytes.as_ref());
        Ok(Self { dk, public_key_b64 })
    }

    /// Returns the wire identifier (`"ml-kem-1024"`).
    #[must_use]
    pub fn algorithm(&self) -> &'static str {
        PQ_KEM_ALGORITHM_NAME
    }

    /// Returns the standard base64-encoded encapsulation (public) key.
    #[must_use]
    pub fn public_key_base64(&self) -> &str {
        &self.public_key_b64
    }

    /// Consumes this exchange, decapsulates the manager's ML-KEM-1024
    /// ciphertext, and derives a [`PqSessionKey`] bound to both WireGuard
    /// Curve25519 public keys.
    pub fn decapsulate(
        self,
        ciphertext_b64: &str,
        client_wg_pk: &Key,
        server_wg_pk: &Key,
    ) -> Result<PqSessionKey, PqError> {
        let ct_bytes = BASE64_STANDARD
            .decode(ciphertext_b64.trim())
            .map_err(|err| PqError::InvalidBase64(err.to_string()))?;
        if ct_bytes.len() != PQ_KEM_CIPHERTEXT_LEN {
            return Err(PqError::InvalidCiphertextLength {
                actual: ct_bytes.len(),
                expected: PQ_KEM_CIPHERTEXT_LEN,
            });
        }
        let shared_secret = self
            .dk
            .decapsulate(Ciphertext::from(ct_bytes.as_slice()))
            .map_err(|_| PqError::Decapsulate)?;
        derive_pq_session_key(shared_secret.as_ref(), client_wg_pk, server_wg_pk)
    }
}

impl fmt::Debug for MlKemExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlKemExchange")
            .field("algorithm", &PQ_KEM_ALGORITHM_NAME)
            .finish_non_exhaustive()
    }
}

struct KeyLen32;

impl hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize {
        PQ_SESSION_KEY_LEN
    }
}

/// Derives a 32-byte WireGuard `Noise_IKpsk2` key from the ML-KEM-1024 shared
/// secret, salted with `client_wg_pk || server_wg_pk` and domain-separated by
/// [`HKDF_INFO_LABEL`].
fn derive_pq_session_key(
    shared_secret: &[u8],
    client_wg_pk: &Key,
    server_wg_pk: &Key,
) -> Result<PqSessionKey, PqError> {
    let mut salt_bytes = [0u8; 64];
    salt_bytes[..32].copy_from_slice(client_wg_pk.as_slice());
    salt_bytes[32..].copy_from_slice(server_wg_pk.as_slice());

    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt_bytes);
    let prk = salt.extract(shared_secret);
    let okm = prk
        .expand(&[HKDF_INFO_LABEL], KeyLen32)
        .map_err(|_| PqError::KeyDerivation)?;

    let mut out = [0u8; PQ_SESSION_KEY_LEN];
    okm.fill(&mut out).map_err(|_| PqError::KeyDerivation)?;
    Ok(PqSessionKey(out))
}

/// Simulates the manager's ML-KEM-1024 encapsulation step in tests using real
/// `aws-lc-rs` cryptography.
#[cfg(test)]
pub(crate) fn encapsulate_for_test(
    ek_b64: &str,
    client_wg_pk: &Key,
    server_wg_pk: &Key,
) -> (String, PqSessionKey) {
    use aws_lc_rs::kem::EncapsulationKey;

    let ek_bytes = BASE64_STANDARD.decode(ek_b64).expect("valid ek base64");
    let ek = EncapsulationKey::new(&ML_KEM_1024, &ek_bytes).expect("valid ML-KEM-1024 ek");
    let (ciphertext, shared_secret) = ek.encapsulate().expect("encapsulate succeeds");
    let ct_b64 = BASE64_STANDARD.encode(ciphertext.as_ref());
    let key = derive_pq_session_key(shared_secret.as_ref(), client_wg_pk, server_wg_pk)
        .expect("derive session key");
    (ct_b64, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_kem_1024_round_trip_agrees_on_session_key() {
        let client_wg_pk = Key::generate().public_key();
        let server_wg_pk = Key::generate().public_key();

        let exchange = MlKemExchange::generate().expect("generate succeeds");
        assert_eq!(exchange.algorithm(), PQ_KEM_ALGORITHM_NAME);
        let decoded_ek = BASE64_STANDARD
            .decode(exchange.public_key_base64())
            .unwrap();
        assert_eq!(decoded_ek.len(), PQ_KEM_PUBLIC_KEY_LEN);

        let (ct_b64, server_key) =
            encapsulate_for_test(exchange.public_key_base64(), &client_wg_pk, &server_wg_pk);
        let decoded_ct = BASE64_STANDARD.decode(&ct_b64).unwrap();
        assert_eq!(decoded_ct.len(), PQ_KEM_CIPHERTEXT_LEN);

        let client_key = exchange
            .decapsulate(&ct_b64, &client_wg_pk, &server_wg_pk)
            .expect("decapsulate succeeds");
        assert_eq!(client_key, server_key);
    }

    #[test]
    fn derived_key_is_bound_to_both_wireguard_public_keys() {
        let shared = [0x42u8; 32];
        let c1 = Key::new([0x01; 32]);
        let c2 = Key::new([0x02; 32]);
        let s1 = Key::new([0x03; 32]);
        let s2 = Key::new([0x04; 32]);

        let base = derive_pq_session_key(&shared, &c1, &s1).unwrap();
        let swapped_client = derive_pq_session_key(&shared, &c2, &s1).unwrap();
        let swapped_server = derive_pq_session_key(&shared, &c1, &s2).unwrap();
        let reversed = derive_pq_session_key(&shared, &s1, &c1).unwrap();

        assert_ne!(base, swapped_client);
        assert_ne!(base, swapped_server);
        assert_ne!(base, reversed);
    }

    #[test]
    fn decapsulate_rejects_malformed_base64_and_wrong_length() {
        let client_wg_pk = Key::generate().public_key();
        let server_wg_pk = Key::generate().public_key();

        let ex1 = MlKemExchange::generate().unwrap();
        assert!(matches!(
            ex1.decapsulate("not!valid!base64", &client_wg_pk, &server_wg_pk),
            Err(PqError::InvalidBase64(_))
        ));

        let ex2 = MlKemExchange::generate().unwrap();
        let short_ct = BASE64_STANDARD.encode([0u8; 32]);
        assert!(matches!(
            ex2.decapsulate(&short_ct, &client_wg_pk, &server_wg_pk),
            Err(PqError::InvalidCiphertextLength {
                actual: 32,
                expected: PQ_KEM_CIPHERTEXT_LEN,
            })
        ));
    }

    #[test]
    fn tampered_ciphertext_implicitly_rejects_to_a_different_key() {
        let client_wg_pk = Key::generate().public_key();
        let server_wg_pk = Key::generate().public_key();

        let exchange = MlKemExchange::generate().unwrap();
        let (ct_b64, server_key) =
            encapsulate_for_test(exchange.public_key_base64(), &client_wg_pk, &server_wg_pk);
        let mut ct_bytes = BASE64_STANDARD.decode(&ct_b64).unwrap();
        ct_bytes[0] ^= 0xff;
        let tampered_b64 = BASE64_STANDARD.encode(&ct_bytes);

        let client_key = exchange
            .decapsulate(&tampered_b64, &client_wg_pk, &server_wg_pk)
            .expect("FIPS 203 implicit rejection returns a pseudorandom secret");
        assert_ne!(client_key, server_key);
    }

    #[test]
    fn debug_redacts_session_key_and_exchange() {
        let key = PqSessionKey([0xaa; PQ_SESSION_KEY_LEN]);
        let dbg = format!("{key:?}");
        assert_eq!(dbg, "PqSessionKey(<redacted>)");
        assert!(!dbg.contains("aa"));

        let exchange = MlKemExchange::generate().unwrap();
        let ex_dbg = format!("{exchange:?}");
        assert!(ex_dbg.contains("ml-kem-1024"));
        assert!(!ex_dbg.contains(exchange.public_key_base64()));
    }
}
