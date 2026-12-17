//! Pure-Rust local ECC P-256 CA and leaf TLS provisioning (`rcgen` + `rustls` +
//! `aws-lc-rs` + `webpki-roots`) for `penguin-module-aa` WSS edge transport.
//!
//! Private keys are held zeroized in memory (`Zeroizing<String>`) and stored via
//! `host.secrets()` when a [`SecretStore`] is provided, or `0600` files under
//! `<data_dir>/tls` for hermetic local testing.

use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use penguin_sdk::{SecretError, SecretStore};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::RootCertStore;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

use crate::edge::error::EdgeError;
use crate::edge::paths::{ensure_private_dir, write_private_atomic, write_public_atomic};

const CA_VALIDITY_DAYS: i64 = 365;
const LEAF_VALIDITY_DAYS: i64 = 90;
const LEAF_MAX_REUSE_AGE: Duration = Duration::from_secs(60 * 24 * 60 * 60);

/// Secret store key for the local edge CA private key PEM.
pub const SECRET_EDGE_CA_KEY: &str = "edge_ca_key_pem";

/// Secret store key for the local edge leaf private key PEM.
pub const SECRET_EDGE_LEAF_KEY: &str = "edge_leaf_key_pem";

/// Resolved TLS material for the local AA WSS edge listener.
#[derive(Clone)]
pub struct EdgeTlsMaterial {
    /// Local CA public certificate PEM path (`0644`).
    pub ca_cert_path: PathBuf,
    /// Server leaf certificate PEM path (`0644`).
    pub cert_path: PathBuf,
    /// Server leaf private key PEM held zeroized in process memory.
    pub leaf_key_pem: Zeroizing<String>,
}

impl fmt::Debug for EdgeTlsMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdgeTlsMaterial")
            .field("ca_cert_path", &self.ca_cert_path)
            .field("cert_path", &self.cert_path)
            .field("leaf_key_pem", &"[REDACTED]")
            .finish()
    }
}

/// Installs the process-wide `rustls` `aws-lc-rs` crypto provider once.
pub fn ensure_rustls_crypto_provider() {
    static PROVIDER_READY: OnceLock<()> = OnceLock::new();
    PROVIDER_READY.get_or_init(|| {
        let _ = aws_lc_rs::default_provider().install_default();
    });
}

/// Ensures local ECC P-256 CA + leaf TLS material exists under `tls_dir`,
/// storing private keys inside `host.secrets()` (`SecretStore`) so no private
/// key PEM ever touches disk.
pub async fn ensure_edge_tls_material_with_secrets(
    tls_dir: &Path,
    secrets: &dyn SecretStore,
    extra_san_ips: &[IpAddr],
) -> Result<EdgeTlsMaterial, EdgeError> {
    ensure_rustls_crypto_provider();
    ensure_private_dir(tls_dir)?;

    let ca_cert_path = tls_dir.join("edge-ca.pem");
    let cert_path = tls_dir.join("edge-cert.pem");

    let ca_key_pem = match load_secret_string(secrets, SECRET_EDGE_CA_KEY).await? {
        Some(pem) if ca_cert_path.exists() && KeyPair::from_pem(&pem).is_ok() => pem,
        _ => {
            let (ca_cert_pem, new_ca_key) = generate_local_ca()?;
            secrets
                .set(SECRET_EDGE_CA_KEY, new_ca_key.as_bytes())
                .await
                .map_err(|err| EdgeError::Tls(format!("failed storing edge CA key: {err}")))?;
            write_public_atomic(&ca_cert_path, ca_cert_pem.as_bytes())?;
            new_ca_key
        }
    };

    let existing_leaf = if extra_san_ips.is_empty()
        && cert_path.exists()
        && is_fresh_file(&cert_path, LEAF_MAX_REUSE_AGE)
    {
        match load_secret_string(secrets, SECRET_EDGE_LEAF_KEY).await? {
            Some(pem) if build_edge_tls_acceptor_from_pem(&cert_path, &pem).is_ok() => Some(pem),
            _ => None,
        }
    } else {
        None
    };

    let leaf_key_pem = match existing_leaf {
        Some(pem) => pem,
        None => {
            let ca_key = KeyPair::from_pem(&ca_key_pem)
                .map_err(|err| EdgeError::Tls(format!("invalid edge CA private key: {err}")))?;
            let ca_params = local_ca_params()?;
            let issuer = Issuer::new(ca_params, ca_key);
            let (leaf_cert_pem, new_leaf_key) = generate_leaf_cert(&issuer, extra_san_ips)?;
            secrets
                .set(SECRET_EDGE_LEAF_KEY, new_leaf_key.as_bytes())
                .await
                .map_err(|err| EdgeError::Tls(format!("failed storing edge leaf key: {err}")))?;
            write_public_atomic(&cert_path, leaf_cert_pem.as_bytes())?;
            new_leaf_key
        }
    };

    Ok(EdgeTlsMaterial {
        ca_cert_path,
        cert_path,
        leaf_key_pem,
    })
}

/// Ensures local ECC P-256 CA + leaf TLS material exists under `tls_dir` using
/// `0600` local key files (convenience helper for hermetic unit/integration tests).
pub fn ensure_edge_tls_material_in_dir(
    tls_dir: &Path,
    extra_san_ips: &[IpAddr],
) -> Result<EdgeTlsMaterial, EdgeError> {
    ensure_rustls_crypto_provider();
    ensure_private_dir(tls_dir)?;

    let ca_cert_path = tls_dir.join("edge-ca.pem");
    let ca_key_path = tls_dir.join("edge-ca.key");
    let cert_path = tls_dir.join("edge-cert.pem");
    let key_path = tls_dir.join("edge-key.pem");

    let ca_key_pem = if ca_cert_path.exists() && ca_key_path.exists() {
        Zeroizing::new(fs::read_to_string(&ca_key_path)?)
    } else {
        let (cert_pem, key_pem) = generate_local_ca()?;
        write_public_atomic(&ca_cert_path, cert_pem.as_bytes())?;
        write_private_atomic(&ca_key_path, key_pem.as_bytes())?;
        key_pem
    };

    let reusable_leaf = if extra_san_ips.is_empty()
        && cert_path.exists()
        && key_path.exists()
        && is_fresh_file(&cert_path, LEAF_MAX_REUSE_AGE)
    {
        let disk_leaf = Zeroizing::new(fs::read_to_string(&key_path)?);
        if build_edge_tls_acceptor_from_pem(&cert_path, &disk_leaf).is_ok() {
            Some(disk_leaf)
        } else {
            None
        }
    } else {
        None
    };

    let leaf_key_pem = match reusable_leaf {
        Some(pem) => pem,
        None => {
            let ca_key = KeyPair::from_pem(&ca_key_pem)
                .map_err(|err| EdgeError::Tls(format!("invalid edge CA private key: {err}")))?;
            let ca_params = local_ca_params()?;
            let issuer = Issuer::new(ca_params, ca_key);
            let (leaf_cert_pem, new_leaf_key) = generate_leaf_cert(&issuer, extra_san_ips)?;
            write_public_atomic(&cert_path, leaf_cert_pem.as_bytes())?;
            write_private_atomic(&key_path, new_leaf_key.as_bytes())?;
            new_leaf_key
        }
    };

    Ok(EdgeTlsMaterial {
        ca_cert_path,
        cert_path,
        leaf_key_pem,
    })
}

async fn load_secret_string(
    secrets: &dyn SecretStore,
    key: &str,
) -> Result<Option<Zeroizing<String>>, EdgeError> {
    match secrets.get(key).await {
        Ok(bytes) => {
            let s = String::from_utf8(bytes)
                .map_err(|err| EdgeError::Tls(format!("secret {key} is not valid UTF-8: {err}")))?;
            Ok(Some(Zeroizing::new(s)))
        }
        Err(SecretError::NotFound) => Ok(None),
        Err(err) => Err(EdgeError::Tls(format!(
            "failed reading secret {key}: {err}"
        ))),
    }
}

fn is_fresh_file(path: &Path, max_age: Duration) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    let Ok(age) = modified.elapsed() else {
        return false;
    };
    age <= max_age
}

fn local_ca_params() -> Result<CertificateParams, EdgeError> {
    let now = OffsetDateTime::now_utc();
    let mut ca_params = CertificateParams::new(Vec::new())
        .map_err(|err| EdgeError::Tls(format!("failed building CA params: {err}")))?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Penguin AA Local Edge CA");
    ca_params.distinguished_name = dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.not_before = now - TimeDuration::minutes(5);
    ca_params.not_after = now + TimeDuration::days(CA_VALIDITY_DAYS);
    Ok(ca_params)
}

fn generate_local_ca() -> Result<(String, Zeroizing<String>), EdgeError> {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|err| EdgeError::Tls(format!("failed generating ECC P-256 CA key: {err}")))?;
    let ca_params = local_ca_params()?;
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|err| EdgeError::Tls(format!("failed self-signing edge CA cert: {err}")))?;
    let key_pem = Zeroizing::new(ca_key.serialize_pem());
    Ok((ca_cert.pem(), key_pem))
}

fn generate_leaf_cert(
    issuer: &Issuer<'_, KeyPair>,
    extra_san_ips: &[IpAddr],
) -> Result<(String, Zeroizing<String>), EdgeError> {
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|err| EdgeError::Tls(format!("failed generating ECC P-256 leaf key: {err}")))?;
    let now = OffsetDateTime::now_utc();

    let mut leaf_params = CertificateParams::new(vec![
        "localhost".to_string(),
        "host.openshell.internal".to_string(),
        "host.docker.internal".to_string(),
    ])
    .map_err(|err| EdgeError::Tls(format!("failed building leaf SAN params: {err}")))?;

    let mut san_ips: Vec<IpAddr> = vec![
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ];
    for ip in extra_san_ips {
        if !san_ips.contains(ip) {
            san_ips.push(*ip);
        }
    }
    for ip in san_ips {
        leaf_params.subject_alt_names.push(SanType::IpAddress(ip));
    }

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Penguin AA Edge Localhost");
    leaf_params.distinguished_name = dn;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.not_before = now - TimeDuration::minutes(5);
    leaf_params.not_after = now + TimeDuration::days(LEAF_VALIDITY_DAYS);

    let leaf_cert = leaf_params
        .signed_by(&leaf_key, issuer)
        .map_err(|err| EdgeError::Tls(format!("failed signing edge leaf cert: {err}")))?;
    let key_pem = Zeroizing::new(leaf_key.serialize_pem());
    Ok((leaf_cert.pem(), key_pem))
}

fn load_certificates(cert_path: &Path) -> Result<Vec<CertificateDer<'static>>, EdgeError> {
    if !cert_path.exists() {
        return Err(EdgeError::Tls(format!(
            "TLS certificate file does not exist: {}",
            cert_path.display()
        )));
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|err| {
            EdgeError::Tls(format!(
                "failed reading TLS cert {}: {err}",
                cert_path.display()
            ))
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| {
            EdgeError::Tls(format!(
                "invalid PEM cert in {}: {err}",
                cert_path.display()
            ))
        })?;
    if certs.is_empty() {
        return Err(EdgeError::Tls(format!(
            "no certificates found in {}",
            cert_path.display()
        )));
    }
    Ok(certs)
}

fn parse_private_key_pem(key_pem: &str) -> Result<PrivateKeyDer<'static>, EdgeError> {
    PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|err| EdgeError::Tls(format!("failed parsing TLS private key PEM: {err}")))
}

/// Builds a `tokio_rustls::TlsAcceptor` (`aws-lc-rs`, TLS 1.2/1.3) from cert path + in-memory key PEM.
pub fn build_edge_tls_acceptor_from_pem(
    cert_path: &Path,
    key_pem: &str,
) -> Result<TlsAcceptor, EdgeError> {
    ensure_rustls_crypto_provider();
    let certs = load_certificates(cert_path)?;
    let key = parse_private_key_pem(key_pem)?;
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|err| EdgeError::Tls(format!("TLS protocol error: {err}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| EdgeError::Tls(format!("invalid TLS cert/key pair: {err}")))?;
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

/// Builds a `tokio_rustls::TlsAcceptor` from resolved [`EdgeTlsMaterial`].
pub fn build_edge_tls_acceptor_from_material(
    material: &EdgeTlsMaterial,
) -> Result<TlsAcceptor, EdgeError> {
    build_edge_tls_acceptor_from_pem(&material.cert_path, &material.leaf_key_pem)
}

/// Builds a strict `tokio_rustls::TlsConnector` trusting `webpki-roots` plus an optional
/// local edge CA PEM (`ca_path`). Never disables certificate verification.
pub fn build_edge_tls_connector(ca_path: Option<&Path>) -> Result<TlsConnector, EdgeError> {
    ensure_rustls_crypto_provider();
    let mut root_store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    if let Some(path) = ca_path
        && path.exists()
    {
        for cert in load_certificates(path)? {
            root_store
                .add(cert)
                .map_err(|err| EdgeError::Tls(format!("invalid edge CA certificate: {err}")))?;
        }
    }
    let provider = Arc::new(aws_lc_rs::default_provider());
    let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|err| EdgeError::Tls(format!("TLS client protocol error: {err}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(client_cfg)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::InMemorySecretStore;

    #[tokio::test]
    async fn provisions_and_reuses_p256_tls_material_in_secret_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let secrets = InMemorySecretStore::default();

        let first = ensure_edge_tls_material_with_secrets(dir.path(), &secrets, &[])
            .await
            .expect("first provision");
        assert!(first.ca_cert_path.exists());
        assert!(first.cert_path.exists());
        assert!(!dir.path().join("edge-ca.key").exists());
        assert!(!dir.path().join("edge-key.pem").exists());

        let _acceptor = build_edge_tls_acceptor_from_material(&first).expect("acceptor builds");
        let _connector =
            build_edge_tls_connector(Some(&first.ca_cert_path)).expect("connector builds");

        let second = ensure_edge_tls_material_with_secrets(dir.path(), &secrets, &[])
            .await
            .expect("reuse provision");
        assert_eq!(first.leaf_key_pem.as_str(), second.leaf_key_pem.as_str());
    }
}
