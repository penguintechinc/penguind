//! TLS bootstrap for [`crate::GazerClient`], using the workspace's pinned
//! `aws-lc-rs` crypto provider and `webpki-roots`, plus optional custom PEM CA
//! certificates.

use std::path::Path;
use std::sync::OnceLock;

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::{ClientConfig, RootCertStore};

use crate::error::GazerError;

/// Installs the `aws-lc-rs` crypto provider as the process default once.
fn ensure_crypto_provider_installed() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Builds a `rustls::ClientConfig` with `webpki-roots` and any extra PEM CA
/// certificates from `ca_cert_path`.
pub(crate) fn build_tls_config(ca_cert_path: Option<&Path>) -> Result<ClientConfig, GazerError> {
    ensure_crypto_provider_installed();

    let mut root_store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };

    if let Some(path) = ca_cert_path {
        let iter = CertificateDer::pem_file_iter(path).map_err(|err| {
            GazerError::Setup(format!("read CA cert file '{}': {err}", path.display()))
        })?;
        for cert_res in iter {
            let cert = cert_res.map_err(|err| {
                GazerError::Setup(format!("parse CA cert '{}': {err}", path.display()))
            })?;
            root_store.add(cert).map_err(|err| {
                GazerError::Setup(format!("add CA cert '{}': {err}", path.display()))
            })?;
        }
    }

    Ok(ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_tls_config_without_ca_path_succeeds() {
        build_tls_config(None).expect("default TLS config");
        build_tls_config(None).expect("idempotent provider install");
    }

    #[test]
    fn build_tls_config_missing_ca_path_fails_loudly() {
        let err = build_tls_config(Some(Path::new("/nonexistent/gazer-ca.pem")))
            .expect_err("missing CA path must fail");
        assert!(matches!(err, GazerError::Setup(_)));
    }
}
