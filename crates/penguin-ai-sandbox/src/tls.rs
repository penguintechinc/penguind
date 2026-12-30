//! TLS configuration for the runtime asset downloader in [`crate::installer`]:
//! installs the workspace-pinned `aws-lc-rs` crypto provider and builds a
//! `webpki-roots` root certificate store.

use std::sync::OnceLock;

use rustls::{ClientConfig, RootCertStore};

fn ensure_crypto_provider_installed() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Builds a `rustls::ClientConfig` using `aws-lc-rs` and `webpki-roots`.
pub(crate) fn build_tls_config() -> ClientConfig {
    ensure_crypto_provider_installed();
    let root_store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth()
}
