//! Minimal TLS bootstrap: the workspace's pinned `aws-lc-rs` provider and the
//! default webpki root store. Elder authenticates with bearer tokens, so no
//! client certificate is configured.

use std::sync::OnceLock;

use rustls::{ClientConfig, RootCertStore};

/// Installs the `aws-lc-rs` crypto provider as the process default, once.
/// Losing the install race to another initializer is fine: every caller in
/// the workspace wants the same provider.
fn ensure_crypto_provider_installed() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Builds the rustls client config for every request: aws-lc-rs provider,
/// webpki roots, no client certificate.
pub(crate) fn build_tls_config() -> ClientConfig {
    ensure_crypto_provider_installed();
    let root_store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth()
}

/// Certificate verifier that accepts any server certificate. Reachable only
/// through [`build_loopback_insecure_tls_config`]; never used by production
/// constructors.
#[derive(Debug)]
struct AcceptAnyCert(Vec<rustls::SignatureScheme>);

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.clone()
    }
}

/// TEST-ONLY rustls config that skips certificate verification, for the
/// live-test harness talking to a `kubectl port-forward` with the cluster's
/// self-signed certificate. Callers must first check
/// [`is_loopback_base_url`]; no production constructor reaches this.
pub(crate) fn build_loopback_insecure_tls_config() -> ClientConfig {
    ensure_crypto_provider_installed();
    let schemes = rustls::crypto::aws_lc_rs::default_provider()
        .signature_verification_algorithms
        .supported_schemes();
    ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAnyCert(schemes)))
        .with_no_client_auth()
}

/// True only when `base_url` parses and its host is a loopback literal
/// (`127.0.0.1`, `[::1]`) or `localhost`.
pub(crate) fn is_loopback_base_url(base_url: &str) -> bool {
    reqwest::Url::parse(base_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .is_some_and(|host| matches!(host.as_str(), "127.0.0.1" | "[::1]" | "localhost"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The provider install is idempotent.
    #[test]
    fn build_tls_config_can_be_called_more_than_once() {
        build_tls_config();
        build_tls_config();
    }

    #[test]
    fn loopback_detection_accepts_only_loopback_hosts() {
        assert!(is_loopback_base_url("https://127.0.0.1:8204/api/v1"));
        assert!(is_loopback_base_url("http://localhost:5000"));
        assert!(is_loopback_base_url("https://[::1]:1/x"));
        assert!(!is_loopback_base_url("https://waddles.app/api/v1"));
        assert!(!is_loopback_base_url("https://127.0.0.1.evil.example/"));
        assert!(!is_loopback_base_url("not a url"));
    }

    #[test]
    fn insecure_config_builds_without_panicking() {
        build_loopback_insecure_tls_config();
    }
}
