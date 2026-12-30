//! Process-wide rustls crypto-provider initialization (aws-lc-rs).

/// Installs the `aws-lc-rs` crypto provider as the rustls default if no
/// provider has been installed yet; idempotent across callers.
pub(crate) fn ensure_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}
