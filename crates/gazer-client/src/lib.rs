//! Standalone async HTTP client for Waddles' `svc-streaming` control plane
//! exposed through `hub-api` (`/api/v1/admin/{community_id}/...` and
//! `/api/v1/communities/{community_id}/...`).
//!
//! This crate owns request/response models, TLS setup, secret-redacting
//! `Debug` implementations, and typed HTTP error handling. It has zero
//! dependency on `waddlebot-client` or any other hub module.

pub mod client;
pub mod config;
pub mod error;
pub mod models;
mod tls;

pub use client::GazerClient;
pub use config::{DEFAULT_HUB_URL, DEFAULT_TIMEOUT_SECS, GazerClientConfig};
pub use error::{ErrorBody, GazerError};
