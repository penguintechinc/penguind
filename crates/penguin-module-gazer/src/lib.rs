//! The `gazer` built-in module: standalone `penguin_sdk::Module` wrapping
//! [`gazer_client::GazerClient`] for Waddles' `svc-streaming` control plane.
//!
//! Completely independent from `waddlebot-client` and
//! `penguin-module-waddlebot`.

mod commands;
mod config;
mod mask;
pub mod metrics;
mod module;
#[cfg(test)]
mod testutil;

pub use module::{GazerModule, factory};
