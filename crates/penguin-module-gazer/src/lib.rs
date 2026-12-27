//! The `gazer` built-in module: standalone `penguin_sdk::Module` wrapping
//! [`gazer_client::GazerClient`] for Waddles' `svc-streaming` control plane.
//!
//! Completely independent from `waddlebot-client` and
//! `penguin-module-waddlebot`.
//!
//! # Build targets
//!
//! [`core`] is target-neutral and also builds for `wasm32-unknown-unknown`;
//! everything else is native-only. The wasm guest entry (`wasm.rs`) exists
//! only with `--features wasm` on wasm32.

pub mod core;

#[cfg(not(target_arch = "wasm32"))]
mod commands;
#[cfg(not(target_arch = "wasm32"))]
mod config;
#[cfg(not(target_arch = "wasm32"))]
mod mask;
#[cfg(not(target_arch = "wasm32"))]
pub mod metrics;
#[cfg(not(target_arch = "wasm32"))]
mod module;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod testutil;
#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
mod wasm;

#[cfg(not(target_arch = "wasm32"))]
pub use module::{GAZER_FLAG, GazerModule, factory};
