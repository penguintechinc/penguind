//! The `elder` built-in module: a standalone `penguin_sdk::Module` wrapping
//! [`elder_client::ElderClient`] for the Elder platform (`elderrms.app`).
//!
//! Auth is Elder's OIDC authorization-code flow plus JWT refresh; the session
//! tokens live only in the daemon's secret store. The whole module sits
//! behind the PostHog flag `penguind.elder` (default OFF).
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
mod login;
#[cfg(not(target_arch = "wasm32"))]
pub mod metrics;
#[cfg(not(target_arch = "wasm32"))]
mod module;
#[cfg(not(target_arch = "wasm32"))]
mod store;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod testutil;

#[cfg(not(target_arch = "wasm32"))]
pub use module::{ELDER_FLAG, ElderModule, factory};
