//! Squawk module: a DNS-over-HTTPS endpoint client with local `:53`
//! forwarding and system DNS resolver management, implementing
//! `penguin_sdk::Module` — the first *real* built-in module the daemon's
//! plugin framework hosts (previously only fakes and the trivial `hello`
//! example plugin ever exercised it).
//!
//! [`SquawkModule`] is the lifecycle/CLI glue; [`sysresolver`] — the
//! per-OS, crash-safe system-resolver state machine it drives when
//! `system_dns.manage` is enabled — is its own reviewed-and-tested-in-
//! isolation submodule, implemented ahead of this one.

//!
//! # Build targets
//!
//! [`core`] (+ `mask`) is target-neutral and also builds for
//! `wasm32-unknown-unknown`; everything else is native-only. The wasm guest
//! entry (`wasm.rs`) exists only with `--features wasm` on wasm32.

pub mod core;
mod mask;

#[cfg(not(target_arch = "wasm32"))]
mod commands;
#[cfg(not(target_arch = "wasm32"))]
mod config;
#[cfg(not(target_arch = "wasm32"))]
pub mod metrics;
#[cfg(not(target_arch = "wasm32"))]
mod module;
#[cfg(not(target_arch = "wasm32"))]
pub mod sysresolver;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod testutil;
#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
mod wasm;

#[cfg(not(target_arch = "wasm32"))]
pub use module::{SquawkModule, factory};
