//! The waddlebot built-in module: a full read-and-write CLI-over-API surface
//! over the waddlebot hub, implementing `penguin_sdk::Module`.
//!
//! [`module::WaddlebotModule`] is the lifecycle/CLI glue; it wraps
//! `waddlebot_client::WaddlebotClient` (the hub REST client — its own
//! crate, already built and tested) rather than talking HTTP itself.
//!
//! The local dial-in bridge ([`bridge`]) is built here: a loopback
//! TCP/WebSocket + unix-socket server that brokers scoped, per-script access
//! to the hub on a connecting integration script's behalf, so no script ever
//! sees the module's upstream Community Access Token. See [`bridge`]'s doc
//! for the security model and [`bridge::BridgeAdapter`] for the seam a
//! later, separate track (a dial-**out** OBS adapter) plugs into — that
//! adapter itself is out of scope here.
//!
//! # Build targets
//!
//! [`core`] is target-neutral and also builds for `wasm32-unknown-unknown`;
//! everything else is native-only. The wasm guest entry (`wasm.rs`) exists
//! only with `--features wasm` on wasm32.

pub mod core;

#[cfg(not(target_arch = "wasm32"))]
mod bridge;
#[cfg(not(target_arch = "wasm32"))]
pub mod bridge_action;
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
#[cfg(not(target_arch = "wasm32"))]
pub mod session_proxy;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod testutil;
#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
mod wasm;

#[cfg(not(target_arch = "wasm32"))]
pub use module::{
    WaddlebotModule, factory, get_bridge_action_registry, get_session_proxy_registry,
};
