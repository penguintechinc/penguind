//! `penguin-module-aa`: optional desktop client plane for Agentic Assistant
//! (EA + TPM + DEV), implementing `penguin_sdk::Module`.
//!
//! # Architecture
//!
//! - [`core`]: Target-neutral (`wasm32`-compatible) configuration, mode flags,
//!   JSON Schema for `<config_dir>/modules.d/aa.yaml`, and pure helpers.
//! - `wasm`: `#[cfg(all(feature = "wasm", target_arch = "wasm32"))]` guest entry.
//! - Native (`#[cfg(not(target_arch = "wasm32"))]`):
//!   - [`module`]: `impl Module for AaModule` gated behind PostHog opt-in flag
//!     `penguind.aa` (default OFF).
//!   - [`edge`]: WSS + local ECC P-256 TLS (`rcgen` + `rustls` `aws-lc-rs`) +
//!     JWT auth (`ES256` / `HS256` / `EdDSA` / OIDC JWKS) server & client.
//!   - [`grpc_client`]: Tonic gRPC client for WaddleAI's
//!     `waddleai.assistant.v1.AssistantService` (`api_version = "v1"`).
//!   - [`mcp`]: Code-Mode MCP (`aa_discover` + `aa_exec`, up to 16 batched calls).
//!   - [`lsp`]: Stdio/IPC LSP handler dispatch with Content-Length framing.
//!   - [`hooks`]: Non-destructive 5-harness hook adapter (`claude`, `codex`,
//!     `opencode`, `antigravity`, `orca`).
//!   - [`commands`]: Dynamic `pdcli` + `penguin-tray` commands (`auth set-token`
//!     uses `max_args: 0` + stdin fallback so tokens never enter argv/history).
//!   - [`metrics`]: Prometheus collectors registered via `host.metrics()`.

pub mod core;

#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
pub mod wasm;

#[cfg(not(target_arch = "wasm32"))]
pub mod commands;
#[cfg(not(target_arch = "wasm32"))]
pub mod edge;
#[cfg(not(target_arch = "wasm32"))]
pub mod grpc_client;
#[cfg(not(target_arch = "wasm32"))]
pub mod hooks;
#[cfg(not(target_arch = "wasm32"))]
pub mod lsp;
#[cfg(not(target_arch = "wasm32"))]
pub mod mcp;
#[cfg(not(target_arch = "wasm32"))]
pub mod metrics;
#[cfg(not(target_arch = "wasm32"))]
pub mod module;
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) mod testutil;

#[cfg(not(target_arch = "wasm32"))]
pub use module::{AaModule, factory};
