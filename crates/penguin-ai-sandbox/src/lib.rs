//! `penguin-ai-sandbox`: local gVisor sandbox policy sync, audit queue, and
//! egress-proxy module for WaddleAI.
//!
//! # Architectural boundary
//!
//! This crate is completely independent of `penguin-module-waddleai` (zero
//! crate dependency in either direction). Either module can be deployed
//! without the other:
//!
//! - **Unmanaged mode** (never enrolled): compiles local policy files and
//!   overlays directly.
//! - **Managed mode** (enrolled with WaddleAI): fetches effective policy from
//!   `/api/v1/ai-sandbox/agent/sync`, caches the last good copy, enforces
//!   tighten-only local overlays, tracks sandbox inventory, persists a bounded
//!   audit queue, and serves the effective policy read-only over a local
//!   peer-UID-checked Unix socket to the user component.

pub mod broker;
pub mod client;
pub mod config;
pub mod error;
pub mod flags;
pub mod installer;
pub mod ipc;
pub mod metrics;
pub mod module;
pub mod plugins;
pub mod policy;
pub mod store;
mod tls;
pub mod user_proxy;

pub use module::{AiSandboxModule, factory};
