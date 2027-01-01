//! `penguin-ai-sandbox`: local gVisor sandbox policy, audit queue, and
//! egress-proxy module for WaddleAI.
//!
//! # Architectural boundary
//!
//! This crate is completely independent of `penguin-module-waddleai` (zero
//! crate dependency in either direction). Either module can be deployed
//! without the other:
//!
//! - **Unmanaged mode** (never managed): compiles local policy files and
//!   overlays directly.
//! - **Managed mode** (penguind supplies a `policy` in the module config):
//!   keeps the last good copy, enforces tighten-only local overlays, tracks
//!   sandbox inventory, persists a bounded audit queue, and serves the
//!   effective policy read-only over a local peer-UID-checked Unix socket to
//!   the user component.
//!
//! The module has no WaddleAI URL, credential or client of its own.

pub mod broker;
pub mod config;
pub mod error;
mod fd_budget;
pub mod flags;
mod fs_pool;
pub mod installer;
pub mod ipc;
mod local_files;
pub mod metrics;
pub mod module;
#[cfg(target_os = "linux")]
mod peer_uid;
pub mod plugins;
pub mod policy;
mod runtime_check;
pub mod store;
mod tls;
pub mod user_proxy;

pub use module::{AiSandboxModule, factory};
