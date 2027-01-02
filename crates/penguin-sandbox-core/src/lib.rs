//! Core primitives for `gshell`, `penguin-ai-sandbox`, and OCI/gVisor orchestration.
//!
//! Provides YAML parsing, SHA-256/HMAC-SHA256 cryptography, policy validation,
//! declarative tool catalogs, daemonless OCI rootfs extraction, runtime spec
//! compilation, L7/TLS-SNI/SSRF egress proxying, feature flags, OTLP telemetry,
//! and the `penguin-ai-sandbox` Unix-domain-socket IPC client.

pub mod agent;
pub mod ai_sandbox_ipc;
pub mod compiler;
pub mod crypto;
pub mod flags;
#[cfg(unix)]
pub mod git_cred;
#[cfg(unix)]
pub mod git_sign;
pub mod host_rootfs;
#[cfg(unix)]
pub mod ipc;
#[cfg(unix)]
pub mod kube_proxy;
pub mod landlock;
pub mod layering;
#[cfg(unix)]
pub mod mcp_bridge;
pub mod mcp_isolation;
pub mod oci_pull;
#[cfg(unix)]
pub mod orca_bot_proxy;
#[cfg(unix)]
pub mod peer_cred;
pub mod plugin;
pub mod policy;
#[cfg(unix)]
pub mod proxy;
pub mod secure_channel;
pub mod telemetry;
pub mod tls_sni;
pub mod tools;
#[cfg(unix)]
pub mod vault;
pub mod yaml;
