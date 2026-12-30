//! Typed error definitions for `penguin-ai-sandbox`.
//!
//! Error messages never echo submitted secrets, enrollment tokens, machine
//! credentials, or raw request values from rejected fields.

use std::io;
use thiserror::Error;

/// Errors produced by the AI sandbox module, policy engine, store, or client.
#[derive(Debug, Error)]
pub enum AiSandboxError {
    /// Invalid or malformed module configuration.
    #[error("invalid configuration: {0}")]
    Config(String),

    /// Policy parsing, validation, or managed-mode overlay rejection.
    #[error("policy error: {0}")]
    Policy(String),

    /// Enrollment or machine API communication failure.
    #[error("client error: {0}")]
    Client(String),

    /// Requested machine is revoked (`410 Machine revoked`).
    #[error("machine is revoked; re-enroll or unenroll to continue")]
    Revoked,

    /// Machine has exceeded `max_stale_s` without a successful sync.
    #[error("cached policy is stale beyond max_stale_s ({max_stale_s}s); refusing new sandboxes")]
    PolicyStale {
        /// Configured staleness ceiling in seconds.
        max_stale_s: u64,
    },

    /// Local IPC socket or peer-credential verification failure.
    #[error("ipc error: {0}")]
    Ipc(String),

    /// Egress connection denied by policy, SNI check, binary check, or SSRF guard.
    #[error("egress denied: {0}")]
    EgressDenied(String),

    /// Durable state or audit queue I/O error.
    #[error("storage error: {0}")]
    Storage(#[from] io::Error),

    /// JSON serialization or deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// YAML serialization or deserialization error.
    #[error("yaml error: {0}")]
    Yaml(#[from] serde_norway::Error),
}
