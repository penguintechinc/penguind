//! Error types shared across the AA edge WSS/TLS/JWT layer, gRPC client, MCP, and LSP.

/// Unified error type for `penguin-module-aa` edge and transport operations.
#[derive(Debug, thiserror::Error)]
pub enum EdgeError {
    /// Filesystem or socket I/O error.
    #[error("edge I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("edge JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Malformed HTTP/1.1 request or upgrade frame.
    #[error("edge HTTP/1.1 protocol error: {0}")]
    HttpProtocol(String),

    /// Edge WSS/HTTPS request returned a non-2xx status.
    #[error("edge WSS returned status {status}: {body}")]
    HttpStatus {
        /// HTTP-equivalent status code.
        status: u16,
        /// Error summary.
        body: String,
    },

    /// Bind address is already in use.
    #[error("edge address {0} is already active")]
    BindInUse(String),

    /// Missing, expired, or invalid JWT credentials (fail-loud, never silent fallback).
    #[error("edge unauthorized: {0}")]
    Unauthorized(String),

    /// Authenticated caller lacks required OIDC scope or tenant match.
    #[error("edge forbidden: {0}")]
    Forbidden(String),

    /// TLS certificate generation, loading, or verification error.
    #[error("edge TLS error: {0}")]
    Tls(String),

    /// WebSocket framing or handshake error.
    #[error("edge WebSocket error: {0}")]
    WebSocket(String),

    /// WaddleAI gRPC endpoint is unreachable or timed out.
    #[error("server gRPC transport unavailable: {0}")]
    ServerUnavailable(String),

    /// WaddleAI gRPC endpoint returned an application-level status error.
    #[error("server gRPC error ({code}): {message}")]
    Grpc {
        /// Tonic gRPC status code label.
        code: String,
        /// Server status message.
        message: String,
    },

    /// Request payload failed validation before dispatch.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
}

impl EdgeError {
    /// Returns `true` when the failure indicates an unreachable peer rather than
    /// an auth, TLS, or validation failure.
    pub fn is_unavailable(&self) -> bool {
        match self {
            Self::ServerUnavailable(_) => true,
            Self::Io(err) => matches!(
                err.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::TimedOut
            ),
            Self::Unauthorized(_)
            | Self::Forbidden(_)
            | Self::Tls(_)
            | Self::InvalidRequest(_)
            | Self::BindInUse(_)
            | Self::HttpStatus { .. }
            | Self::HttpProtocol(_)
            | Self::WebSocket(_)
            | Self::Json(_)
            | Self::Grpc { .. } => false,
        }
    }
}
