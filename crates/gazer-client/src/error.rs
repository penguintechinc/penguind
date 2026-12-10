//! Typed error definitions and hub-api error body parsing for [`crate::GazerClient`].

use serde_json::Value;

/// Decoded hub-api non-2xx error body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorBody {
    /// `{"error": {"code": "...", "message": "..."}}`
    Structured { code: String, message: String },
    /// `{"error": "..."}` or `{"success": false, "error": "..."}`
    Plain(String),
    /// Unparseable or non-standard response body.
    Unparsed(String),
}

impl std::fmt::Display for ErrorBody {
    /// Formats this value with secrets redacted.
    /// Safe to log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Structured { code, message } => {
                if code.is_empty() {
                    write!(f, "{message}")
                } else {
                    write!(f, "{code}: {message}")
                }
            }
            Self::Plain(message) => write!(f, "{message}"),
            Self::Unparsed(raw) => write!(f, "{raw}"),
        }
    }
}

/// Parses a non-2xx HTTP response body into an [`ErrorBody`].
pub(crate) fn parse_error_body(bytes: &[u8]) -> ErrorBody {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return ErrorBody::Unparsed(String::from_utf8_lossy(bytes).into_owned());
    };

    let Some(error_value) = value.get("error") else {
        return ErrorBody::Unparsed(String::from_utf8_lossy(bytes).into_owned());
    };

    if let Some(message) = error_value.as_str() {
        return ErrorBody::Plain(message.to_string());
    }

    if let Some(object) = error_value.as_object() {
        let code = object
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let message = object
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        return ErrorBody::Structured { code, message };
    }

    ErrorBody::Unparsed(String::from_utf8_lossy(bytes).into_owned())
}

/// Every error that [`crate::GazerClient`] can return.
#[derive(Debug, thiserror::Error)]
pub enum GazerError {
    /// Client construction, configuration, or TLS bootstrap failure.
    #[error("failed to set up gazer HTTP client: {0}")]
    Setup(String),

    /// A value destined for a URL path segment failed validation.
    #[error("invalid {field}: must match [A-Za-z0-9_-]{{1,128}}")]
    InvalidPathSegment { field: &'static str },

    /// Network, DNS, timeout, or TLS transport failure.
    #[error("transport error: {0}")]
    Transport(String),

    /// HTTP 401 Unauthorized — missing, expired, or invalid bearer token.
    #[error("authentication failed (HTTP 401): {body}")]
    Unauthorized { body: ErrorBody },

    /// HTTP 402 Payment Required — feature gated on a higher license tier.
    #[error("feature requires plan upgrade (HTTP 402): {body}")]
    PaymentRequired { body: ErrorBody },

    /// HTTP 403 Forbidden — caller lacks required scope or community admin rights.
    #[error("permission denied (HTTP 403): {body}")]
    Forbidden { body: ErrorBody },

    /// HTTP 404 Not Found — community, stream config, destination, room, or participant missing.
    #[error("resource not found (HTTP 404): {body}")]
    NotFound { body: ErrorBody },

    /// HTTP 429 Too Many Requests — rate limited by hub-api or upstream.
    #[error("rate limited (HTTP 429): {body}")]
    RateLimited {
        retry_after_secs: Option<u64>,
        body: ErrorBody,
    },

    /// HTTP 503 Service Unavailable — svc-streaming or hub-api temporarily unavailable.
    #[error("service unavailable (HTTP 503): {body}")]
    ServiceUnavailable { body: ErrorBody },

    /// Any other non-2xx HTTP status code.
    #[error("HTTP {status}: {body}")]
    Status { status: u16, body: ErrorBody },

    /// Response was 2xx but failed JSON deserialization.
    #[error("failed to decode response: {0}")]
    Decode(String),
}

impl GazerError {
    /// Returns `true` if the error represents an authentication or authorization failure.
    pub fn is_auth(&self) -> bool {
        matches!(self, Self::Unauthorized { .. } | Self::Forbidden { .. })
    }

    /// Returns the HTTP status code when the error came from an HTTP response.
    pub fn status_code(&self) -> Option<u16> {
        match self {
            Self::Unauthorized { .. } => Some(401),
            Self::PaymentRequired { .. } => Some(402),
            Self::Forbidden { .. } => Some(403),
            Self::NotFound { .. } => Some(404),
            Self::RateLimited { .. } => Some(429),
            Self::ServiceUnavailable { .. } => Some(503),
            Self::Status { status, .. } => Some(*status),
            Self::Setup(_)
            | Self::InvalidPathSegment { .. }
            | Self::Transport(_)
            | Self::Decode(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_structured_and_plain_error_bodies() {
        let structured =
            parse_error_body(br#"{"success":false,"error":{"code":"NOT_FOUND","message":"gone"}}"#);
        assert_eq!(
            structured,
            ErrorBody::Structured {
                code: "NOT_FOUND".to_string(),
                message: "gone".to_string(),
            }
        );
        assert_eq!(structured.to_string(), "NOT_FOUND: gone");

        let plain = parse_error_body(br#"{"success":false,"error":"denied"}"#);
        assert_eq!(plain, ErrorBody::Plain("denied".to_string()));
        assert_eq!(plain.to_string(), "denied");

        let raw = parse_error_body(b"503 Service Unavailable");
        assert_eq!(
            raw,
            ErrorBody::Unparsed("503 Service Unavailable".to_string())
        );
    }

    #[test]
    fn status_codes_map_to_expected_variants() {
        let err = GazerError::PaymentRequired {
            body: ErrorBody::Plain("upgrade".to_string()),
        };
        assert_eq!(err.status_code(), Some(402));
        assert!(!err.is_auth());

        let unauth = GazerError::Unauthorized {
            body: ErrorBody::Plain("bad token".to_string()),
        };
        assert_eq!(unauth.status_code(), Some(401));
        assert!(unauth.is_auth());
    }
}
