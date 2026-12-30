//! Everything an [`crate::ElderClient`] call can fail with, plus the decoder
//! for Elder's error bodies.
//!
//! Elder's handlers answer errors as `{"error": "<message>"}` (via
//! `ApiResponse`), sometimes with extra keys (`field`, `details`), and a few
//! as `{"error": {"message": ...}}`; non-JSON bodies (proxy pages) are kept
//! verbatim but truncated. No variant ever carries a token.

use serde_json::Value;

/// Longest raw error body kept, so a proxy HTML page cannot flood output.
const MAX_RAW_BODY: usize = 512;

/// A decoded Elder error body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorBody {
    /// `{"error": "..."}` or `{"error": {"message": "..."}}`.
    Message(String),
    /// Anything else, kept (truncated) so the caller sees what was sent.
    Unparsed(String),
}

impl std::fmt::Display for ErrorBody {
    /// Renders the message or the truncated raw body.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ErrorBody::Message(m) | ErrorBody::Unparsed(m) => write!(f, "{m}"),
        }
    }
}

/// Parses a non-2xx body into an [`ErrorBody`].
pub(crate) fn parse_error_body(bytes: &[u8]) -> ErrorBody {
    let raw = || {
        let text = String::from_utf8_lossy(bytes);
        ErrorBody::Unparsed(text.chars().take(MAX_RAW_BODY).collect())
    };
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return raw();
    };
    match value.get("error") {
        Some(Value::String(message)) => ErrorBody::Message(message.clone()),
        Some(Value::Object(object)) => match object.get("message").and_then(Value::as_str) {
            Some(message) => ErrorBody::Message(message.to_string()),
            None => raw(),
        },
        _ => raw(),
    }
}

/// Every way an [`crate::ElderClient`] call can fail.
#[derive(Debug, thiserror::Error)]
pub enum ElderError {
    /// Building the HTTP/TLS stack failed, before any request.
    #[error("failed to set up HTTP client: {0}")]
    Setup(String),
    /// No usable response: DNS, refused connection, timeout, TLS, body read.
    #[error("transport error: {0}")]
    Transport(String),
    /// No stored session: the user has not run `login` (or it was cleared).
    #[error("not logged in: run `elder login` first")]
    NotLoggedIn,
    /// The session could not be refreshed (expired/rotated-out refresh token,
    /// or Elder was unreachable). Never retried again; the user must log in.
    #[error("session expired and refresh failed ({reason}): run `elder login` again")]
    SessionExpired {
        /// Why the refresh failed (status or transport text, never a token).
        reason: String,
    },
    /// Elder rejected the credentials (401/403) even after one refresh.
    #[error("authentication rejected (HTTP {status}): {body}")]
    Auth {
        /// HTTP status (401 or 403).
        status: u16,
        /// Decoded error body.
        body: ErrorBody,
    },
    /// Any other non-2xx response.
    #[error("HTTP {status}: {body}")]
    Status {
        /// HTTP status.
        status: u16,
        /// Decoded error body.
        body: ErrorBody,
    },
    /// A 2xx body that was not the expected JSON shape.
    #[error("failed to decode response: {0}")]
    Decode(String),
    /// The caller's token store failed (e.g. secret store unavailable).
    #[error("token store error: {0}")]
    Store(String),
    /// A caller-supplied value was unusable (e.g. issue id < 1).
    #[error("invalid argument: {0}")]
    Invalid(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `ApiResponse` string shape decodes to a message.
    #[test]
    fn reads_the_plain_error_string() {
        let body = parse_error_body(br#"{"error":"Issue not found"}"#);
        assert_eq!(body, ErrorBody::Message("Issue not found".into()));
    }

    /// Extra keys beside `error` (validation `field`) do not matter.
    #[test]
    fn ignores_extra_keys() {
        let body = parse_error_body(br#"{"error":"page must be >= 1","field":"page"}"#);
        assert_eq!(body, ErrorBody::Message("page must be >= 1".into()));
    }

    /// The nested `{"error":{"message":..}}` shape decodes too.
    #[test]
    fn reads_the_nested_message() {
        let body = parse_error_body(br#"{"error":{"code":"X","message":"boom"}}"#);
        assert_eq!(body, ErrorBody::Message("boom".into()));
    }

    /// Non-JSON and key-less JSON are kept verbatim; long bodies truncated.
    #[test]
    fn keeps_unparsed_bodies_truncated() {
        assert!(matches!(
            parse_error_body(b"<html>502</html>"),
            ErrorBody::Unparsed(_)
        ));
        assert!(matches!(
            parse_error_body(br#"{"msg":"x"}"#),
            ErrorBody::Unparsed(_)
        ));
        let long = vec![b'a'; 5000];
        let ErrorBody::Unparsed(text) = parse_error_body(&long) else {
            panic!("expected unparsed");
        };
        assert_eq!(text.len(), MAX_RAW_BODY);
    }
}
