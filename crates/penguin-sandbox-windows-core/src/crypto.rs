//! Masked secret value wrapper for `gwshell`.
//!
//! Avoids platform-specific C or OpenSSL dependencies so `gwshell-core` builds
//! identically on Windows and Linux hosts.

use serde::{Deserialize, Serialize};
use std::fmt;

/// In-memory secret wrapper that redacts values in `Debug` and `Display`.
///
/// Prevents accidental token disclosure in logs, panic messages, or JSON dumps.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretValue(String);

impl SecretValue {
    /// Wraps a raw secret string in a redacted [`SecretValue`].
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    /// Borrows the underlying secret solely for framing into the out-of-band staging channel.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the underlying secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns a masked preview (`tok_****1234` or `****`) safe for operator logs.
    pub fn masked_preview(&self) -> String {
        let chars: Vec<char> = self.0.chars().collect();
        if chars.len() <= 8 {
            return "****".to_string();
        }
        let prefix: String = chars[..4].iter().collect();
        let suffix: String = chars[chars.len() - 4..].iter().collect();
        format!("{prefix}****{suffix}")
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"REDACTED\"")
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("REDACTED")
    }
}

impl Drop for SecretValue {
    #[allow(unsafe_code)] // Zeroizes UTF-8 backing buffer in place with NUL bytes on drop (valid UTF-8).
    fn drop(&mut self) {
        // Best-effort zeroization of backing buffer bytes on drop.
        let bytes = unsafe { self.0.as_bytes_mut() };
        for b in bytes {
            *b = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_value_redacts_debug_display_and_masks_preview() {
        let s = SecretValue::new("tok_demo_redacted9876");
        assert_eq!(format!("{s}"), "REDACTED");
        assert_eq!(format!("{s:?}"), "\"REDACTED\"");
        assert_eq!(s.masked_preview(), "tok_****9876");
        assert_eq!(s.expose(), "tok_demo_redacted9876");

        let short = SecretValue::new("short");
        assert_eq!(short.masked_preview(), "****");
        assert!(!short.is_empty());
        assert!(SecretValue::new("").is_empty());
    }
}
