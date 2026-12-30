//! Reads the claims of an Elder JWT *without verifying it*.
//!
//! The client only needs `exp` (when to refresh) and `type` (which Elder
//! principal table and refresh endpoint the token belongs to). Elder remains
//! the sole verifier; nothing here is an authorization decision, so an
//! unverifiable or opaque token simply yields no claims.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

/// Which Elder principal table a token authenticates (`principal_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Principal {
    /// An SSO/portal user (`type: portal_user`) — what OIDC login mints.
    #[serde(rename = "portal_user")]
    Portal,
    /// A legacy local identity (`type: access`) — password login.
    #[serde(rename = "identity")]
    Identity,
}

impl Principal {
    /// Maps a JWT `type` claim to a principal; refresh types map the same way.
    pub fn from_token_type(token_type: &str) -> Option<Principal> {
        match token_type {
            "portal_user" | "portal_refresh" => Some(Principal::Portal),
            "access" | "refresh" => Some(Principal::Identity),
            _ => None,
        }
    }

    /// Stable lowercase label for status output.
    pub fn as_str(self) -> &'static str {
        match self {
            Principal::Portal => "portal_user",
            Principal::Identity => "identity",
        }
    }
}

/// The unverified claims this client reads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Claims {
    /// Expiry, epoch seconds.
    #[serde(default)]
    pub exp: Option<u64>,
    /// Elder token `type` (`access`, `portal_user`, `portal_refresh`, ...).
    #[serde(default, rename = "type")]
    pub token_type: Option<String>,
}

impl Claims {
    /// The principal implied by the `type` claim, when recognised.
    pub fn principal(&self) -> Option<Principal> {
        self.token_type
            .as_deref()
            .and_then(Principal::from_token_type)
    }
}

/// Decodes the payload segment of `token`; `None` for anything that is not a
/// three-segment JWT with a base64url JSON payload.
pub fn decode_claims(token: &str) -> Option<Claims> {
    let mut parts = token.split('.');
    let (_header, payload, _signature) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Builds an unsigned fixture JWT with the given claims JSON, so the module
/// crate's tests can mint tokens shaped like Elder's. Never accepted by Elder.
#[doc(hidden)]
pub fn fixture_token(claims: &serde_json::Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    format!("{header}.{payload}.sig")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// `exp` and `type` come out of a well-formed token.
    #[test]
    fn decodes_exp_and_type() {
        let token =
            fixture_token(&json!({"exp": 1_900_000_000u64, "type": "portal_user", "sub": "7"}));
        let claims = decode_claims(&token).expect("claims");
        assert_eq!(claims.exp, Some(1_900_000_000));
        assert_eq!(claims.principal(), Some(Principal::Portal));
    }

    /// Identity access/refresh tokens map to the identity principal.
    #[test]
    fn identity_types_map_to_identity() {
        for t in ["access", "refresh"] {
            assert_eq!(Principal::from_token_type(t), Some(Principal::Identity));
        }
        assert_eq!(Principal::from_token_type("coderun"), None);
    }

    /// Opaque, short, over-long and non-JSON tokens yield no claims.
    #[test]
    fn rejects_non_jwts() {
        assert!(decode_claims("opaque-token").is_none());
        assert!(decode_claims("a.b").is_none());
        assert!(decode_claims("a.b.c.d").is_none());
        assert!(decode_claims("a.!!!.c").is_none());
        let not_json = URL_SAFE_NO_PAD.encode(b"nope");
        assert!(decode_claims(&format!("a.{not_json}.c")).is_none());
    }
}
