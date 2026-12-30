//! Connection options shared by the product HTTP clients (waddlebot, waddleai,
//! elder): Cloudflare Access service-token headers and the explicit,
//! loopback-only, test-only "accept the cluster's self-signed certificate"
//! switch used by the dal2alpha live-test harness.
//!
//! Neither option is on by default. Cloudflare Access credentials come only
//! from the `CF_ACCESS_CLIENT_ID` / `CF_ACCESS_CLIENT_SECRET` environment and
//! are attached host-side, behind the `penguind.cf-access` flag; they are
//! never logged (`Debug` masks them and the header values are marked
//! sensitive).

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

/// PostHog flag gating Cloudflare Access header attachment; default OFF.
pub const CF_ACCESS_FLAG: &str = "penguind.cf-access";

/// Env var holding the Cloudflare Access service-token client id.
pub const CF_ACCESS_ID_ENV: &str = "CF_ACCESS_CLIENT_ID";

/// Env var holding the Cloudflare Access service-token client secret.
pub const CF_ACCESS_SECRET_ENV: &str = "CF_ACCESS_CLIENT_SECRET";

/// Why Cloudflare Access credentials could not be loaded.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CfAccessError {
    /// Exactly one of the two env vars is set, which is always a mistake.
    #[error(
        "{0} is set but its counterpart is missing; set both CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET"
    )]
    Incomplete(&'static str),
    /// A value is not a legal HTTP header value.
    #[error("Cloudflare Access credential is not a valid header value")]
    InvalidValue,
}

/// A Cloudflare Access service token (id + secret).
#[derive(Clone, PartialEq, Eq)]
pub struct CfAccess {
    id: String,
    secret: String,
}

impl std::fmt::Debug for CfAccess {
    /// Never prints the credentials.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CfAccess")
            .field("id", &"****")
            .field("secret", &"****")
            .finish()
    }
}

impl CfAccess {
    /// Builds a token from explicit values; empty values are rejected.
    pub fn new(id: &str, secret: &str) -> Result<CfAccess, CfAccessError> {
        if id.is_empty() || secret.is_empty() {
            return Err(CfAccessError::InvalidValue);
        }
        Ok(CfAccess {
            id: id.to_string(),
            secret: secret.to_string(),
        })
    }

    /// Reads the token from the environment. `Ok(None)` when neither var is
    /// set; an error when only one is.
    pub fn from_env() -> Result<Option<CfAccess>, CfAccessError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// [`CfAccess::from_env`] with an injectable lookup, so tests need not
    /// mutate the process environment.
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<CfAccess>, CfAccessError> {
        let id = lookup(CF_ACCESS_ID_ENV).filter(|v| !v.is_empty());
        let secret = lookup(CF_ACCESS_SECRET_ENV).filter(|v| !v.is_empty());
        match (id, secret) {
            (Some(id), Some(secret)) => CfAccess::new(&id, &secret).map(Some),
            (None, None) => Ok(None),
            (Some(_), None) => Err(CfAccessError::Incomplete(CF_ACCESS_ID_ENV)),
            (None, Some(_)) => Err(CfAccessError::Incomplete(CF_ACCESS_SECRET_ENV)),
        }
    }

    /// The two `CF-Access-Client-*` headers, values marked sensitive so
    /// reqwest/hyper never print them.
    pub fn headers(&self) -> Result<HeaderMap, CfAccessError> {
        let mut map = HeaderMap::new();
        for (name, value) in [
            ("cf-access-client-id", &self.id),
            ("cf-access-client-secret", &self.secret),
        ] {
            let mut v = HeaderValue::from_str(value).map_err(|_| CfAccessError::InvalidValue)?;
            v.set_sensitive(true);
            map.insert(HeaderName::from_static(name), v);
        }
        Ok(map)
    }
}

/// Per-client connection options; the default is production behaviour.
#[derive(Debug, Clone, Default)]
pub struct ConnectOptions {
    /// Cloudflare Access service token to attach to every request.
    pub cf_access: Option<CfAccess>,
    /// TEST-ONLY: accept any server certificate. Honoured only for loopback
    /// base URLs; each client refuses to build otherwise.
    pub insecure_loopback_tls: bool,
}

impl ConnectOptions {
    /// Options for a host that has evaluated the `penguind.cf-access` flag:
    /// loads the token from the environment only when `flag_enabled`.
    pub fn for_flag(flag_enabled: bool) -> Result<ConnectOptions, CfAccessError> {
        let cf_access = if flag_enabled {
            CfAccess::from_env()?
        } else {
            None
        };
        Ok(ConnectOptions {
            cf_access,
            insecure_loopback_tls: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup_of<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| {
            pairs
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_string())
        }
    }

    #[test]
    fn neither_var_set_is_none() {
        assert_eq!(CfAccess::from_lookup(lookup_of(&[])), Ok(None));
    }

    #[test]
    fn both_vars_set_yield_two_sensitive_headers() {
        let cf = CfAccess::from_lookup(lookup_of(&[
            (CF_ACCESS_ID_ENV, "abc.access"),
            (CF_ACCESS_SECRET_ENV, "s3cret"),
        ]))
        .unwrap()
        .unwrap();
        let headers = cf.headers().unwrap();
        assert_eq!(headers.len(), 2);
        assert!(headers["cf-access-client-id"].is_sensitive());
        assert!(headers["cf-access-client-secret"].is_sensitive());
        assert_eq!(headers["cf-access-client-secret"], "s3cret");
    }

    #[test]
    fn one_var_alone_is_an_error() {
        let err = CfAccess::from_lookup(lookup_of(&[(CF_ACCESS_ID_ENV, "x")])).unwrap_err();
        assert_eq!(err, CfAccessError::Incomplete(CF_ACCESS_ID_ENV));
        let err = CfAccess::from_lookup(lookup_of(&[(CF_ACCESS_SECRET_ENV, "x")])).unwrap_err();
        assert_eq!(err, CfAccessError::Incomplete(CF_ACCESS_SECRET_ENV));
    }

    #[test]
    fn debug_never_prints_credentials() {
        let cf = CfAccess::new("my-id", "my-secret").unwrap();
        let shown = format!("{cf:?}");
        assert!(!shown.contains("my-id") && !shown.contains("my-secret"));
    }

    #[test]
    fn empty_values_and_bad_header_bytes_are_rejected() {
        assert_eq!(CfAccess::new("", "x"), Err(CfAccessError::InvalidValue));
        let bad = CfAccess::new("id", "line\nbreak").unwrap();
        assert_eq!(bad.headers().unwrap_err(), CfAccessError::InvalidValue);
    }

    #[test]
    fn flag_off_never_reads_credentials() {
        let opts = ConnectOptions::for_flag(false).unwrap();
        assert!(opts.cf_access.is_none() && !opts.insecure_loopback_tls);
    }
}
