//! [`ElderClient`]: typed async access to the Elder API plus the OIDC code
//! exchange and the JWT session lifecycle.
//!
//! Authenticated calls follow one rule set: refresh proactively when the
//! access token is about to expire; on a 401 refresh exactly once and retry
//! exactly once; when the refresh fails, fail loud with
//! [`ElderError::SessionExpired`] — never loop, never fall back to anonymous
//! access. Tokens flow only through the [`TokenStore`] and are never logged.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use penguin_client_opts::ConnectOptions;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::config::Config;
use crate::error::{ElderError, parse_error_body};
use crate::jwt::{Principal, decode_claims};
use crate::models::{
    Authorization, Health, Issue, IssueQuery, Paginated, Profile, ServerStatus, Whoami,
};
use crate::tokens::{TokenStore, Tokens};

/// Elder's REST prefix (`API_PREFIX`).
const API: &str = "/api/v1";

/// `portal-auth/refresh` and `auth/refresh` response: the new access token,
/// plus (portal only) a rotated refresh token and its lifetime.
#[derive(Deserialize)]
struct RefreshResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
}

/// `oidc/callback` response: Elder JWTs beside a `user` object this client
/// does not need. Both tokens are optional so an MFA-gated reply decodes and
/// is reported precisely rather than as a generic shape error.
#[derive(Deserialize)]
struct CallbackResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
}

/// What the stored session looks like, without any network call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    /// Principal kind from the access token's `type` claim, when readable.
    pub principal: Option<Principal>,
    /// Access-token expiry, epoch seconds, when known.
    pub expires_at: Option<u64>,
    /// Whether the access token is already past its expiry.
    pub access_expired: bool,
}

/// An async REST client for Elder. Build once and share: it holds a pooled
/// `reqwest::Client` and serialises token refreshes behind a lock.
pub struct ElderClient {
    http: reqwest::Client,
    base_url: String,
    store: Arc<dyn TokenStore>,
    refresh_skew: Duration,
    refresh_lock: tokio::sync::Mutex<()>,
}

/// Strips a trailing slash and a trailing `/api/v1` so any of
/// `https://x`, `https://x/`, `https://x/api/v1` name the same origin.
fn normalize_origin(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    trimmed
        .strip_suffix(API)
        .unwrap_or(trimmed)
        .trim_end_matches('/')
        .to_string()
}

/// Current time as epoch seconds.
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The expiry to record for `access`: its `exp` claim, else `now + expires_in`.
fn expiry_for(access: &str, expires_in: Option<u64>) -> Option<u64> {
    if let Some(exp) = decode_claims(access).and_then(|c| c.exp) {
        return Some(exp);
    }
    expires_in.map(|secs| now_secs().saturating_add(secs))
}

impl ElderClient {
    /// Builds a client with production connection behaviour. Fails only if
    /// the HTTP/TLS stack cannot be built; never touches the network.
    pub fn new(config: Config, store: Arc<dyn TokenStore>) -> Result<ElderClient, ElderError> {
        Self::new_with_options(config, store, ConnectOptions::default())
    }

    /// Builds a client with explicit [`ConnectOptions`]: Cloudflare Access
    /// headers on every request, and (test-only) acceptance of a self-signed
    /// certificate, which is refused unless `base_url` is a loopback address.
    pub fn new_with_options(
        config: Config,
        store: Arc<dyn TokenStore>,
        options: ConnectOptions,
    ) -> Result<ElderClient, ElderError> {
        let tls_config = if options.insecure_loopback_tls {
            if !crate::tls::is_loopback_base_url(&config.base_url) {
                return Err(ElderError::Setup(
                    "insecure TLS is only permitted for loopback base URLs".to_string(),
                ));
            }
            crate::tls::build_loopback_insecure_tls_config()
        } else {
            crate::tls::build_tls_config()
        };
        let mut builder = reqwest::Client::builder()
            .use_preconfigured_tls(tls_config)
            // Never follow redirects: a 307/308 would replay the refresh
            // body or the OIDC callback query (code) to another location.
            // A 3xx surfaces as an ordinary non-2xx `Status` error.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(config.timeout);
        if let Some(cf) = &options.cf_access {
            let headers = cf
                .headers()
                .map_err(|err| ElderError::Setup(err.to_string()))?;
            builder = builder.default_headers(headers);
        }
        let http = builder
            .build()
            .map_err(|err| ElderError::Setup(err.to_string()))?;
        Ok(ElderClient {
            http,
            base_url: normalize_origin(&config.base_url),
            store,
            refresh_skew: config.refresh_skew,
            refresh_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// The normalised origin requests are sent to (no credentials in it).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Sends `builder` and returns the status and raw body.
    async fn send(&self, builder: reqwest::RequestBuilder) -> Result<(u16, Vec<u8>), ElderError> {
        let response = builder
            .send()
            .await
            .map_err(|err| ElderError::Transport(err.without_url().to_string()))?;
        let status = response.status().as_u16();
        let bytes = response
            .bytes()
            .await
            .map_err(|err| ElderError::Transport(err.without_url().to_string()))?;
        Ok((status, bytes.to_vec()))
    }

    /// Maps a finished response to `T` or a typed error (401/403 -> `Auth`).
    fn finish<T: DeserializeOwned>(status: u16, bytes: &[u8]) -> Result<T, ElderError> {
        if (200..300).contains(&status) {
            return serde_json::from_slice(bytes)
                .map_err(|err| ElderError::Decode(err.to_string()));
        }
        let body = parse_error_body(bytes);
        if status == 401 || status == 403 {
            return Err(ElderError::Auth { status, body });
        }
        Err(ElderError::Status { status, body })
    }

    /// Unauthenticated GET of `path` (already including any `/api/v1`).
    async fn get_public<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<T, ElderError> {
        let builder = self
            .http
            .get(format!("{}{path}", self.base_url))
            .query(query);
        tracing::debug!(path, "elder GET (public)");
        let (status, bytes) = self.send(builder).await?;
        Self::finish(status, &bytes)
    }

    /// `GET /healthz`.
    pub async fn healthz(&self) -> Result<Health, ElderError> {
        self.get_public("/healthz", &[]).await
    }

    /// `GET /api/v1/status` (unauthenticated).
    pub async fn status(&self) -> Result<ServerStatus, ElderError> {
        self.get_public(&format!("{API}/status"), &[]).await
    }

    /// `GET /api/v1/sso/oidc/authorize/<idp_id>`: asks Elder for the IdP
    /// authorization URL for `redirect_uri` (Elder generates the `state`).
    pub async fn oidc_authorize(
        &self,
        idp_id: i64,
        redirect_uri: &str,
    ) -> Result<Authorization, ElderError> {
        if idp_id < 1 {
            return Err(ElderError::Invalid("idp id must be >= 1".into()));
        }
        self.get_public(
            &format!("{API}/sso/oidc/authorize/{idp_id}"),
            &[("redirect_uri", redirect_uri.to_string())],
        )
        .await
    }

    /// `GET /api/v1/sso/oidc/callback`: exchanges the authorization `code`
    /// for Elder JWTs and stores them. A reply without tokens (Elder's MFA
    /// gate answers differently) is an error, never a half-logged-in state.
    pub async fn oidc_complete(
        &self,
        idp_id: i64,
        code: &str,
        redirect_uri: &str,
    ) -> Result<Tokens, ElderError> {
        let reply: CallbackResponse = self
            .get_public(
                &format!("{API}/sso/oidc/callback"),
                &[
                    ("code", code.to_string()),
                    ("idp_id", idp_id.to_string()),
                    ("redirect_uri", redirect_uri.to_string()),
                ],
            )
            .await?;
        let (Some(access), Some(refresh)) = (reply.access_token, reply.refresh_token) else {
            return Err(ElderError::Decode(
                "OIDC callback returned no tokens (an MFA step-up is not supported by the CLI)"
                    .into(),
            ));
        };
        let tokens = Tokens {
            expires_at: expiry_for(&access, reply.expires_in),
            access_token: access,
            refresh_token: refresh,
        };
        self.store.save(&tokens).await?;
        tracing::info!("elder session stored after OIDC login");
        Ok(tokens)
    }

    /// Removes the stored session (local logout).
    pub async fn logout(&self) -> Result<(), ElderError> {
        self.store.clear().await
    }

    /// Describes the stored session without any network call.
    pub async fn session(&self) -> Result<Option<SessionInfo>, ElderError> {
        let Some(tokens) = self.store.load().await? else {
            return Ok(None);
        };
        let claims = decode_claims(&tokens.access_token);
        let expires_at = tokens.expires_at.or(claims.as_ref().and_then(|c| c.exp));
        Ok(Some(SessionInfo {
            principal: claims.as_ref().and_then(|c| c.principal()),
            expires_at,
            access_expired: expires_at.is_some_and(|exp| exp <= now_secs()),
        }))
    }

    /// Whether `tokens`' access token expires within the refresh skew.
    fn is_expiring(&self, tokens: &Tokens) -> bool {
        tokens
            .expires_at
            .is_some_and(|exp| exp <= now_secs().saturating_add(self.refresh_skew.as_secs()))
    }

    /// Loads the session, refreshing first when the access token is expiring.
    async fn fresh_tokens(&self) -> Result<Tokens, ElderError> {
        let tokens = self.store.load().await?.ok_or(ElderError::NotLoggedIn)?;
        if self.is_expiring(&tokens) {
            return self.refresh_if_stale(&tokens.access_token).await;
        }
        Ok(tokens)
    }

    /// Refreshes under the lock unless another task already replaced
    /// `stale_access` with a usable token.
    async fn refresh_if_stale(&self, stale_access: &str) -> Result<Tokens, ElderError> {
        let _guard = self.refresh_lock.lock().await;
        let stored = self.store.load().await?.ok_or(ElderError::NotLoggedIn)?;
        if stored.access_token != stale_access && !self.is_expiring(&stored) {
            return Ok(stored);
        }
        self.refresh(&stored).await
    }

    /// Performs one refresh with `stored.refresh_token`, persists the result,
    /// and returns it. Any failure is [`ElderError::SessionExpired`]; a 401
    /// (token expired / rotated out) also clears the dead session.
    async fn refresh(&self, stored: &Tokens) -> Result<Tokens, ElderError> {
        let principal = decode_claims(&stored.access_token)
            .and_then(|c| c.principal())
            .or_else(|| decode_claims(&stored.refresh_token).and_then(|c| c.principal()))
            .unwrap_or(Principal::Portal);
        let path = match principal {
            Principal::Portal => format!("{API}/portal-auth/refresh"),
            Principal::Identity => format!("{API}/auth/refresh"),
        };
        tracing::debug!(principal = principal.as_str(), "elder token refresh");
        let builder = self
            .http
            .post(format!("{}{path}", self.base_url))
            .json(&serde_json::json!({ "refresh_token": stored.refresh_token }));
        let (status, bytes) = match self.send(builder).await {
            Ok(reply) => reply,
            Err(err) => {
                return Err(ElderError::SessionExpired {
                    reason: err.to_string(),
                });
            }
        };
        if !(200..300).contains(&status) {
            let body = parse_error_body(&bytes);
            if status == 401
                && let Err(err) = self.store.clear().await
            {
                tracing::warn!(error = %err, "could not clear dead elder session");
            }
            tracing::warn!(status, "elder token refresh rejected");
            return Err(ElderError::SessionExpired {
                reason: format!("HTTP {status}: {body}"),
            });
        }
        let reply: RefreshResponse =
            serde_json::from_slice(&bytes).map_err(|_| ElderError::SessionExpired {
                reason: "unreadable refresh response".into(),
            })?;
        let tokens = Tokens {
            expires_at: expiry_for(&reply.access_token, reply.expires_in),
            refresh_token: reply
                .refresh_token
                .unwrap_or_else(|| stored.refresh_token.clone()),
            access_token: reply.access_token,
        };
        self.store.save(&tokens).await?;
        tracing::info!("elder session refreshed");
        Ok(tokens)
    }

    /// Sends one bearer GET.
    async fn bearer_get(
        &self,
        path: &str,
        query: &[(&str, String)],
        access: &str,
    ) -> Result<(u16, Vec<u8>), ElderError> {
        let builder = self
            .http
            .get(format!("{}{path}", self.base_url))
            .query(query)
            .bearer_auth(access);
        tracing::debug!(path, "elder GET (bearer)");
        self.send(builder).await
    }

    /// Authenticated GET with proactive refresh and one 401 -> refresh -> retry.
    async fn authed_get<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<T, ElderError> {
        let tokens = self.fresh_tokens().await?;
        let (status, bytes) = self.bearer_get(path, query, &tokens.access_token).await?;
        if status != 401 {
            return Self::finish(status, &bytes);
        }
        tracing::info!(path, "elder 401: refreshing once and retrying");
        let renewed = self.refresh_if_stale(&tokens.access_token).await?;
        let (status, bytes) = self.bearer_get(path, query, &renewed.access_token).await?;
        Self::finish(status, &bytes)
    }

    /// The principal of the stored session, from its access token's claims.
    async fn principal(&self) -> Result<Principal, ElderError> {
        let tokens = self.fresh_tokens().await?;
        decode_claims(&tokens.access_token)
            .and_then(|c| c.principal())
            .ok_or_else(|| ElderError::Decode("stored session token is not an Elder JWT".into()))
    }

    /// The signed-in user's profile. Portal (OIDC) sessions read
    /// `/portal-auth/me`; identity sessions read `/profile/me` — the latter
    /// looks the JWT `sub` up in `identities`, so it is wrong for portal ids.
    pub async fn whoami(&self) -> Result<Whoami, ElderError> {
        let principal = self.principal().await?;
        let path = match principal {
            Principal::Portal => format!("{API}/portal-auth/me"),
            Principal::Identity => format!("{API}/profile/me"),
        };
        let profile: Profile = self.authed_get(&path, &[]).await?;
        Ok(Whoami { principal, profile })
    }

    /// `GET /api/v1/issues` with the given filters.
    pub async fn list_issues(&self, query: &IssueQuery) -> Result<Paginated<Issue>, ElderError> {
        let mut params: Vec<(&str, String)> = Vec::new();
        if let Some(id) = query.assignee_id {
            params.push(("assignee_id", id.to_string()));
        }
        if let Some(status) = &query.status {
            params.push(("status", status.clone()));
        }
        if let Some(priority) = &query.priority {
            params.push(("priority", priority.clone()));
        }
        if let Some(page) = query.page {
            params.push(("page", page.to_string()));
        }
        if let Some(per_page) = query.per_page {
            params.push(("per_page", per_page.to_string()));
        }
        self.authed_get(&format!("{API}/issues"), &params).await
    }

    /// `GET /api/v1/issues/<id>`.
    pub async fn get_issue(&self, id: i64) -> Result<Issue, ElderError> {
        if id < 1 {
            return Err(ElderError::Invalid("issue id must be >= 1".into()));
        }
        self.authed_get(&format!("{API}/issues/{id}"), &[]).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Origins normalise identically with or without slash and `/api/v1`.
    #[test]
    fn origin_normalisation() {
        for raw in [
            "https://elderrms.app",
            "https://elderrms.app/",
            "https://elderrms.app/api/v1",
            "https://elderrms.app/api/v1/",
            " https://elderrms.app ",
        ] {
            assert_eq!(normalize_origin(raw), "https://elderrms.app", "{raw}");
        }
    }

    /// The `exp` claim wins; `expires_in` is the fallback; opaque + none is None.
    #[test]
    fn expiry_prefers_the_claim() {
        let jwt = crate::jwt::fixture_token(&serde_json::json!({"exp": 1234u64}));
        assert_eq!(expiry_for(&jwt, Some(99)), Some(1234));
        let fallback = expiry_for("opaque", Some(100)).expect("fallback");
        assert!(fallback >= now_secs() + 99);
        assert_eq!(expiry_for("opaque", None), None);
    }
}
