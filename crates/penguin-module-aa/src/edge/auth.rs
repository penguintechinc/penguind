//! JWT authentication (`ES256`, `EdDSA`, `HS256`, and OIDC JWKS), scope/tenant
//! enforcement, and attenuated token minting for `penguin-module-aa`'s WSS edge.
//!
//! Secrets (HS256 key, local session JWT, WaddleAI bearer token) are persisted
//! solely via `host.secrets()` (`penguin-secrets`), never YAML config or argv.

use std::collections::BTreeSet;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ED25519};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::core::AaAuthMode;
use crate::edge::dto::{MintEdgeTokenRequest, MintEdgeTokenResponse};
use crate::edge::error::EdgeError;
use crate::edge::tls::ensure_rustls_crypto_provider;

/// Default local tenant public UUID.
pub const DEFAULT_TENANT_PUBLIC_ID: &str = "00000000-0000-4000-8000-000000000001";

/// Issuer claim for local-mode edge session JWTs.
pub const LOCAL_JWT_ISSUER: &str = "penguin-aa-edge-local";

/// Audience claim for local-mode edge session JWTs.
pub const LOCAL_JWT_AUDIENCE: &str = "penguin-aa-edge";

/// Default local-mode JWT lifetime in seconds (1 hour).
pub const DEFAULT_JWT_TTL_SECS: i64 = 3_600;

/// Maximum local-mode JWT lifetime in seconds (24 hours).
pub const MAX_JWT_TTL_SECS: i64 = 86_400;

/// Minimum local-mode JWT lifetime in seconds (1 minute).
pub const MIN_JWT_TTL_SECS: i64 = 60;

/// OIDC scope granting read access to assistant resources.
pub const SCOPE_ASSISTANT_READ: &str = "assistant:read";

/// OIDC scope granting write access to assistant resources.
pub const SCOPE_ASSISTANT_WRITE: &str = "assistant:write";

/// OIDC scope granting administrative write access to rules and attenuated token minting.
pub const SCOPE_RULES_ADMIN: &str = "rules:admin";

const DEFAULT_CLOCK_SKEW_LEEWAY_SECS: u64 = 30;

/// Signing algorithm used by [`EdgeJwtAuthenticator`] in local mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LocalJwtAlgorithm {
    /// Ephemeral Ed25519 (`EdDSA`) key pair.
    #[default]
    EdDsa,
    /// Ephemeral ECDSA P-256 (`ES256`) key pair.
    Es256,
    /// Symmetric HMAC-SHA256 (`HS256`) secret key.
    Hs256,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum StringOrVec {
    One(String),
    Many(Vec<String>),
}

impl StringOrVec {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(s) => vec![s],
            Self::Many(v) => v,
        }
    }
}

/// Canonical JWT claims validated on every AA edge connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeJwtClaims {
    /// Subject (`sub`) claim identifying the caller.
    pub sub: String,
    /// Issuer (`iss`) claim.
    pub iss: String,
    /// Audience (`aud`) claim.
    aud: StringOrVec,
    /// Issued-at (`iat`) Unix timestamp in seconds.
    pub iat: i64,
    /// Expiration (`exp`) Unix timestamp in seconds.
    pub exp: i64,
    /// Optional not-before (`nbf`) Unix timestamp in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    /// Optional token ID (`jti`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// Mandatory tenant public UUID (`tenant` claim).
    pub tenant: Option<String>,
    /// Team identifiers (`teams` claim).
    #[serde(skip_serializing_if = "Option::is_none")]
    teams: Option<StringOrVec>,
    /// Space-delimited or list OIDC `scope` claim.
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<StringOrVec>,
    /// Optional Azure/Okta `scp` claim.
    #[serde(skip_serializing_if = "Option::is_none")]
    scp: Option<StringOrVec>,
    /// Display/audit-only roles claim (never used for authorization decisions).
    #[serde(skip_serializing_if = "Option::is_none")]
    roles: Option<Vec<String>>,
}

/// Verified caller identity attached to every authenticated AA edge request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeIdentity {
    /// Active authentication mode (`Local` or `Oidc`).
    pub auth_mode: AaAuthMode,
    /// Mandatory tenant UUID enforced on every request context.
    pub tenant_public_id: Uuid,
    /// Verified JWT `sub` claim (never trusted from caller payload).
    pub subject: String,
    /// Team identifiers asserted by the token.
    pub teams: Vec<String>,
    /// Normalized OIDC scopes (`resource:action`) governing all authorization checks.
    pub scopes: BTreeSet<String>,
    /// Display/audit-only roles (never used for authorization).
    pub audit_roles: Vec<String>,
    /// Token expiration Unix timestamp (seconds).
    pub exp: i64,
}

impl EdgeIdentity {
    /// Returns `true` when `scopes` permits `required` (`resource:action`),
    /// supporting `*:admin`, `*:action`, and `{resource}:admin` wildcards.
    pub fn has_scope(&self, required: &str) -> bool {
        if self.scopes.contains(required) || self.scopes.contains("*:admin") {
            return true;
        }
        if let Some((resource, action)) = required.split_once(':') {
            let wildcard_action = format!("*:{action}");
            let resource_admin = format!("{resource}:admin");
            return self.scopes.contains(&wildcard_action) || self.scopes.contains(&resource_admin);
        }
        false
    }

    /// Fails loudly with [`EdgeError::Forbidden`] if `required` scope is missing.
    pub fn require_scope(&self, required: &str) -> Result<(), EdgeError> {
        if self.has_scope(required) {
            Ok(())
        } else {
            Err(EdgeError::Forbidden(format!(
                "missing required scope `{required}`"
            )))
        }
    }

    /// Verifies that an optional request-supplied `tenant_id` matches this token's `tenant` claim.
    pub fn verify_tenant_match(&self, requested_tenant: Option<&str>) -> Result<(), EdgeError> {
        let Some(raw) = requested_tenant.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(());
        };
        let parsed = Uuid::parse_str(raw).map_err(|_| {
            EdgeError::Forbidden(format!("request tenant_id {raw:?} is not a valid UUID"))
        })?;
        if parsed != self.tenant_public_id {
            return Err(EdgeError::Forbidden(format!(
                "request tenant {parsed} does not match token tenant {}",
                self.tenant_public_id
            )));
        }
        Ok(())
    }
}

#[derive(Clone)]
struct LocalSigner {
    algorithm: Algorithm,
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
    kid: String,
}

impl std::fmt::Debug for LocalSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSigner")
            .field("algorithm", &self.algorithm)
            .field("kid", &self.kid)
            .finish()
    }
}

#[derive(Clone)]
struct OidcVerifierConfig {
    issuer_url: String,
    audience: String,
    decoding_key: Option<DecodingKey>,
}

impl std::fmt::Debug for OidcVerifierConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcVerifierConfig")
            .field("issuer_url", &self.issuer_url)
            .field("audience", &self.audience)
            .finish()
    }
}

#[derive(Clone, Debug)]
enum AuthBackend {
    Local(LocalSigner),
    Oidc(Arc<OidcVerifierConfig>),
}

/// Pure-Rust JWT authenticator supporting local-mode `EdDSA` / `ES256` / `HS256`
/// session JWTs and OIDC bearer verification.
#[derive(Clone, Debug)]
pub struct EdgeJwtAuthenticator {
    mode: AaAuthMode,
    backend: AuthBackend,
}

impl EdgeJwtAuthenticator {
    /// Constructs a local-mode [`EdgeJwtAuthenticator`] using an ephemeral `EdDSA` key pair.
    pub fn new_local_eddsa() -> Result<Self, EdgeError> {
        ensure_rustls_crypto_provider();
        Ok(Self {
            mode: AaAuthMode::Local,
            backend: AuthBackend::Local(generate_ephemeral_eddsa_signer()?),
        })
    }

    /// Constructs a local-mode [`EdgeJwtAuthenticator`] using an ephemeral `ES256` key pair.
    pub fn new_local_es256() -> Result<Self, EdgeError> {
        ensure_rustls_crypto_provider();
        Ok(Self {
            mode: AaAuthMode::Local,
            backend: AuthBackend::Local(generate_ephemeral_es256_signer()?),
        })
    }

    /// Constructs a local-mode [`EdgeJwtAuthenticator`] using an `HS256` shared secret.
    pub fn new_local_hs256(secret: &[u8]) -> Result<Self, EdgeError> {
        if secret.len() < 32 {
            return Err(EdgeError::Unauthorized(
                "HS256 edge secret must be at least 32 bytes".to_string(),
            ));
        }
        Ok(Self {
            mode: AaAuthMode::Local,
            backend: AuthBackend::Local(LocalSigner {
                algorithm: Algorithm::HS256,
                encoding_key: EncodingKey::from_secret(secret),
                decoding_key: DecodingKey::from_secret(secret),
                kid: Uuid::new_v4().to_string(),
            }),
        })
    }

    /// Constructs an OIDC-mode [`EdgeJwtAuthenticator`] with an issuer and audience.
    pub fn new_oidc(
        issuer_url: String,
        audience: String,
        decoding_key: Option<DecodingKey>,
    ) -> Result<Self, EdgeError> {
        if issuer_url.trim().is_empty() || audience.trim().is_empty() {
            return Err(EdgeError::Unauthorized(
                "OIDC mode requires non-empty issuer_url and audience".to_string(),
            ));
        }
        Ok(Self {
            mode: AaAuthMode::Oidc,
            backend: AuthBackend::Oidc(Arc::new(OidcVerifierConfig {
                issuer_url: issuer_url.trim().trim_end_matches('/').to_string(),
                audience: audience.trim().to_string(),
                decoding_key,
            })),
        })
    }

    /// Returns the active [`AaAuthMode`].
    pub const fn mode(&self) -> AaAuthMode {
        self.mode
    }

    /// Authenticates an incoming bearer JWT string, returning [`EdgeIdentity`] or failing loudly.
    pub fn authenticate_token(&self, token: &str) -> Result<EdgeIdentity, EdgeError> {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return Err(EdgeError::Unauthorized(
                "missing bearer JWT token".to_string(),
            ));
        }

        let header = decode_header(trimmed)
            .map_err(|err| EdgeError::Unauthorized(format!("malformed JWT header: {err}")))?;

        match &self.backend {
            AuthBackend::Local(signer) => {
                if header.alg != signer.algorithm {
                    return Err(EdgeError::Unauthorized(format!(
                        "unsupported JWT algorithm {:?}; expected {:?}",
                        header.alg, signer.algorithm
                    )));
                }
                let mut validation = Validation::new(signer.algorithm);
                validation.set_issuer(&[LOCAL_JWT_ISSUER]);
                validation.set_audience(&[LOCAL_JWT_AUDIENCE]);
                validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
                validation.validate_exp = true;
                validation.validate_nbf = true;
                validation.leeway = DEFAULT_CLOCK_SKEW_LEEWAY_SECS;

                let token_data =
                    decode::<EdgeJwtClaims>(trimmed, &signer.decoding_key, &validation).map_err(
                        |err| EdgeError::Unauthorized(format!("JWT validation failed: {err}")),
                    )?;
                claims_to_identity(AaAuthMode::Local, token_data.claims)
            }
            AuthBackend::Oidc(oidc) => {
                let Some(ref key) = oidc.decoding_key else {
                    return Err(EdgeError::Unauthorized(
                        "OIDC JWKS key not loaded; refusing unverified token".to_string(),
                    ));
                };
                let mut validation = Validation::new(header.alg);
                validation
                    .set_issuer(&[oidc.issuer_url.as_str(), &format!("{}/", oidc.issuer_url)]);
                validation.set_audience(&[oidc.audience.as_str()]);
                validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
                validation.validate_exp = true;
                validation.validate_nbf = true;
                validation.leeway = DEFAULT_CLOCK_SKEW_LEEWAY_SECS;

                let token_data = decode::<EdgeJwtClaims>(trimmed, key, &validation)
                    .map_err(|err| EdgeError::Unauthorized(format!("OIDC JWT failed: {err}")))?;
                claims_to_identity(AaAuthMode::Oidc, token_data.claims)
            }
        }
    }

    /// Mints a signed local-mode JWT (`EdDSA`, `ES256`, or `HS256`).
    pub fn mint_local_token(
        &self,
        subject: &str,
        tenant: Uuid,
        teams: Vec<String>,
        scopes: Vec<String>,
        roles: Vec<String>,
        ttl_secs: i64,
    ) -> Result<(String, i64), EdgeError> {
        let AuthBackend::Local(ref signer) = self.backend else {
            return Err(EdgeError::Forbidden(
                "local edge token minting is disabled in auth_mode=oidc".to_string(),
            ));
        };

        let clean_sub = subject.trim();
        if clean_sub.is_empty() {
            return Err(EdgeError::InvalidRequest(
                "JWT subject must not be empty".to_string(),
            ));
        }
        if !(MIN_JWT_TTL_SECS..=MAX_JWT_TTL_SECS).contains(&ttl_secs) {
            return Err(EdgeError::InvalidRequest(format!(
                "ttl_secs must be between {MIN_JWT_TTL_SECS} and {MAX_JWT_TTL_SECS}"
            )));
        }

        let clean_scopes: Vec<String> = scopes
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if clean_scopes.is_empty() {
            return Err(EdgeError::InvalidRequest(
                "scopes must not be empty".to_string(),
            ));
        }

        let now = OffsetDateTime::now_utc().unix_timestamp();
        let exp = now.saturating_add(ttl_secs);
        let claims = EdgeJwtClaims {
            sub: clean_sub.to_string(),
            iss: LOCAL_JWT_ISSUER.to_string(),
            aud: StringOrVec::One(LOCAL_JWT_AUDIENCE.to_string()),
            iat: now,
            exp,
            nbf: Some(now),
            jti: Some(Uuid::new_v4().to_string()),
            tenant: Some(tenant.to_string()),
            teams: if teams.is_empty() {
                None
            } else {
                Some(StringOrVec::Many(teams))
            },
            scope: Some(StringOrVec::One(clean_scopes.join(" "))),
            scp: None,
            roles: if roles.is_empty() { None } else { Some(roles) },
        };

        let mut header = Header::new(signer.algorithm);
        header.kid = Some(signer.kid.clone());
        let token = encode(&header, &claims, &signer.encoding_key)
            .map_err(|err| EdgeError::Tls(format!("failed signing edge session JWT: {err}")))?;
        Ok((token, exp))
    }

    /// Mints an attenuated local-mode JWT for a sub-agent or sandbox workload.
    ///
    /// Enforces `rules:admin` on `caller`, forbids scope or team expansion, and
    /// binds `tenant` strictly to `caller.tenant_public_id`.
    pub fn mint_attenuated_token(
        &self,
        caller: &EdgeIdentity,
        req: &MintEdgeTokenRequest,
    ) -> Result<MintEdgeTokenResponse, EdgeError> {
        caller.require_scope(SCOPE_RULES_ADMIN)?;

        if req.scopes.is_empty() {
            return Err(EdgeError::InvalidRequest(
                "scopes must not be empty when minting an attenuated token".to_string(),
            ));
        }

        let mut granted_scopes = Vec::with_capacity(req.scopes.len());
        for raw_scope in &req.scopes {
            let scope = raw_scope.trim();
            if scope.is_empty() {
                continue;
            }
            if !caller.has_scope(scope) {
                return Err(EdgeError::Forbidden(format!(
                    "cannot mint attenuated token with unheld scope `{scope}`"
                )));
            }
            if !granted_scopes.iter().any(|existing| existing == scope) {
                granted_scopes.push(scope.to_string());
            }
        }
        if granted_scopes.is_empty() {
            return Err(EdgeError::InvalidRequest(
                "scopes must contain at least one valid scope".to_string(),
            ));
        }

        let teams = if req.teams.is_empty() {
            caller.teams.clone()
        } else {
            let mut validated_teams = Vec::with_capacity(req.teams.len());
            for raw_team in &req.teams {
                let team = raw_team.trim();
                if team.is_empty() {
                    continue;
                }
                if !caller.teams.iter().any(|held| held == team) {
                    return Err(EdgeError::Forbidden(format!(
                        "cannot mint attenuated token for unheld team `{team}`"
                    )));
                }
                validated_teams.push(team.to_string());
            }
            validated_teams
        };

        let subject = req
            .subject
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&caller.subject)
            .to_string();

        let ttl_secs = req.ttl_secs.unwrap_or(DEFAULT_JWT_TTL_SECS);
        let (token, exp) = self.mint_local_token(
            &subject,
            caller.tenant_public_id,
            teams,
            granted_scopes.clone(),
            Vec::new(),
            ttl_secs,
        )?;

        Ok(MintEdgeTokenResponse {
            ok: true,
            token,
            subject,
            tenant_id: caller.tenant_public_id.to_string(),
            scopes: granted_scopes,
            expires_at_unix: exp,
        })
    }
}

fn generate_ephemeral_eddsa_signer() -> Result<LocalSigner, EdgeError> {
    let kp = KeyPair::generate_for(&PKCS_ED25519)
        .map_err(|err| EdgeError::Tls(format!("failed generating ephemeral EdDSA key: {err}")))?;
    let der = Zeroizing::new(kp.serialize_der());
    let encoding_key = EncodingKey::from_ed_der(&der);
    let decoding_key = DecodingKey::from_ed_der(kp.public_key_raw());
    Ok(LocalSigner {
        algorithm: Algorithm::EdDSA,
        encoding_key,
        decoding_key,
        kid: Uuid::new_v4().to_string(),
    })
}

fn generate_ephemeral_es256_signer() -> Result<LocalSigner, EdgeError> {
    let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|err| EdgeError::Tls(format!("failed generating ephemeral ES256 key: {err}")))?;
    let der = Zeroizing::new(kp.serialize_der());
    let encoding_key = EncodingKey::from_ec_der(&der);

    let raw_pub = kp.public_key_raw();
    if raw_pub.len() != 65 || raw_pub[0] != 0x04 {
        return Err(EdgeError::Tls(
            "unexpected uncompressed EC P-256 public key layout".to_string(),
        ));
    }
    let x = URL_SAFE_NO_PAD.encode(&raw_pub[1..33]);
    let y = URL_SAFE_NO_PAD.encode(&raw_pub[33..65]);
    let decoding_key = DecodingKey::from_ec_components(&x, &y)
        .map_err(|err| EdgeError::Tls(format!("failed building ES256 decoding key: {err}")))?;
    Ok(LocalSigner {
        algorithm: Algorithm::ES256,
        encoding_key,
        decoding_key,
        kid: Uuid::new_v4().to_string(),
    })
}

fn claims_to_identity(
    auth_mode: AaAuthMode,
    claims: EdgeJwtClaims,
) -> Result<EdgeIdentity, EdgeError> {
    let subject = claims.sub.trim().to_string();
    if subject.is_empty() {
        return Err(EdgeError::Unauthorized(
            "JWT sub claim must not be empty".to_string(),
        ));
    }

    let tenant_raw = claims
        .tenant
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| EdgeError::Unauthorized("missing mandatory tenant claim".to_string()))?;

    let tenant_public_id = Uuid::parse_str(tenant_raw).map_err(|_| {
        EdgeError::Unauthorized(format!(
            "mandatory tenant claim {tenant_raw:?} is not a valid UUID"
        ))
    })?;

    let teams: Vec<String> = claims
        .teams
        .map(StringOrVec::into_vec)
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let mut scopes = BTreeSet::new();
    for claim in [claims.scope, claims.scp].into_iter().flatten() {
        for item in claim.into_vec() {
            for part in item.split_whitespace() {
                let s = part.trim();
                if !s.is_empty() {
                    scopes.insert(s.to_string());
                }
            }
        }
    }

    Ok(EdgeIdentity {
        auth_mode,
        tenant_public_id,
        subject,
        teams,
        scopes,
        audit_roles: claims.roles.unwrap_or_default(),
        exp: claims.exp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eddsa_and_hs256_mint_and_authenticate_roundtrip() {
        let tenant = Uuid::parse_str(DEFAULT_TENANT_PUBLIC_ID).unwrap();

        let eddsa = EdgeJwtAuthenticator::new_local_eddsa().expect("eddsa init");
        let (tok, _exp) = eddsa
            .mint_local_token(
                "user-1",
                tenant,
                vec!["team-a".to_string()],
                vec![
                    SCOPE_ASSISTANT_READ.to_string(),
                    SCOPE_ASSISTANT_WRITE.to_string(),
                    SCOPE_RULES_ADMIN.to_string(),
                ],
                vec!["admin".to_string()],
                300,
            )
            .expect("mint eddsa");
        let id = eddsa.authenticate_token(&tok).expect("verify eddsa");
        assert_eq!(id.subject, "user-1");
        assert_eq!(id.tenant_public_id, tenant);
        assert!(id.has_scope(SCOPE_ASSISTANT_READ));

        let hs256 = EdgeJwtAuthenticator::new_local_hs256(&[0x42u8; 32]).expect("hs256 init");
        let (hs_tok, _) = hs256
            .mint_local_token(
                "user-2",
                tenant,
                vec![],
                vec![SCOPE_ASSISTANT_READ.to_string()],
                vec![],
                300,
            )
            .expect("mint hs256");
        let hs_id = hs256.authenticate_token(&hs_tok).expect("verify hs256");
        assert_eq!(hs_id.subject, "user-2");

        // Cross-verifier rejection (algorithm mismatch).
        assert!(matches!(
            hs256.authenticate_token(&tok),
            Err(EdgeError::Unauthorized(_))
        ));
    }

    #[test]
    fn attenuated_mint_blocks_scope_escalation() {
        let tenant = Uuid::parse_str(DEFAULT_TENANT_PUBLIC_ID).unwrap();
        let auth = EdgeJwtAuthenticator::new_local_eddsa().expect("eddsa init");
        let (admin_tok, _) = auth
            .mint_local_token(
                "admin-1",
                tenant,
                vec!["team-a".to_string()],
                vec![
                    SCOPE_ASSISTANT_READ.to_string(),
                    SCOPE_RULES_ADMIN.to_string(),
                ],
                vec![],
                300,
            )
            .expect("mint");
        let admin_id = auth.authenticate_token(&admin_tok).expect("verify");

        let ok = auth
            .mint_attenuated_token(
                &admin_id,
                &MintEdgeTokenRequest {
                    subject: Some("sandbox-1".to_string()),
                    scopes: vec![SCOPE_ASSISTANT_READ.to_string()],
                    teams: vec!["team-a".to_string()],
                    ttl_secs: Some(120),
                },
            )
            .expect("attenuated mint");
        let child = auth.authenticate_token(&ok.token).expect("verify child");
        assert_eq!(child.subject, "sandbox-1");
        assert!(child.has_scope(SCOPE_ASSISTANT_READ));
        assert!(!child.has_scope(SCOPE_ASSISTANT_WRITE));

        let escalated = auth.mint_attenuated_token(
            &admin_id,
            &MintEdgeTokenRequest {
                subject: None,
                scopes: vec![SCOPE_ASSISTANT_WRITE.to_string()],
                teams: vec![],
                ttl_secs: Some(120),
            },
        );
        assert!(matches!(escalated, Err(EdgeError::Forbidden(_))));
    }
}
