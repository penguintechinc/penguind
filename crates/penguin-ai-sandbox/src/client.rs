//! HTTP client for WaddleAI's `/api/v1/ai-sandbox/agent/*` machine API.
//!
//! Implements the exact request/response envelopes and status-code semantics
//! documented in `docs/docs-site/docs/administration/ai-sandbox-machine-api.md`.

use std::time::Duration;

use reqwest::header::{ETAG, IF_NONE_MATCH, RETRY_AFTER};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::AiSandboxError;
use crate::policy::{EffectivePolicy, validate_strict_text};
use crate::tls;

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Success envelope returned by WaddleAI routes.
#[derive(Debug, Deserialize)]
struct SuccessEnvelope<T> {
    data: T,
}

/// Error payload returned by WaddleAI routes.
#[derive(Debug, Deserialize)]
struct ErrorPayload {
    error: Option<String>,
    field: Option<String>,
    max_bytes: Option<u64>,
}

/// Request body for `POST /api/v1/ai-sandbox/agent/enroll`.
#[derive(Debug, Serialize)]
struct EnrollRequest<'a> {
    name: &'a str,
    platform: &'a str,
    module_version: &'a str,
}

/// Response `data` from `POST /api/v1/ai-sandbox/agent/enroll`.
#[derive(Debug, Clone, Deserialize)]
pub struct EnrollResponse {
    /// Assigned machine UUID.
    pub machine_id: String,
    /// Machine credential (`wasm_...`, shown once).
    pub credential: String,
    /// Credential expiration instant (UTC `Z`).
    pub expires_at: String,
}

/// Response `data` from `POST /api/v1/ai-sandbox/agent/credential/rotate`.
#[derive(Debug, Clone, Deserialize)]
pub struct RotateResponse {
    /// New pending credential (`wasm_...`).
    pub credential: String,
    /// Provisional expiration instant (UTC `Z`).
    pub expires_at: String,
    /// Current credential expiry — pending credential must be activated by then.
    pub activate_by: String,
}

/// Response `data` from `GET /api/v1/ai-sandbox/agent/sync` on `200 OK`.
#[derive(Debug, Clone, Deserialize)]
pub struct SyncData {
    /// Full effective policy document.
    pub policy: EffectivePolicy,
    /// Policy-only SHA-256 hex digest (reported back as `applied_etag`).
    pub etag: String,
    /// Recommended poll interval in seconds (default 300).
    pub poll_interval_s: u64,
    /// Maximum offline duration in seconds before refusing new sandboxes (default 604800).
    pub max_stale_s: u64,
    /// Sorted list of running sandbox IDs with pending stop requests.
    #[serde(default)]
    pub stop_sandbox_ids: Vec<String>,
}

/// Outcome of `GET /api/v1/ai-sandbox/agent/sync`.
#[derive(Debug, Clone)]
pub enum SyncOutcome {
    /// `200 OK` with fresh policy/stops and optional HTTP `ETag` header.
    Modified {
        /// Parsed sync payload.
        data: Box<SyncData>,
        /// HTTP `ETag` header value (hashes policy etag + stop list).
        http_etag: Option<String>,
    },
    /// `304 Not Modified` — policy and stop list unchanged.
    NotModified,
}

/// One sandbox entry in `POST /api/v1/ai-sandbox/agent/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxStatusItem {
    /// Sandbox identifier (`[a-z0-9][a-z0-9._-]{0,127}`).
    pub sandbox_id: String,
    /// Agent profile name (`claude`, `codex`, `agy`, `opencode`, ...).
    pub agent: String,
    /// `"running"` or `"stopped"`.
    pub state: String,
    /// ISO-8601 timestamp with offset (`Z` or `±hh:mm`).
    pub started_at: String,
}

/// Request body for `POST /api/v1/ai-sandbox/agent/status`.
#[derive(Debug, Clone, Serialize)]
pub struct StatusReportRequest {
    /// Policy-only `etag` currently applied, or `None`.
    pub applied_etag: Option<String>,
    /// Last error encountered by the module, or `None`.
    pub last_error: Option<String>,
    /// Complete snapshot of sandboxes on this machine (max 200).
    pub sandboxes: Vec<SandboxStatusItem>,
}

#[derive(Debug, Deserialize)]
struct StatusReportResponse {
    recorded: u64,
}

/// One egress audit event in `POST /api/v1/ai-sandbox/agent/audit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Canonical lowercase UUID v4.
    pub event_id: String,
    /// ISO-8601 timestamp with offset (`Z` or `±hh:mm`).
    pub occurred_at: String,
    /// Sandbox ID that generated this event.
    pub sandbox_id: String,
    /// Destination host, or `None`.
    pub host: Option<String>,
    /// Destination TCP port (`1..=65535`).
    pub port: u16,
    /// Whether the connection was allowed.
    pub allowed: bool,
    /// Denial or allow reason, or `None`.
    pub reason: Option<String>,
    /// Client binary path from `/proc`, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    /// Matched policy rule, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
}

#[derive(Debug, Serialize)]
struct AuditUploadRequest<'a> {
    events: &'a [AuditEvent],
    dropped: u32,
}

/// Response `data` from `POST /api/v1/ai-sandbox/agent/audit`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AuditUploadResponse {
    /// Newly accepted events.
    pub accepted: u64,
    /// Deduplicated already-stored events.
    pub duplicates: u64,
}

/// Classified WaddleAI API error matching the module action table in
/// `ai-sandbox-machine-api.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiFailure {
    /// `400 Invalid request field` (do not resend same body).
    InvalidField {
        /// Field name reported by server.
        field: String,
    },
    /// `401` on enrollment token or machine credential.
    Unauthorized {
        /// Server message (`Invalid enrollment token` / `Invalid machine credential`).
        message: String,
    },
    /// `409` permanent team error on enrollment.
    TeamUnavailable,
    /// `409` transient store conflict (retry later).
    ConflictRetry,
    /// `410 Machine revoked`.
    MachineRevoked,
    /// `413` payload or item-count limit exceeded.
    PayloadTooLarge {
        /// Server error message.
        message: String,
        /// Optional `max_bytes` limit.
        max_bytes: Option<u64>,
    },
    /// `429` enrollment rate-limited.
    RateLimited {
        /// Optional `Retry-After` seconds.
        retry_after_s: Option<u64>,
    },
    /// `500 stored_policy_invalid`.
    StoredPolicyInvalid,
    /// `503 feature_disabled`.
    FeatureDisabled,
    /// `500`/`503` transient server/store error (keep last good policy, keep counting stale).
    TransientServerError {
        /// HTTP status code.
        status: u16,
        /// Error message.
        message: String,
    },
    /// Network or transport error.
    Transport(String),
}

impl std::fmt::Display for ApiFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApiFailure::InvalidField { field } => write!(f, "invalid request field: {field}"),
            ApiFailure::Unauthorized { message } => write!(f, "unauthorized: {message}"),
            ApiFailure::TeamUnavailable => write!(f, "team is no longer available for enrollment"),
            ApiFailure::ConflictRetry => write!(f, "transient conflict; retry"),
            ApiFailure::MachineRevoked => write!(f, "machine revoked"),
            ApiFailure::PayloadTooLarge { message, .. } => {
                write!(f, "payload too large: {message}")
            }
            ApiFailure::RateLimited { retry_after_s } => {
                write!(f, "rate limited (retry_after={retry_after_s:?}s)")
            }
            ApiFailure::StoredPolicyInvalid => write!(f, "stored policy invalid on server"),
            ApiFailure::FeatureDisabled => write!(f, "ai_sandbox feature disabled on server"),
            ApiFailure::TransientServerError { status, message } => {
                write!(f, "server error {status}: {message}")
            }
            ApiFailure::Transport(msg) => write!(f, "transport error: {msg}"),
        }
    }
}

/// Client for WaddleAI's `/api/v1/ai-sandbox/agent/*` endpoints.
#[derive(Clone)]
pub struct WaddleAiSandboxClient {
    base_url: String,
    http: Client,
}

impl WaddleAiSandboxClient {
    /// Builds a new client targeting `base_url` (e.g. `https://ai.penguintech.io`).
    pub fn new(base_url: &str) -> Result<Self, AiSandboxError> {
        let trimmed = base_url.trim().trim_end_matches('/').to_string();
        if trimmed.is_empty() {
            return Err(AiSandboxError::Config(
                "server_url must not be empty".to_string(),
            ));
        }
        let parsed = reqwest::Url::parse(&trimmed)
            .map_err(|e| AiSandboxError::Config(format!("invalid server_url: {e}")))?;
        let is_loopback = parsed
            .host_str()
            .is_some_and(|h| h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "[::1]");
        if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_loopback) {
            return Err(AiSandboxError::Config(
                "server_url must use https:// (http:// is allowed only for loopback)".to_string(),
            ));
        }
        let tls_cfg = tls::build_tls_config();
        let http = Client::builder()
            .use_preconfigured_tls(tls_cfg)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .build()
            .map_err(|e| AiSandboxError::Client(format!("failed to build HTTP client: {e}")))?;

        Ok(Self {
            base_url: trimmed,
            http,
        })
    }

    /// Enrolls this machine using a one-time `wase_...` enrollment token.
    pub async fn enroll(
        &self,
        enrollment_token: &Zeroizing<String>,
        name: &str,
        platform: &str,
        module_version: &str,
    ) -> Result<EnrollResponse, ApiFailure> {
        let name = validate_strict_text(name).map_err(|_| ApiFailure::InvalidField {
            field: "name".to_string(),
        })?;
        let platform = validate_strict_text(platform).map_err(|_| ApiFailure::InvalidField {
            field: "platform".to_string(),
        })?;
        let module_version =
            validate_strict_text(module_version).map_err(|_| ApiFailure::InvalidField {
                field: "module_version".to_string(),
            })?;

        let url = format!("{}/api/v1/ai-sandbox/agent/enroll", self.base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(enrollment_token.as_str())
            .json(&EnrollRequest {
                name: &name,
                platform: &platform,
                module_version: &module_version,
            })
            .send()
            .await
            .map_err(|e| ApiFailure::Transport(e.to_string()))?;

        parse_json_response(resp).await
    }

    /// Rotates the machine credential (`POST /api/v1/ai-sandbox/agent/credential/rotate`).
    pub async fn rotate_credential(
        &self,
        credential: &Zeroizing<String>,
    ) -> Result<RotateResponse, ApiFailure> {
        let url = format!(
            "{}/api/v1/ai-sandbox/agent/credential/rotate",
            self.base_url
        );
        let resp = self
            .http
            .post(&url)
            .bearer_auth(credential.as_str())
            .send()
            .await
            .map_err(|e| ApiFailure::Transport(e.to_string()))?;

        parse_json_response(resp).await
    }

    /// Polls effective policy and pending stop requests (`GET /api/v1/ai-sandbox/agent/sync`).
    pub async fn sync(
        &self,
        credential: &Zeroizing<String>,
        if_none_match: Option<&str>,
    ) -> Result<SyncOutcome, ApiFailure> {
        let url = format!("{}/api/v1/ai-sandbox/agent/sync", self.base_url);
        let mut req = self.http.get(&url).bearer_auth(credential.as_str());
        if let Some(etag) = if_none_match {
            req = req.header(IF_NONE_MATCH, etag);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| ApiFailure::Transport(e.to_string()))?;

        if resp.status() == StatusCode::NOT_MODIFIED {
            return Ok(SyncOutcome::NotModified);
        }

        let http_etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        let data: SyncData = parse_json_response(resp).await?;
        Ok(SyncOutcome::Modified {
            data: Box::new(data),
            http_etag,
        })
    }

    /// Reports the complete sandbox snapshot (`POST /api/v1/ai-sandbox/agent/status`).
    pub async fn report_status(
        &self,
        credential: &Zeroizing<String>,
        report: &StatusReportRequest,
    ) -> Result<u64, ApiFailure> {
        let url = format!("{}/api/v1/ai-sandbox/agent/status", self.base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(credential.as_str())
            .json(report)
            .send()
            .await
            .map_err(|e| ApiFailure::Transport(e.to_string()))?;

        let parsed: StatusReportResponse = parse_json_response(resp).await?;
        Ok(parsed.recorded)
    }

    /// Uploads a batch of audit events (`POST /api/v1/ai-sandbox/agent/audit`).
    pub async fn upload_audit(
        &self,
        credential: &Zeroizing<String>,
        events: &[AuditEvent],
        dropped: u32,
    ) -> Result<AuditUploadResponse, ApiFailure> {
        let url = format!("{}/api/v1/ai-sandbox/agent/audit", self.base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(credential.as_str())
            .json(&AuditUploadRequest { events, dropped })
            .send()
            .await
            .map_err(|e| ApiFailure::Transport(e.to_string()))?;

        parse_json_response(resp).await
    }
}

async fn parse_json_response<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, ApiFailure> {
    let status = resp.status();
    let retry_after_s = resp
        .headers()
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());

    let body = resp
        .bytes()
        .await
        .map_err(|e| ApiFailure::Transport(e.to_string()))?;

    if status.is_success() {
        let env: SuccessEnvelope<T> = serde_json::from_slice(&body)
            .map_err(|e| ApiFailure::Transport(format!("invalid response envelope: {e}")))?;
        return Ok(env.data);
    }

    let err_payload: ErrorPayload = serde_json::from_slice(&body).unwrap_or(ErrorPayload {
        error: None,
        field: None,
        max_bytes: None,
    });
    let msg = err_payload
        .error
        .unwrap_or_else(|| status.canonical_reason().unwrap_or("error").to_string());

    Err(classify_error(
        status,
        msg,
        err_payload.field,
        err_payload.max_bytes,
        retry_after_s,
    ))
}

fn classify_error(
    status: StatusCode,
    msg: String,
    field: Option<String>,
    max_bytes: Option<u64>,
    retry_after_s: Option<u64>,
) -> ApiFailure {
    match status {
        StatusCode::BAD_REQUEST => ApiFailure::InvalidField {
            field: field.unwrap_or_else(|| "body".to_string()),
        },
        StatusCode::UNAUTHORIZED => ApiFailure::Unauthorized { message: msg },
        StatusCode::CONFLICT => {
            if msg.contains("Team is no longer available") {
                ApiFailure::TeamUnavailable
            } else {
                ApiFailure::ConflictRetry
            }
        }
        StatusCode::GONE => ApiFailure::MachineRevoked,
        StatusCode::PAYLOAD_TOO_LARGE => ApiFailure::PayloadTooLarge {
            message: msg,
            max_bytes,
        },
        StatusCode::TOO_MANY_REQUESTS => ApiFailure::RateLimited { retry_after_s },
        StatusCode::INTERNAL_SERVER_ERROR => {
            if msg == "stored_policy_invalid" {
                ApiFailure::StoredPolicyInvalid
            } else {
                ApiFailure::TransientServerError {
                    status: status.as_u16(),
                    message: msg,
                }
            }
        }
        StatusCode::SERVICE_UNAVAILABLE => {
            if msg == "feature_disabled" {
                ApiFailure::FeatureDisabled
            } else {
                ApiFailure::TransientServerError {
                    status: status.as_u16(),
                    message: msg,
                }
            }
        }
        other => ApiFailure::TransientServerError {
            status: other.as_u16(),
            message: msg,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn enroll_and_sync_happy_path_and_304() {
        let server = MockServer::start().await;
        let client = WaddleAiSandboxClient::new(&server.uri()).unwrap();

        Mock::given(method("POST"))
            .and(path("/api/v1/ai-sandbox/agent/enroll"))
            .and(header("authorization", "Bearer wase_test123"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "status": "success",
                "data": {
                    "machine_id": "11111111-1111-4111-8111-111111111111",
                    "credential": "wasm_secret",
                    "expires_at": "2027-03-25T10:00:00Z"
                }
            })))
            .mount(&server)
            .await;

        let tok = Zeroizing::new("wase_test123".to_string());
        let enrolled = client
            .enroll(&tok, "workstation-1", "linux-amd64", "0.1.0")
            .await
            .unwrap();
        assert_eq!(enrolled.credential, "wasm_secret");

        let cred = Zeroizing::new(enrolled.credential);
        Mock::given(method("GET"))
            .and(path("/api/v1/ai-sandbox/agent/sync"))
            .and(header("if-none-match", "\"etag-1\""))
            .respond_with(ResponseTemplate::new(304))
            .mount(&server)
            .await;

        let outcome = client.sync(&cred, Some("\"etag-1\"")).await.unwrap();
        assert!(matches!(outcome, SyncOutcome::NotModified));
    }

    #[tokio::test]
    async fn error_status_codes_map_to_spec_failures() {
        let server = MockServer::start().await;
        let client = WaddleAiSandboxClient::new(&server.uri()).unwrap();
        let cred = Zeroizing::new("wasm_abc".to_string());

        Mock::given(method("GET"))
            .and(path("/api/v1/ai-sandbox/agent/sync"))
            .respond_with(ResponseTemplate::new(410).set_body_json(serde_json::json!({
                "error": "Machine revoked"
            })))
            .mount(&server)
            .await;

        let err = client.sync(&cred, None).await.unwrap_err();
        assert_eq!(err, ApiFailure::MachineRevoked);
    }

    #[tokio::test]
    async fn rejects_plaintext_non_loopback_server_url() {
        assert!(WaddleAiSandboxClient::new("http://ai.example.com").is_err());
        assert!(WaddleAiSandboxClient::new("https://ai.example.com").is_ok());
        assert!(WaddleAiSandboxClient::new("http://127.0.0.1:8080").is_ok());
    }

    #[tokio::test]
    async fn audit_upload_returns_accepted_and_duplicates() {
        let server = MockServer::start().await;
        let client = WaddleAiSandboxClient::new(&server.uri()).unwrap();
        let cred = Zeroizing::new("wasm_abc".to_string());

        Mock::given(method("POST"))
            .and(path("/api/v1/ai-sandbox/agent/audit"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "success",
                "data": { "accepted": 1, "duplicates": 0 }
            })))
            .mount(&server)
            .await;

        let ev = AuditEvent {
            event_id: "11111111-1111-4111-8111-111111111111".to_string(),
            occurred_at: "2026-12-26T10:00:00Z".to_string(),
            sandbox_id: "sbx-1".to_string(),
            host: Some("api.github.com".to_string()),
            port: 443,
            allowed: true,
            reason: Some("allowed".to_string()),
            binary_path: None,
            matched_rule: Some("api.github.com:443".to_string()),
        };
        let res = client.upload_audit(&cred, &[ev], 0).await.unwrap();
        assert_eq!(res.accepted, 1);
        assert_eq!(res.duplicates, 0);
    }
}
