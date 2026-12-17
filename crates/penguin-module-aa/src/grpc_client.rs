//! Tonic gRPC client for WaddleAI's `waddleai.assistant.v1.AssistantService`.
//!
//! Uses `aws-lc-rs` + `webpki-roots` TLS (zero `ring` dependency), attaches the
//! bearer JWT read from `host.secrets()` (`bearer_token`), and returns
//! [`EdgeError::ServerUnavailable`] cleanly whenever WaddleAI is unreachable.

use std::sync::Arc;
use std::time::{Duration, Instant};

use penguin_sdk::{SecretError, SecretStore};
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};
use uuid::Uuid;

use crate::core::{AaConfig, SUPPORTED_API_VERSION};
use crate::edge::dto::{
    CreateHandoffHttpRequest, CreateHandoffHttpResponse, DiagnosticJson,
    EvaluateDocumentHttpRequest, EvaluateDocumentHttpResponse, HookHttpRequest, HookHttpResponse,
    RequestContextJson, UniversalActionHttpRequest, UniversalActionHttpResponse,
};
use crate::edge::error::EdgeError;
use crate::edge::tls::ensure_rustls_crypto_provider;
use crate::metrics::AaMetrics;

/// Secret store key for the WaddleAI AssistantService bearer JWT.
pub const BEARER_TOKEN_SECRET_KEY: &str = "bearer_token";

/// Generated protobuf and Tonic bindings for `waddleai.assistant.v1`.
pub mod proto {
    tonic::include_proto!("waddleai.assistant.v1");
}

use proto::assistant_service_client::AssistantServiceClient;
use proto::{
    CreateHandoffRequest, EvaluateDocumentRequest, GetEdgeSnapshotRequest, HandleHookRequest,
    KeyValueEntry, RequestContext, TextPosition, UniversalActionRequest,
};

/// Tonic gRPC client targeting WaddleAI's `waddleai.assistant.v1.AssistantService`.
#[derive(Clone)]
pub struct WaddleAiAssistantClient {
    server_endpoint: String,
    connect_timeout: Duration,
    request_timeout: Duration,
    secrets: Arc<dyn SecretStore>,
    metrics: Option<AaMetrics>,
}

impl std::fmt::Debug for WaddleAiAssistantClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WaddleAiAssistantClient")
            .field("server_endpoint", &self.server_endpoint)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl WaddleAiAssistantClient {
    /// Creates a new [`WaddleAiAssistantClient`] from [`AaConfig`] and `host.secrets()`.
    pub fn new(
        config: &AaConfig,
        secrets: Arc<dyn SecretStore>,
        metrics: Option<AaMetrics>,
    ) -> Self {
        ensure_rustls_crypto_provider();
        Self {
            server_endpoint: config.server_endpoint.trim().to_string(),
            connect_timeout: Duration::from_millis(config.connect_timeout_ms.max(200)),
            request_timeout: Duration::from_millis(config.request_timeout_ms.max(500)),
            secrets,
            metrics,
        }
    }

    /// Returns the configured WaddleAI gRPC endpoint URL.
    pub fn server_endpoint(&self) -> &str {
        &self.server_endpoint
    }

    /// Connects a Tonic [`Channel`] using `webpki-roots` TLS for `https://`.
    pub async fn connect_channel(&self) -> Result<Channel, EdgeError> {
        let mut endpoint = Endpoint::from_shared(self.server_endpoint.clone())
            .map_err(|err| EdgeError::InvalidRequest(format!("invalid server_endpoint: {err}")))?
            .connect_timeout(self.connect_timeout)
            .timeout(self.request_timeout);

        if self.server_endpoint.starts_with("https://") {
            let tls = ClientTlsConfig::new().with_webpki_roots();
            endpoint = endpoint
                .tls_config(tls)
                .map_err(|err| EdgeError::ServerUnavailable(format!("TLS config error: {err}")))?;
        }

        endpoint
            .connect()
            .await
            .map_err(|err| EdgeError::ServerUnavailable(err.to_string()))
    }

    async fn read_bearer_token(&self) -> Option<String> {
        match self.secrets.get(BEARER_TOKEN_SECRET_KEY).await {
            Ok(bytes) => {
                let raw = String::from_utf8(bytes).ok()?;
                let trimmed = raw.trim().to_string();
                (!trimmed.is_empty()).then_some(trimmed)
            }
            Err(SecretError::NotFound) | Err(_) => None,
        }
    }

    async fn prepare_request<T>(&self, payload: T) -> tonic::Request<T> {
        let mut request = tonic::Request::new(payload);
        request.set_timeout(self.request_timeout);
        if let Some(token) = self.read_bearer_token().await
            && let Ok(val) = MetadataValue::try_from(format!("Bearer {token}"))
        {
            request.metadata_mut().insert("authorization", val);
        }
        request
    }

    fn observe_latency(&self, started: Instant) {
        if let Some(ref metrics) = self.metrics {
            metrics
                .grpc_latency_seconds
                .observe(started.elapsed().as_secs_f64());
        }
    }

    /// Probes WaddleAI reachability via `GetEdgeSnapshot`.
    pub async fn probe_reachable(&self) -> bool {
        let started = Instant::now();
        let Ok(channel) = self.connect_channel().await else {
            self.observe_latency(started);
            return false;
        };
        let mut client = AssistantServiceClient::new(channel);
        let req = self
            .prepare_request(GetEdgeSnapshotRequest {
                api_version: SUPPORTED_API_VERSION.to_string(),
                context: Some(default_request_context()),
                activity_limit: 1,
                memory_limit: 1,
                diagnostic_limit: 1,
                include_packages: false,
                include_handoffs: false,
            })
            .await;
        let ok = client.get_edge_snapshot(req).await.is_ok();
        self.observe_latency(started);
        ok
    }

    /// Calls `waddleai.assistant.v1.AssistantService/HandleHook`.
    pub async fn handle_hook(&self, req: &HookHttpRequest) -> Result<HookHttpResponse, EdgeError> {
        let started = Instant::now();
        let channel = self.connect_channel().await?;
        let mut client = AssistantServiceClient::new(channel);
        let proto_req = HandleHookRequest {
            api_version: SUPPORTED_API_VERSION.to_string(),
            context: Some(to_proto_context(req.context.as_ref())),
            hook_event: req.hook_event.clone(),
            tool_name: req.tool_name.clone(),
            prompt_text: req.prompt_text.clone(),
            active_file_path: req.active_file_path.clone(),
            changed_paths: req.changed_paths.clone(),
            command_line: req.command_line.clone(),
            tool_output_summary: req.tool_output_summary.clone(),
            token_budget: req.token_budget,
            git_branch: req.git_branch.clone(),
            timestamp_unix_ms: 0,
            metadata: req
                .metadata
                .iter()
                .map(|(k, v)| KeyValueEntry {
                    key: k.clone(),
                    value: v.clone(),
                })
                .collect(),
        };
        let grpc_req = self.prepare_request(proto_req).await;
        let res = client
            .handle_hook(grpc_req)
            .await
            .map(|r| r.into_inner())
            .map_err(map_tonic_status);
        self.observe_latency(started);

        let inner = res?;
        Ok(HookHttpResponse {
            allow: inner.allow,
            block_reason: (!inner.block_reason.is_empty()).then_some(inner.block_reason),
            injected_context: (!inner.injected_context.is_empty())
                .then_some(inner.injected_context),
            estimated_tokens: inner.estimated_tokens,
            warnings: inner.warnings,
            degraded: false,
        })
    }

    /// Calls `waddleai.assistant.v1.AssistantService/UniversalAction`.
    pub async fn universal_action(
        &self,
        req: &UniversalActionHttpRequest,
    ) -> Result<UniversalActionHttpResponse, EdgeError> {
        let started = Instant::now();
        let channel = self.connect_channel().await?;
        let mut client = AssistantServiceClient::new(channel);
        let proto_req = UniversalActionRequest {
            api_version: req.normalized_api_version().to_string(),
            context: Some(to_proto_context(req.context.as_ref())),
            resource: req.resource.trim().to_ascii_lowercase(),
            verb: req.verb.trim().to_ascii_lowercase(),
            target_id: req.target_id.clone().unwrap_or_default(),
            query: req.query.clone().unwrap_or_default(),
            scope_code: 0,
            domain_code: 0,
            status_code: 0,
            priority_code: 0,
            kind_code: 0,
            title: req.title.clone().unwrap_or_default(),
            body: req.body.clone().unwrap_or_default(),
            tags: req.tags.clone(),
            file_refs: req.file_refs.clone(),
            limit: req.limit.unwrap_or(20),
            offset: req.offset.unwrap_or(0),
            attributes: req
                .attributes
                .iter()
                .map(|(k, v)| KeyValueEntry {
                    key: k.clone(),
                    value: v.clone(),
                })
                .collect(),
        };
        let grpc_req = self.prepare_request(proto_req).await;
        let res = client
            .universal_action(grpc_req)
            .await
            .map(|r| r.into_inner())
            .map_err(map_tonic_status);
        self.observe_latency(started);

        let inner = res?;
        let mut items = Vec::new();
        for m in inner.memories {
            items.push(serde_json::json!({
                "kind": "memory",
                "id": m.id,
                "title": m.title,
                "content": m.content,
            }));
        }
        for t in inner.tasks {
            items.push(serde_json::json!({
                "kind": "task",
                "id": t.id,
                "title": t.title,
                "description": t.description,
                "status": t.task_status,
            }));
        }
        for n in inner.notes {
            items.push(serde_json::json!({
                "kind": "note",
                "id": n.id,
                "title": n.title,
                "body": n.body,
            }));
        }
        for h in inner.handoffs {
            items.push(serde_json::json!({
                "kind": "handoff",
                "id": h.id,
                "title": h.title,
                "summary": h.summary,
            }));
        }

        Ok(UniversalActionHttpResponse {
            ok: inner.ok,
            summary: inner.summary,
            total_count: inner.total_count,
            items,
            degraded: false,
        })
    }

    /// Calls `waddleai.assistant.v1.AssistantService/EvaluateDocument`.
    pub async fn evaluate_document(
        &self,
        req: &EvaluateDocumentHttpRequest,
    ) -> Result<EvaluateDocumentHttpResponse, EdgeError> {
        let started = Instant::now();
        let channel = self.connect_channel().await?;
        let mut client = AssistantServiceClient::new(channel);
        let proto_req = EvaluateDocumentRequest {
            api_version: SUPPORTED_API_VERSION.to_string(),
            context: Some(to_proto_context(req.context.as_ref())),
            file_path: req.file_path.clone(),
            language_id: req.language_id.clone(),
            content: req.content.clone(),
            content_sha256: req.content_sha256.clone(),
            include_hover: req.include_hover,
            cursor: Some(TextPosition {
                line: req.cursor_line,
                character: req.cursor_character,
            }),
            include_code_actions: req.include_code_actions,
            check_doc_watches: req.check_doc_watches,
        };
        let grpc_req = self.prepare_request(proto_req).await;
        let res = client
            .evaluate_document(grpc_req)
            .await
            .map(|r| r.into_inner())
            .map_err(map_tonic_status);
        self.observe_latency(started);

        let inner = res?;
        let diagnostics = inner
            .diagnostics
            .into_iter()
            .map(|d| {
                let (start_line, start_character, end_line, end_character) = d
                    .range
                    .map(|r| {
                        let s = r.start.unwrap_or_default();
                        let e = r.end.unwrap_or_default();
                        (s.line, s.character, e.line, e.character)
                    })
                    .unwrap_or((0, 0, 0, 0));
                DiagnosticJson {
                    code: d.rule_code,
                    message: d.message,
                    severity: d.severity_code.clamp(1, 4) as u32,
                    start_line,
                    start_character,
                    end_line,
                    end_character,
                    source: d.source,
                }
            })
            .collect();

        Ok(EvaluateDocumentHttpResponse {
            file_path: inner.file_path,
            diagnostics,
            hover_markdown: inner.hover.map(|h| h.markdown_body),
            degraded: false,
        })
    }

    /// Calls `waddleai.assistant.v1.AssistantService/CreateHandoff`.
    pub async fn create_handoff(
        &self,
        req: &CreateHandoffHttpRequest,
    ) -> Result<CreateHandoffHttpResponse, EdgeError> {
        let started = Instant::now();
        let channel = self.connect_channel().await?;
        let mut client = AssistantServiceClient::new(channel);
        let to_harness = req
            .to_harness
            .as_deref()
            .and_then(crate::core::HarnessKind::parse)
            .map(|h| h.as_i32())
            .unwrap_or(0);
        let proto_req = CreateHandoffRequest {
            api_version: SUPPORTED_API_VERSION.to_string(),
            context: Some(to_proto_context(req.context.as_ref())),
            to_session_id: String::new(),
            to_pane_id: String::new(),
            to_harness,
            title: req.title.clone(),
            summary: req.summary.clone(),
            open_files: req.open_files.clone(),
            next_steps: req.next_steps.clone(),
            blocker_notes: req.blocker_notes.clone(),
            task_ids: Vec::new(),
            memory_ids: Vec::new(),
            ttl_seconds: 86_400,
        };
        let grpc_req = self.prepare_request(proto_req).await;
        let res = client
            .create_handoff(grpc_req)
            .await
            .map(|r| r.into_inner())
            .map_err(map_tonic_status);
        self.observe_latency(started);

        let inner = res?;
        let handoff = inner.handoff.unwrap_or_default();
        Ok(CreateHandoffHttpResponse {
            ok: true,
            handoff_id: handoff.id,
            title: handoff.title,
            degraded: false,
        })
    }
}

fn default_request_context() -> RequestContext {
    RequestContext {
        tenant_id: String::new(),
        team_id: String::new(),
        workspace_id: String::new(),
        user_id: String::new(),
        session_id: String::new(),
        pane_id: String::new(),
        harness_kind: 0,
        workspace_root: String::new(),
        request_id: Uuid::new_v4().to_string(),
    }
}

fn to_proto_context(ctx: Option<&RequestContextJson>) -> RequestContext {
    let Some(c) = ctx else {
        return default_request_context();
    };
    RequestContext {
        tenant_id: c.tenant_id.clone(),
        team_id: c.team_id.clone(),
        workspace_id: c.workspace_id.clone(),
        user_id: c.user_id.clone(),
        session_id: c.session_id.clone(),
        pane_id: c.pane_id.clone(),
        harness_kind: c.resolved_harness().as_i32(),
        workspace_root: c.workspace_root.clone(),
        request_id: if c.request_id.trim().is_empty() {
            Uuid::new_v4().to_string()
        } else {
            c.request_id.clone()
        },
    }
}

fn map_tonic_status(status: tonic::Status) -> EdgeError {
    match status.code() {
        tonic::Code::Unavailable | tonic::Code::DeadlineExceeded | tonic::Code::Cancelled => {
            EdgeError::ServerUnavailable(status.message().to_string())
        }
        tonic::Code::Unauthenticated => EdgeError::Unauthorized(status.message().to_string()),
        tonic::Code::PermissionDenied => EdgeError::Forbidden(status.message().to_string()),
        other => EdgeError::Grpc {
            code: format!("{other:?}"),
            message: status.message().to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::InMemorySecretStore;

    #[tokio::test]
    async fn offline_grpc_endpoint_fails_gracefully_with_server_unavailable() {
        let cfg = AaConfig {
            server_endpoint: "http://127.0.0.1:1".to_string(),
            connect_timeout_ms: 250,
            request_timeout_ms: 500,
            ..AaConfig::default()
        };
        let secrets = Arc::new(InMemorySecretStore::default());
        let client = WaddleAiAssistantClient::new(&cfg, secrets, None);

        let err = client
            .universal_action(&UniversalActionHttpRequest {
                resource: "memory".to_string(),
                verb: "search".to_string(),
                query: Some("test".to_string()),
                ..Default::default()
            })
            .await
            .expect_err("unreachable endpoint must return error");
        assert!(err.is_unavailable(), "expected unavailable, got: {err}");
    }
}
