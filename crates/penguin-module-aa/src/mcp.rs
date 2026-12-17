//! Code-Mode MCP (`aa_discover` + `aa_exec`, up to 16 batched calls) ported
//! from `aiassistant/wrapper/crates/mcp/`.
//!
//! Advertises the two ultra-compact programmatic tools (`aa_discover`,
//! `aa_exec`) by default to minimize prompt token overhead while supporting
//! up to 16 batched actions per round-trip.

use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::core::{MAX_MCP_BATCH_CALLS, discover_catalog};
use crate::edge::dto::{UniversalActionHttpRequest, UniversalActionHttpResponse};
use crate::edge::error::EdgeError;
use crate::grpc_client::WaddleAiAssistantClient;
use crate::metrics::AaMetrics;

/// MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Returns the JSON Schema tool list advertised by MCP `tools/list`.
pub fn advertised_tools(code_mode: bool) -> Vec<Value> {
    if code_mode {
        vec![aa_discover_tool_definition(), aa_exec_tool_definition()]
    } else {
        vec![
            aa_discover_tool_definition(),
            aa_exec_tool_definition(),
            assistant_tool_definition(),
        ]
    }
}

/// Ultra-compact discovery tool for Code-Mode MCP.
pub fn aa_discover_tool_definition() -> Value {
    json!({
        "name": "aa_discover",
        "description": "List available Agentic Assistant (EA+TPM+DEV) resources and verbs on demand.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Optional filter (e.g. graph, memory, task, handoff)"
                }
            }
        }
    })
}

/// Ultra-compact batch execution tool for Code-Mode MCP (1..=16 calls per round-trip).
pub fn aa_exec_tool_definition() -> Value {
    json!({
        "name": "aa_exec",
        "description": "Execute 1..16 Agentic Assistant actions in one round-trip (resources: memory, graph, task, note, rule, handoff, activity, status).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "calls": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_MCP_BATCH_CALLS,
                    "items": {
                        "type": "object",
                        "properties": {
                            "resource": { "type": "string" },
                            "verb": { "type": "string" },
                            "query": { "type": "string" },
                            "title": { "type": "string" },
                            "body": { "type": "string" },
                            "target_id": { "type": "string" },
                            "domain": { "type": "string" },
                            "scope": { "type": "string" },
                            "status": { "type": "string" },
                            "limit": { "type": "integer" }
                        },
                        "required": ["resource", "verb"]
                    }
                }
            },
            "required": ["calls"]
        }
    })
}

/// Unified single-action `assistant` tool definition (used when `code_mode == false`).
pub fn assistant_tool_definition() -> Value {
    json!({
        "name": "assistant",
        "description": "Unified Agentic Assistant (EA + TPM + DEV) action across memories, code graph, tasks, notes, rules, handoffs, activities, and status.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "resource": { "type": "string" },
                "verb": { "type": "string" },
                "target_id": { "type": "string" },
                "query": { "type": "string" },
                "title": { "type": "string" },
                "body": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
            },
            "required": ["resource", "verb"]
        }
    })
}

/// Input payload for `aa_exec` batch execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AaExecBatchRequest {
    /// Ordered list of 1..=16 universal actions to execute.
    pub calls: Vec<UniversalActionHttpRequest>,
}

/// Abstract backend for executing a single MCP universal action (enables hermetic testing).
#[async_trait]
pub trait McpActionBackend: Send + Sync {
    /// Executes one [`UniversalActionHttpRequest`].
    async fn execute_action(
        &self,
        req: UniversalActionHttpRequest,
    ) -> Result<UniversalActionHttpResponse, EdgeError>;
}

/// Live [`McpActionBackend`] backed by [`WaddleAiAssistantClient`].
pub struct GrpcMcpBackend {
    client: WaddleAiAssistantClient,
}

impl GrpcMcpBackend {
    /// Wraps a [`WaddleAiAssistantClient`] as an [`McpActionBackend`].
    pub fn new(client: WaddleAiAssistantClient) -> Self {
        Self { client }
    }
}

#[async_trait]
impl McpActionBackend for GrpcMcpBackend {
    async fn execute_action(
        &self,
        req: UniversalActionHttpRequest,
    ) -> Result<UniversalActionHttpResponse, EdgeError> {
        match self.client.universal_action(&req).await {
            Ok(resp) => Ok(resp),
            Err(err) if err.is_unavailable() => Ok(UniversalActionHttpResponse {
                ok: false,
                summary: format!("WaddleAI gRPC unavailable: {err}"),
                total_count: 0,
                items: Vec::new(),
                degraded: true,
            }),
            Err(err) => Err(err),
        }
    }
}

/// JSON-RPC 2.0 dispatcher for Code-Mode MCP (`initialize`, `tools/list`, `tools/call`).
pub struct McpDispatcher {
    backend: Arc<dyn McpActionBackend>,
    code_mode: bool,
    metrics: Option<AaMetrics>,
}

impl McpDispatcher {
    /// Creates a new [`McpDispatcher`].
    pub fn new(
        backend: Arc<dyn McpActionBackend>,
        code_mode: bool,
        metrics: Option<AaMetrics>,
    ) -> Self {
        Self {
            backend,
            code_mode,
            metrics,
        }
    }

    fn record_metric(&self, tool: &str, outcome: &str) {
        if let Some(ref m) = self.metrics {
            m.mcp_calls_total.with_label_values(&[tool, outcome]).inc();
        }
    }

    /// Executes an `aa_exec` batch of 1..=16 actions and returns the structured JSON results.
    pub async fn execute_batch(&self, batch: AaExecBatchRequest) -> Result<Value, EdgeError> {
        if batch.calls.is_empty() {
            self.record_metric("aa_exec", "invalid");
            return Err(EdgeError::InvalidRequest(
                "aa_exec requires at least 1 call".to_string(),
            ));
        }
        if batch.calls.len() > MAX_MCP_BATCH_CALLS {
            self.record_metric("aa_exec", "invalid");
            return Err(EdgeError::InvalidRequest(format!(
                "aa_exec supports at most {MAX_MCP_BATCH_CALLS} calls per batch, got {}",
                batch.calls.len()
            )));
        }

        let mut results = Vec::with_capacity(batch.calls.len());
        for (idx, call) in batch.calls.into_iter().enumerate() {
            if call.resource.trim().is_empty() || call.verb.trim().is_empty() {
                self.record_metric("aa_exec", "invalid");
                return Err(EdgeError::InvalidRequest(format!(
                    "call[{idx}] requires non-empty resource and verb"
                )));
            }
            let resource = call.resource.clone();
            let verb = call.verb.clone();
            match self.backend.execute_action(call).await {
                Ok(resp) => {
                    results.push(json!({
                        "index": idx,
                        "resource": resource,
                        "verb": verb,
                        "ok": resp.ok,
                        "degraded": resp.degraded,
                        "summary": resp.summary,
                        "total_count": resp.total_count,
                        "items": resp.items,
                    }));
                }
                Err(err) => {
                    results.push(json!({
                        "index": idx,
                        "resource": resource,
                        "verb": verb,
                        "ok": false,
                        "error": err.to_string(),
                    }));
                }
            }
        }
        self.record_metric("aa_exec", "ok");
        Ok(json!({
            "count": results.len(),
            "results": results,
        }))
    }

    /// Handles a single JSON-RPC 2.0 MCP request object.
    pub async fn handle_jsonrpc(&self, req: &Value) -> Value {
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "penguin-module-aa",
                        "version": crate::core::MODULE_VERSION
                    }
                }
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": advertised_tools(self.code_mode)
                }
            }),
            "tools/call" => {
                let tool_name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match self.dispatch_tool(tool_name, args).await {
                    Ok(payload) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": payload.to_string()
                            }],
                            "isError": false
                        }
                    }),
                    Err(err) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": err.to_string()
                            }],
                            "isError": true
                        }
                    }),
                }
            }
            other => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32601,
                    "message": format!("method not found: {other}")
                }
            }),
        }
    }

    async fn dispatch_tool(&self, name: &str, args: Value) -> Result<Value, EdgeError> {
        match name {
            "aa_discover" => {
                let query = args.get("query").and_then(Value::as_str);
                self.record_metric("aa_discover", "ok");
                Ok(discover_catalog(query))
            }
            "aa_exec" => {
                let batch: AaExecBatchRequest = serde_json::from_value(args)?;
                self.execute_batch(batch).await
            }
            "assistant" => {
                let call: UniversalActionHttpRequest = serde_json::from_value(args)?;
                let resp = self.backend.execute_action(call).await?;
                self.record_metric("assistant", "ok");
                Ok(serde_json::to_value(resp)?)
            }
            other => Err(EdgeError::InvalidRequest(format!(
                "unknown MCP tool {other:?}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct EchoBackend;

    #[async_trait]
    impl McpActionBackend for EchoBackend {
        async fn execute_action(
            &self,
            req: UniversalActionHttpRequest,
        ) -> Result<UniversalActionHttpResponse, EdgeError> {
            Ok(UniversalActionHttpResponse {
                ok: true,
                summary: format!("{}:{}", req.resource, req.verb),
                total_count: 1,
                items: vec![json!({ "query": req.query })],
                degraded: false,
            })
        }
    }

    #[tokio::test]
    async fn code_mode_lists_only_discover_and_exec_and_runs_batch() {
        let dispatcher = McpDispatcher::new(Arc::new(EchoBackend), true, None);

        let list = dispatcher
            .handle_jsonrpc(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .await;
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0]["name"], "aa_discover");
        assert_eq!(tools[1]["name"], "aa_exec");

        let exec = dispatcher
            .handle_jsonrpc(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "aa_exec",
                    "arguments": {
                        "calls": [
                            { "resource": "memory", "verb": "search", "query": "rust" },
                            { "resource": "task", "verb": "list" }
                        ]
                    }
                }
            }))
            .await;
        assert_eq!(exec["result"]["isError"], false);
        let body: Value =
            serde_json::from_str(exec["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["count"], 2);
        assert_eq!(body["results"][0]["summary"], "memory:search");
        assert_eq!(body["results"][1]["summary"], "task:list");
    }

    #[tokio::test]
    async fn rejects_batch_exceeding_16_calls() {
        let dispatcher = McpDispatcher::new(Arc::new(EchoBackend), true, None);
        let calls: Vec<UniversalActionHttpRequest> = (0..17)
            .map(|_| UniversalActionHttpRequest {
                resource: "task".to_string(),
                verb: "list".to_string(),
                ..Default::default()
            })
            .collect();
        let err = dispatcher
            .execute_batch(AaExecBatchRequest { calls })
            .await
            .expect_err("17 calls must be rejected");
        assert!(err.to_string().contains("at most 16"));
    }
}
