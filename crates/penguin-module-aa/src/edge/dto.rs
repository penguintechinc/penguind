//! Serde JSON DTOs carried over the local AA WSS+TLS+JWT edge protocol
//! (`wss://<bind_addr>/v1/ws`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::core::{AaModes, HarnessKind, SUPPORTED_API_VERSION};

/// Health response emitted by the `"health"` WSS route.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EdgeHealthResponse {
    /// Static liveness label (`"ok"`).
    pub status: String,
    /// True when the WaddleAI gRPC endpoint is reachable.
    pub server_connected: bool,
    /// Active AA modes (`ea`, `tpm`, `dev`).
    pub modes: AaModes,
}

/// Mode toggle update payload for `"modes.update"`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ModesUpdateRequest {
    /// Optional new EA mode state.
    pub ea: Option<bool>,
    /// Optional new TPM mode state.
    pub tpm: Option<bool>,
    /// Optional new DEV mode state.
    pub dev: Option<bool>,
}

/// Mode toggle response returned by `"modes.get"` / `"modes.update"`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModesUpdateResponse {
    /// Operation success flag.
    pub ok: bool,
    /// Resulting AA modes.
    pub modes: AaModes,
}

/// WebSocket RPC request frame sent over `wss://.../v1/ws`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EdgeWsRequest {
    /// Caller-supplied request correlation identifier echoed in [`EdgeWsResponse`].
    pub id: String,
    /// Authenticated route name (`health`, `modes.get`, `modes.update`, `hook`, `action`, `handoffs`, `evaluate`, `auth.mint`).
    pub route: String,
    /// JSON route payload.
    #[serde(default)]
    pub payload: Value,
}

/// WebSocket RPC response frame emitted by the AA edge server.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EdgeWsResponse {
    /// Echoed request correlation identifier.
    pub id: String,
    /// HTTP-equivalent status code (`200`, `400`, `401`, `403`, `404`, `502`).
    pub status: u16,
    /// Successful JSON payload when `status` is `2xx`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    /// Error summary when `status >= 400`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Request payload for `"auth.mint"`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct MintEdgeTokenRequest {
    /// Target subject identity for the attenuated token (defaults to caller `sub`).
    pub subject: Option<String>,
    /// Requested scopes (each MUST already be granted to the caller).
    pub scopes: Vec<String>,
    /// Optional team restriction (defaults to caller's teams).
    pub teams: Vec<String>,
    /// Token lifetime in seconds (`60..=86400`, default `3600`).
    pub ttl_secs: Option<i64>,
}

/// Response payload for `"auth.mint"`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MintEdgeTokenResponse {
    /// Operation success flag.
    pub ok: bool,
    /// Signed attenuated JWT bearer token.
    pub token: String,
    /// Bound `sub` claim.
    pub subject: String,
    /// Bound tenant UUID (`tenant` claim).
    pub tenant_id: String,
    /// Granted scopes embedded in the minted token.
    pub scopes: Vec<String>,
    /// Expiration timestamp in Unix seconds.
    pub expires_at_unix: i64,
}

/// Common request context carried on edge WSS requests.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RequestContextJson {
    /// Tenant public UUID.
    pub tenant_id: String,
    /// Team public UUID.
    pub team_id: String,
    /// Workspace public UUID.
    pub workspace_id: String,
    /// User public UUID.
    pub user_id: String,
    /// Active harness session identifier.
    pub session_id: String,
    /// Active terminal/IDE pane identifier.
    pub pane_id: String,
    /// Optional harness label (`claude`, `codex`, `opencode`, `antigravity`, `orca`).
    pub harness: Option<String>,
    /// Canonical workspace filesystem root.
    pub workspace_root: String,
    /// Per-request correlation UUID.
    pub request_id: String,
}

impl RequestContextJson {
    /// Resolves the numeric harness kind code from `harness` or defaults to `Claude`.
    pub fn resolved_harness(&self) -> HarnessKind {
        self.harness
            .as_deref()
            .and_then(HarnessKind::parse)
            .unwrap_or(HarnessKind::Claude)
    }
}

/// JSON hook payload accepted by the `"hook"` WSS route.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HookHttpRequest {
    /// Contract version (`"v1"`).
    pub api_version: String,
    /// Optional structured request context.
    pub context: Option<RequestContextJson>,
    /// Lifecycle hook event (`SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `Stop`).
    pub hook_event: String,
    /// Harness label override.
    pub harness: Option<String>,
    /// Active tool name.
    pub tool_name: String,
    /// User prompt text.
    pub prompt_text: String,
    /// Active file path.
    pub active_file_path: String,
    /// Mutated workspace file paths.
    pub changed_paths: Vec<String>,
    /// Shell command line for Bash/Exec checks.
    pub command_line: String,
    /// Summarized tool output.
    pub tool_output_summary: String,
    /// Maximum recall token budget.
    pub token_budget: u32,
    /// Active git branch name.
    pub git_branch: String,
    /// Additional string key/value metadata.
    pub metadata: BTreeMap<String, String>,
}

/// JSON hook response returned by the `"hook"` WSS route.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HookHttpResponse {
    /// Whether the harness should allow the action.
    pub allow: bool,
    /// Optional blocking reason when `allow == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<String>,
    /// Optional recalled context to inject into the agent prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub injected_context: Option<String>,
    /// Estimated token footprint.
    #[serde(default)]
    pub estimated_tokens: u32,
    /// Warnings emitted by rules or doc watches.
    #[serde(default)]
    pub warnings: Vec<String>,
    /// True when WaddleAI gRPC was unreachable and the edge degraded gracefully.
    #[serde(default)]
    pub degraded: bool,
}

/// JSON universal action request accepted by the `"action"` WSS route.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UniversalActionHttpRequest {
    /// Contract version (`"v1"`).
    pub api_version: String,
    /// Optional structured context.
    pub context: Option<RequestContextJson>,
    /// Target resource (`memory`, `graph`, `task`, `note`, `rule`, `handoff`, `activity`, `status`).
    pub resource: String,
    /// Operation verb (`search`, `list`, `get`, `scan`, `create`, `update`, `delete`, `claim`, `complete`, `handoff`).
    pub verb: String,
    /// Optional target record UUID.
    pub target_id: Option<String>,
    /// Optional search query.
    pub query: Option<String>,
    /// Optional scope label.
    pub scope: Option<String>,
    /// Optional domain label.
    pub domain: Option<String>,
    /// Optional status label.
    pub status: Option<String>,
    /// Optional priority label.
    pub priority: Option<String>,
    /// Optional title.
    pub title: Option<String>,
    /// Optional body/content text.
    pub body: Option<String>,
    /// Optional tags.
    pub tags: Vec<String>,
    /// Optional linked file paths.
    pub file_refs: Vec<String>,
    /// Maximum returned records.
    pub limit: Option<u32>,
    /// Pagination offset.
    pub offset: Option<u32>,
    /// Additional string key/value attributes.
    pub attributes: BTreeMap<String, String>,
}

impl UniversalActionHttpRequest {
    /// Ensures `api_version` defaults to [`SUPPORTED_API_VERSION`].
    pub fn normalized_api_version(&self) -> &str {
        if self.api_version.trim().is_empty() {
            SUPPORTED_API_VERSION
        } else {
            self.api_version.trim()
        }
    }
}

/// JSON universal action response returned by the `"action"` WSS route.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UniversalActionHttpResponse {
    /// Whether the action succeeded.
    pub ok: bool,
    /// Human-readable operation summary.
    pub summary: String,
    /// Total matching count.
    pub total_count: u32,
    /// Structured JSON payload items (memories, tasks, notes, graph nodes, etc.).
    #[serde(default)]
    pub items: Vec<Value>,
    /// True when WaddleAI gRPC was unreachable.
    #[serde(default)]
    pub degraded: bool,
}

/// JSON document evaluation request accepted by the `"evaluate"` WSS route.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EvaluateDocumentHttpRequest {
    /// Contract version (`"v1"`).
    pub api_version: String,
    /// Optional request context.
    pub context: Option<RequestContextJson>,
    /// Relative or absolute file path.
    pub file_path: String,
    /// Editor language identifier.
    pub language_id: String,
    /// Full document text.
    pub content: String,
    /// SHA-256 hex digest of `content`.
    pub content_sha256: String,
    /// Whether to compute hover info.
    pub include_hover: bool,
    /// Cursor line (0-based).
    pub cursor_line: u32,
    /// Cursor UTF-16 character offset.
    pub cursor_character: u32,
    /// Whether to return code actions.
    pub include_code_actions: bool,
    /// Whether to evaluate doc watches.
    pub check_doc_watches: bool,
}

/// Single diagnostic returned by [`EvaluateDocumentHttpResponse`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiagnosticJson {
    /// Rule or diagnostic code.
    pub code: String,
    /// Human-readable message.
    pub message: String,
    /// LSP severity (`1`=Error, `2`=Warning, `3`=Info, `4`=Hint).
    pub severity: u32,
    /// Zero-based start line.
    pub start_line: u32,
    /// Zero-based start character.
    pub start_character: u32,
    /// Zero-based end line.
    pub end_line: u32,
    /// Zero-based end character.
    pub end_character: u32,
    /// Diagnostic source label.
    pub source: String,
}

/// JSON document evaluation response returned by the `"evaluate"` WSS route.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EvaluateDocumentHttpResponse {
    /// Evaluated file path.
    pub file_path: String,
    /// Emitted diagnostics.
    #[serde(default)]
    pub diagnostics: Vec<DiagnosticJson>,
    /// Optional markdown hover text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hover_markdown: Option<String>,
    /// True when WaddleAI gRPC was unreachable.
    #[serde(default)]
    pub degraded: bool,
}

/// JSON handoff creation request accepted by the `"handoffs"` WSS route.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CreateHandoffHttpRequest {
    /// Optional request context.
    pub context: Option<RequestContextJson>,
    /// Handoff title.
    pub title: String,
    /// Handoff summary.
    pub summary: String,
    /// Target harness (`claude`, `codex`, `opencode`, `antigravity`, `orca`).
    pub to_harness: Option<String>,
    /// Open workspace files.
    pub open_files: Vec<String>,
    /// Next steps for the receiving agent.
    pub next_steps: Vec<String>,
    /// Blocker notes.
    pub blocker_notes: Vec<String>,
}

/// JSON handoff creation response returned by the `"handoffs"` WSS route.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateHandoffHttpResponse {
    /// Operation success flag.
    pub ok: bool,
    /// Created handoff UUID (when available).
    pub handoff_id: String,
    /// Handoff title.
    pub title: String,
    /// True when WaddleAI gRPC was unreachable.
    #[serde(default)]
    pub degraded: bool,
}
