//! Stdio/IPC LSP handler dispatch ported from `aiassistant/wrapper/crates/lsp/`.
//!
//! Supports `Content-Length` JSON-RPC framing, open-document buffer tracking,
//! and document evaluation (`textDocument/didOpen`, `didChange`, `didSave`,
//! `didClose`, `hover`) emitting `textDocument/publishDiagnostics`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

use crate::core::SUPPORTED_API_VERSION;
use crate::edge::dto::{
    EvaluateDocumentHttpRequest, EvaluateDocumentHttpResponse, RequestContextJson,
};
use crate::edge::error::EdgeError;
use crate::grpc_client::WaddleAiAssistantClient;

const MAX_LSP_CONTENT_LENGTH: usize = 16 * 1024 * 1024;

/// Reads a single `Content-Length`-framed LSP JSON-RPC message from `reader`.
pub async fn read_lsp_message<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Value>, EdgeError> {
    let mut content_length: Option<usize> = None;
    let mut saw_header = false;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            if !saw_header {
                return Ok(None);
            }
            return Err(EdgeError::HttpProtocol(
                "unexpected EOF reading LSP headers".to_string(),
            ));
        }
        saw_header = true;
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            let parsed = v.trim().parse::<usize>().map_err(|_| {
                EdgeError::HttpProtocol(format!("invalid Content-Length: {}", v.trim()))
            })?;
            content_length = Some(parsed);
        }
    }

    let len = content_length
        .ok_or_else(|| EdgeError::HttpProtocol("missing Content-Length header".to_string()))?;
    if len > MAX_LSP_CONTENT_LENGTH {
        return Err(EdgeError::HttpProtocol(format!(
            "LSP message length {len} exceeds maximum {MAX_LSP_CONTENT_LENGTH}"
        )));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    let val: Value = serde_json::from_slice(&body)?;
    Ok(Some(val))
}

/// Writes a single `Content-Length`-framed LSP JSON-RPC message to `writer`.
pub async fn write_lsp_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &Value,
) -> Result<(), EdgeError> {
    let body = serde_json::to_vec(payload)?;
    let header = format!("Content-Length: {}\r\n\r\n", body.len());
    writer.write_all(header.as_bytes()).await?;
    writer.write_all(&body).await?;
    writer.flush().await?;
    Ok(())
}

/// Abstract evaluation backend for LSP requests (enables hermetic testing).
#[async_trait]
pub trait LspBackend: Send + Sync {
    /// Evaluates a document for diagnostics and optional hover markdown.
    async fn evaluate(
        &self,
        req: EvaluateDocumentHttpRequest,
    ) -> Result<EvaluateDocumentHttpResponse, EdgeError>;
}

/// Live [`LspBackend`] backed by [`WaddleAiAssistantClient`].
pub struct GrpcLspBackend {
    client: WaddleAiAssistantClient,
}

impl GrpcLspBackend {
    /// Wraps a [`WaddleAiAssistantClient`] as an [`LspBackend`].
    pub fn new(client: WaddleAiAssistantClient) -> Self {
        Self { client }
    }
}

#[async_trait]
impl LspBackend for GrpcLspBackend {
    async fn evaluate(
        &self,
        req: EvaluateDocumentHttpRequest,
    ) -> Result<EvaluateDocumentHttpResponse, EdgeError> {
        match self.client.evaluate_document(&req).await {
            Ok(resp) => Ok(resp),
            Err(err) if err.is_unavailable() => Ok(EvaluateDocumentHttpResponse {
                file_path: req.file_path,
                diagnostics: Vec::new(),
                hover_markdown: None,
                degraded: true,
            }),
            Err(err) => Err(err),
        }
    }
}

/// Synchronized open editor document tracked by [`DocumentStore`].
#[derive(Debug, Clone)]
pub struct OpenDocument {
    /// Original LSP URI (`file:///...`).
    pub uri: String,
    /// Normalized relative or absolute path.
    pub file_path: String,
    /// Editor language ID (`rust`, `python`, `typescript`, ...).
    pub language_id: String,
    /// Document version counter.
    pub version: i64,
    /// Full document text.
    pub text: String,
}

/// In-memory document store for an LSP session.
#[derive(Debug, Default)]
pub struct DocumentStore {
    workspace_root: String,
    session_id: String,
    docs: HashMap<String, OpenDocument>,
}

impl DocumentStore {
    /// Creates a fresh [`DocumentStore`] rooted at `workspace_root`.
    pub fn new(workspace_root: String) -> Self {
        Self {
            workspace_root,
            session_id: Uuid::new_v4().to_string(),
            docs: HashMap::new(),
        }
    }

    /// Updates `workspace_root` when provided by `initialize`.
    pub fn set_workspace_root(&mut self, root: String) {
        if !root.trim().is_empty() {
            self.workspace_root = root;
        }
    }

    /// Opens or replaces a document in the store.
    pub fn open(
        &mut self,
        uri: String,
        language_id: String,
        version: i64,
        text: String,
    ) -> OpenDocument {
        let file_path = uri_to_relative_or_abs(&uri, &self.workspace_root);
        let doc = OpenDocument {
            uri: uri.clone(),
            file_path,
            language_id,
            version,
            text,
        };
        self.docs.insert(uri, doc.clone());
        doc
    }

    /// Replaces document text on full `didChange` sync.
    pub fn apply_full_change(
        &mut self,
        uri: &str,
        version: Option<i64>,
        new_text: String,
    ) -> Option<OpenDocument> {
        let doc = self.docs.get_mut(uri)?;
        if let Some(v) = version {
            doc.version = v;
        }
        doc.text = new_text;
        Some(doc.clone())
    }

    /// Closes a document and removes it from tracking.
    pub fn close(&mut self, uri: &str) -> Option<OpenDocument> {
        self.docs.remove(uri)
    }

    /// Looks up an open document by URI.
    pub fn get(&self, uri: &str) -> Option<&OpenDocument> {
        self.docs.get(uri)
    }

    /// Builds an [`EvaluateDocumentHttpRequest`] for `doc`.
    pub fn build_eval_request(
        &self,
        doc: &OpenDocument,
        include_hover: bool,
        cursor_line: u32,
        cursor_character: u32,
    ) -> EvaluateDocumentHttpRequest {
        let content_sha256 = hex::encode(Sha256::digest(doc.text.as_bytes()));
        EvaluateDocumentHttpRequest {
            api_version: SUPPORTED_API_VERSION.to_string(),
            context: Some(RequestContextJson {
                workspace_root: self.workspace_root.clone(),
                session_id: self.session_id.clone(),
                request_id: Uuid::new_v4().to_string(),
                ..Default::default()
            }),
            file_path: doc.file_path.clone(),
            language_id: doc.language_id.clone(),
            content: doc.text.clone(),
            content_sha256,
            include_hover,
            cursor_line,
            cursor_character,
            include_code_actions: true,
            check_doc_watches: true,
        }
    }
}

/// Converts a `file://` URI to a path relative to `workspace_root` when inside it.
pub fn uri_to_relative_or_abs(uri: &str, workspace_root: &str) -> String {
    let Ok(parsed) = url::Url::parse(uri) else {
        return uri.to_string();
    };
    let Ok(abs_path) = parsed.to_file_path() else {
        return uri.to_string();
    };
    if !workspace_root.trim().is_empty() {
        let root_path = PathBuf::from(workspace_root);
        if let Ok(rel) = abs_path.strip_prefix(&root_path) {
            return rel.to_string_lossy().replace('\\', "/");
        }
    }
    abs_path.to_string_lossy().replace('\\', "/")
}

/// Converts [`EvaluateDocumentHttpResponse`] into an LSP `textDocument/publishDiagnostics` notification.
pub fn to_publish_diagnostics_notification(
    uri: &str,
    version: Option<i64>,
    resp: &EvaluateDocumentHttpResponse,
) -> Value {
    let diagnostics: Vec<Value> = resp
        .diagnostics
        .iter()
        .map(|d| {
            json!({
                "range": {
                    "start": { "line": d.start_line, "character": d.start_character },
                    "end": { "line": d.end_line, "character": d.end_character }
                },
                "severity": d.severity.clamp(1, 4),
                "code": d.code,
                "source": if d.source.is_empty() { "penguin-aa" } else { d.source.as_str() },
                "message": d.message,
            })
        })
        .collect();

    let mut params = json!({
        "uri": uri,
        "diagnostics": diagnostics,
    });
    if let Some(v) = version {
        params["version"] = json!(v);
    }
    json!({
        "jsonrpc": "2.0",
        "method": "textDocument/publishDiagnostics",
        "params": params
    })
}

/// Stateful LSP request/notification dispatcher.
pub struct LspDispatcher {
    docs: DocumentStore,
    backend: Arc<dyn LspBackend>,
}

impl LspDispatcher {
    /// Creates a new [`LspDispatcher`].
    pub fn new(workspace_root: String, backend: Arc<dyn LspBackend>) -> Self {
        Self {
            docs: DocumentStore::new(workspace_root),
            backend,
        }
    }

    /// Dispatches one incoming LSP JSON-RPC message and returns zero or more outbound messages.
    pub async fn handle_message(&mut self, msg: &Value) -> Vec<Value> {
        let id = msg.get("id").cloned();
        let method = msg
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

        match method {
            "initialize" => {
                if let Some(root) = params.get("rootPath").and_then(Value::as_str) {
                    self.docs.set_workspace_root(root.to_string());
                }
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap_or(Value::Null),
                    "result": {
                        "capabilities": {
                            "textDocumentSync": 1,
                            "hoverProvider": true,
                            "codeActionProvider": true
                        },
                        "serverInfo": {
                            "name": "penguin-module-aa-lsp",
                            "version": crate::core::MODULE_VERSION
                        }
                    }
                })]
            }
            "shutdown" => vec![json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "result": Value::Null
            })],
            "textDocument/didOpen" => {
                let Some(td) = params.get("textDocument") else {
                    return Vec::new();
                };
                let uri = td
                    .get("uri")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let lang = td
                    .get("languageId")
                    .and_then(Value::as_str)
                    .unwrap_or("plaintext")
                    .to_string();
                let version = td.get("version").and_then(Value::as_i64).unwrap_or(0);
                let text = td
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let doc = self.docs.open(uri.clone(), lang, version, text);
                let req = self.docs.build_eval_request(&doc, false, 0, 0);
                match self.backend.evaluate(req).await {
                    Ok(resp) => vec![to_publish_diagnostics_notification(
                        &uri,
                        Some(version),
                        &resp,
                    )],
                    Err(_) => Vec::new(),
                }
            }
            "textDocument/didChange" => {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let version = params
                    .pointer("/textDocument/version")
                    .and_then(Value::as_i64);
                let text = params
                    .pointer("/contentChanges/0/text")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if let Some(doc) = self.docs.apply_full_change(&uri, version, text) {
                    let req = self.docs.build_eval_request(&doc, false, 0, 0);
                    if let Ok(resp) = self.backend.evaluate(req).await {
                        return vec![to_publish_diagnostics_notification(&uri, version, &resp)];
                    }
                }
                Vec::new()
            }
            "textDocument/didClose" => {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                self.docs.close(uri);
                vec![json!({
                    "jsonrpc": "2.0",
                    "method": "textDocument/publishDiagnostics",
                    "params": { "uri": uri, "diagnostics": [] }
                })]
            }
            "textDocument/hover" => {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let line = params
                    .pointer("/position/line")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u32;
                let ch = params
                    .pointer("/position/character")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u32;
                let hover_result = if let Some(doc) = self.docs.get(uri) {
                    let req = self.docs.build_eval_request(doc, true, line, ch);
                    self.backend
                        .evaluate(req)
                        .await
                        .ok()
                        .and_then(|r| r.hover_markdown)
                        .map(|md| {
                            json!({
                                "contents": { "kind": "markdown", "value": md }
                            })
                        })
                        .unwrap_or(Value::Null)
                } else {
                    Value::Null
                };
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap_or(Value::Null),
                    "result": hover_result
                })]
            }
            _ => {
                if let Some(req_id) = id {
                    vec![json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": Value::Null
                    })]
                } else {
                    Vec::new()
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge::dto::DiagnosticJson;

    struct StubLspBackend;

    #[async_trait]
    impl LspBackend for StubLspBackend {
        async fn evaluate(
            &self,
            req: EvaluateDocumentHttpRequest,
        ) -> Result<EvaluateDocumentHttpResponse, EdgeError> {
            Ok(EvaluateDocumentHttpResponse {
                file_path: req.file_path,
                diagnostics: vec![DiagnosticJson {
                    code: "AA001".to_string(),
                    message: "Test rule warning".to_string(),
                    severity: 2,
                    start_line: 0,
                    start_character: 0,
                    end_line: 0,
                    end_character: 5,
                    source: "penguin-aa".to_string(),
                }],
                hover_markdown: Some("**AA Rule**".to_string()),
                degraded: false,
            })
        }
    }

    #[tokio::test]
    async fn lsp_framing_and_did_open_publish_diagnostics() {
        let msg = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} });
        let mut wire = Vec::new();
        write_lsp_message(&mut wire, &msg).await.expect("write");
        let mut reader = tokio::io::BufReader::new(wire.as_slice());
        let decoded = read_lsp_message(&mut reader).await.expect("read").unwrap();
        assert_eq!(decoded, msg);

        let mut dispatcher = LspDispatcher::new("/workspace".to_string(), Arc::new(StubLspBackend));
        let out = dispatcher
            .handle_message(&json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": "file:///workspace/src/main.rs",
                        "languageId": "rust",
                        "version": 1,
                        "text": "fn main() {}"
                    }
                }
            }))
            .await;
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["method"], "textDocument/publishDiagnostics");
        assert_eq!(out[0]["params"]["diagnostics"][0]["code"], "AA001");
    }
}
