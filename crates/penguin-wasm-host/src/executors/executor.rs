//! The trait every host tool implements.

use async_trait::async_trait;
use serde_json::Value;

/// A host capability exposed to WASM modules as a named tool.
///
/// Arguments have already been validated against the tool's schema by the
/// registry; the returned value is checked against the declared return type.
#[async_trait]
pub trait ToolExecutor: Send + Sync {
    /// The tool id this executor serves (must exist in `tool_definitions.json`).
    fn id(&self) -> &str;
    /// Runs the tool; the `Err` string is surfaced as `ToolError::Failed`.
    async fn execute(&self, args: Value) -> Result<Value, String>;
}

/// A typed refusal an executor can raise through its `Err(String)` channel so
/// the registry maps it to the matching ABI error class instead of a generic
/// failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The caller is not entitled to this (maps to `E_FORBIDDEN`).
    Forbidden,
    /// The capability is switched off on this host (maps to `E_NOT_IMPLEMENTED`).
    Disabled,
}

const FORBIDDEN_TAG: &str = "\u{1}refusal:forbidden\u{1}";
const DISABLED_TAG: &str = "\u{1}refusal:disabled\u{1}";

/// Encodes a refusal and its message for an executor's `Err` value.
pub fn refuse(kind: Refusal, message: &str) -> String {
    let tag = match kind {
        Refusal::Forbidden => FORBIDDEN_TAG,
        Refusal::Disabled => DISABLED_TAG,
    };
    format!("{tag}{message}")
}

/// Decodes an executor error: `(Some(kind), message)` for a refusal, else
/// `(None, original)`.
pub fn classify(err: String) -> (Option<Refusal>, String) {
    if let Some(m) = err.strip_prefix(FORBIDDEN_TAG) {
        (Some(Refusal::Forbidden), m.to_string())
    } else if let Some(m) = err.strip_prefix(DISABLED_TAG) {
        (Some(Refusal::Disabled), m.to_string())
    } else {
        (None, err)
    }
}
