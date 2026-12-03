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

/// Prefix an executor puts on its `Err` string to say the caller is not
/// permitted (the registry maps it to `ToolError::Forbidden`, ABI `E_FORBIDDEN`).
pub const DENIED_PREFIX: &str = "denied: ";
