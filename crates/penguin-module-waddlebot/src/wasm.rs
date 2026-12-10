//! wasm guest entry point (`--features wasm`, `wasm32-unknown-unknown`).
//!
//! `run()` reads the host-supplied invocation (`{"command": str, "args": <json>}`,
//! via the built-in `invocation` tool) and runs it through
//! [`crate::core::dispatch`]. A bad invocation or a failed command returns the
//! error's negative ABI code (fail loud); native-only commands are
//! `NotImplemented`. A successful result logs a summary
//! `{command, exit_code, output_bytes}` (never the body) via the `logger` tool.

use penguin_wasm_guest::{AbiError, HostTools, ToolCaller, export_run, invocation};
use serde::Deserialize;
use serde_json::json;

use crate::core;

/// The serialized result a successful command returns.
#[derive(Deserialize)]
struct Outcome {
    /// Human-readable text.
    output: String,
    /// Process-style exit code.
    exit_code: i32,
}

/// Runs the requested command against the host tools and logs its result.
pub fn run_entry(tools: &HostTools) -> Result<(), AbiError> {
    let raw = invocation(tools)?;
    let (command, args) = core::parse_invocation(&raw).map_err(|e| e.abi_error())?;
    let result = core::dispatch(tools, &command, &args).map_err(|e| e.abi_error())?;
    let out: Outcome = serde_json::from_slice(&result).map_err(|_| AbiError::Failed)?;
    // Summary only: the result body is never logged.
    let message = json!({
        "command": command,
        "exit_code": out.exit_code,
        "output_bytes": out.output.len(),
    })
    .to_string();
    tools.call(
        "logger",
        json!({"level": "INFO", "message": message})
            .to_string()
            .as_bytes(),
    )?;
    Ok(())
}

export_run!(run_entry);
