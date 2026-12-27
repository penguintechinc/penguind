//! wasm guest entry point (`--features wasm`, `wasm32-unknown-unknown`).
//!
//! `run()` reads the host-supplied invocation (`{"command": str, "args": <json>}`,
//! via the built-in `invocation` tool), runs it through [`crate::core::dispatch`],
//! and logs a summary `{command, exit_code, output_bytes}` (never the body) through
//! the `logger` host tool, which the host records. A bad invocation or a failed
//! command returns the error's negative ABI code (fail loud); native-only commands
//! are `NotImplemented`.

use penguin_wasm_guest::{AbiError, HostTools, ToolCaller, export_run, invocation};
use serde_json::json;

use crate::core;

/// Runs the requested command against the host tools and logs its result.
pub fn run_entry(tools: &HostTools) -> Result<(), AbiError> {
    let raw = invocation(tools)?;
    let (command, args) = core::parse_invocation(&raw).map_err(|e| e.abi_error())?;
    let result = core::dispatch(tools, &command, &args).map_err(|e| e.abi_error())?;
    let out: core::CommandOutput = serde_json::from_slice(&result).map_err(|_| AbiError::Failed)?;
    // Summary only: the result body (e.g. the status detail) is never logged.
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
