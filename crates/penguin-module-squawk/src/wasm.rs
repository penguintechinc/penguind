//! wasm guest entry point (`--features wasm`, `wasm32-unknown-unknown`).
//!
//! The host's `run()` ABI carries no arguments, so the guest executes one fixed
//! command ([`ENTRY_COMMAND`]) through [`crate::core::dispatch`] and reports the
//! result through the `logger` host tool. Native-only commands are reachable
//! only through the native `Module`, never here.

use penguin_wasm_guest::{AbiError, HostTools, ToolCaller, export_run};
use serde_json::json;

use crate::core;

/// The command the guest runs per `run()` (the only one needing no input).
pub const ENTRY_COMMAND: &str = "config";

/// Runs [`ENTRY_COMMAND`] against the host tools and logs its output; any
/// failure is returned as its ABI code (the host sees a non-zero exit).
pub fn run_entry(tools: &HostTools) -> Result<(), AbiError> {
    let raw = core::dispatch(tools, ENTRY_COMMAND, b"").map_err(|e| e.abi_error())?;
    let out: core::CommandOutput = serde_json::from_slice(&raw).map_err(|_| AbiError::Failed)?;
    let message = format!("squawk {ENTRY_COMMAND}: {}", out.json);
    tools.call(
        "logger",
        json!({"level": "INFO", "message": message})
            .to_string()
            .as_bytes(),
    )?;
    Ok(())
}

export_run!(run_entry);
