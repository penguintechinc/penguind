//! wasm guest entry point (`--features wasm`, `wasm32-unknown-unknown`).
//!
//! `run()` reads the host-supplied invocation (`{"command": str, "args": <json>}`,
//! via the built-in `invocation` tool) and runs it through
//! [`crate::core::dispatch`]. Every gazer command is native-only (it needs the
//! secret hub token), so the guest fails loudly with the error's negative ABI
//! code: `NotImplemented` for known commands, `UnknownTool` otherwise, and
//! `InvalidArgs` for a bad invocation. The request body is never logged — it
//! may carry a destination stream key.

use penguin_wasm_guest::{AbiError, HostTools, export_run, invocation};

use crate::core;

/// Runs the requested command against the host tools; always an error today.
pub fn run_entry(tools: &HostTools) -> Result<(), AbiError> {
    let raw = invocation(tools)?;
    let (command, args) = core::parse_invocation(&raw).map_err(|e| e.abi_error())?;
    core::dispatch(tools, &command, &args).map_err(|e| e.abi_error())?;
    Ok(())
}

export_run!(run_entry);
