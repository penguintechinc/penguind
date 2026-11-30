//! Minimal wasm guest used by `tests/guest_crate.rs`.

use penguin_wasm_guest::{AbiError, HostTools, ToolCaller, export_run};

/// Logs one record through the `logger` tool.
#[cfg(not(feature = "oob"))]
fn guest_main(tools: &HostTools) -> Result<(), AbiError> {
    tools.call(
        "logger",
        br#"{"level":"INFO","message":"hello from guest"}"#,
    )?;
    Ok(())
}

/// Calls the host with pointers far outside guest memory; the host must
/// answer with a bad-pointer code rather than trap.
#[cfg(feature = "oob")]
fn guest_main(_tools: &HostTools) -> Result<(), AbiError> {
    let code = penguin_wasm_guest::raw::call_tool(-65536, 6, -65536, 2, -65536, 16);
    if code < 0 {
        Err(AbiError::from(code))
    } else {
        Ok(())
    }
}

export_run!(guest_main);
