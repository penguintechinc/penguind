//! Minimal wasm guest used by `tests/guest_crate.rs`.

use penguin_wasm_guest::{AbiError, HostTools, ToolCaller, export_run};

/// Logs one record through the `logger` tool.
#[cfg(not(any(feature = "oob", feature = "bigres", feature = "bigargs")))]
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

/// Calls `big`, whose host result is larger than the guest's output buffer.
#[cfg(feature = "bigres")]
fn guest_main(tools: &HostTools) -> Result<(), AbiError> {
    tools.call("big", b"{}").map(|_| ())
}

/// Sends more argument bytes than the ABI allows; must fail without a host call.
#[cfg(feature = "bigargs")]
fn guest_main(tools: &HostTools) -> Result<(), AbiError> {
    let req = vec![b' '; penguin_wasm_guest::codes::MAX_ARGS_BYTES + 1];
    tools.call("logger", &req).map(|_| ())
}

export_run!(guest_main);
