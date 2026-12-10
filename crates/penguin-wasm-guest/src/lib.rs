//! Guest side of the `penguin.call_tool` wasm ABI.
//!
//! A product module compiled to `wasm32-unknown-unknown` depends on this crate, writes a
//! `fn(&HostTools) -> Result<(), AbiError>` and exports it with [`export_run!`].
//! The host half lives in `penguin-wasm-host`, which re-exports [`codes`] so
//! both sides share one definition of the error values.

/// ABI error codes and size limits shared with the host crate.
pub mod codes {
    /// Unknown tool id.
    pub const E_UNKNOWN_TOOL: i32 = -1;
    /// Arguments malformed or failed schema validation.
    pub const E_INVALID_ARGS: i32 = -2;
    /// The executor failed or returned a bad result.
    pub const E_FAILED: i32 = -3;
    /// Tool declared but not implemented on this host.
    pub const E_NOT_IMPLEMENTED: i32 = -4;
    /// Tool not in this module's allowlist.
    pub const E_FORBIDDEN: i32 = -5;
    /// The executor timed out.
    pub const E_TIMEOUT: i32 = -6;
    /// The guest's output buffer was too small for the result.
    pub const E_BUFFER_TOO_SMALL: i32 = -7;
    /// A pointer/length pair fell outside guest memory.
    pub const E_BAD_POINTER: i32 = -8;
    /// The per-run tool call budget is spent.
    pub const E_TOO_MANY_CALLS: i32 = -9;
    /// Largest result body the host will write into guest memory; the guest
    /// allocates an output buffer of exactly this size per call.
    pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;
    /// Largest serialized argument payload the host accepts; the guest rejects
    /// anything larger before crossing the ABI.
    pub const MAX_ARGS_BYTES: usize = 64 * 1024;
}

use codes::*;

/// A failed tool call, mirroring the host's negative ABI codes.
/// Unrecognised codes are preserved in [`AbiError::Unknown`], never dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiError {
    /// Unknown tool id (`E_UNKNOWN_TOOL`).
    UnknownTool,
    /// Malformed arguments or schema failure (`E_INVALID_ARGS`).
    InvalidArgs,
    /// Executor failed or returned a bad result (`E_FAILED`).
    Failed,
    /// Tool declared but not implemented (`E_NOT_IMPLEMENTED`).
    NotImplemented,
    /// Tool not in this module's allowlist (`E_FORBIDDEN`).
    Forbidden,
    /// Executor timed out (`E_TIMEOUT`).
    Timeout,
    /// Output buffer too small for the result (`E_BUFFER_TOO_SMALL`).
    BufferTooSmall,
    /// Pointer/length outside guest memory (`E_BAD_POINTER`).
    BadPointer,
    /// Per-run call budget spent (`E_TOO_MANY_CALLS`).
    TooManyCalls,
    /// A negative code this crate version does not know.
    Unknown(i32),
}

impl AbiError {
    /// Returns the ABI code for this error (the inverse of `From<i32>`).
    pub fn code(self) -> i32 {
        match self {
            Self::UnknownTool => E_UNKNOWN_TOOL,
            Self::InvalidArgs => E_INVALID_ARGS,
            Self::Failed => E_FAILED,
            Self::NotImplemented => E_NOT_IMPLEMENTED,
            Self::Forbidden => E_FORBIDDEN,
            Self::Timeout => E_TIMEOUT,
            Self::BufferTooSmall => E_BUFFER_TOO_SMALL,
            Self::BadPointer => E_BAD_POINTER,
            Self::TooManyCalls => E_TOO_MANY_CALLS,
            Self::Unknown(c) => c,
        }
    }
}

impl From<i32> for AbiError {
    /// Maps a negative host return code to its variant.
    fn from(code: i32) -> Self {
        match code {
            E_UNKNOWN_TOOL => Self::UnknownTool,
            E_INVALID_ARGS => Self::InvalidArgs,
            E_FAILED => Self::Failed,
            E_NOT_IMPLEMENTED => Self::NotImplemented,
            E_FORBIDDEN => Self::Forbidden,
            E_TIMEOUT => Self::Timeout,
            E_BUFFER_TOO_SMALL => Self::BufferTooSmall,
            E_BAD_POINTER => Self::BadPointer,
            E_TOO_MANY_CALLS => Self::TooManyCalls,
            other => Self::Unknown(other),
        }
    }
}

impl core::fmt::Display for AbiError {
    /// Formats the error with its ABI code for guest-side logging.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "tool call failed: {:?} (code {})", self, self.code())
    }
}

impl std::error::Error for AbiError {}

/// Something that can invoke a host tool by id with a JSON request body.
/// Abstracts [`HostTools`] so guest logic can be unit-tested natively.
pub trait ToolCaller {
    /// Calls `tool_id` with JSON `req`; returns the JSON result bytes.
    fn call(&self, tool_id: &str, req: &[u8]) -> Result<Vec<u8>, AbiError>;
}

/// Raw access to the `penguin.call_tool` import (wasm32 only).
///
/// The host validates every pointer, so passing bad values is memory-safe and
/// yields `E_BAD_POINTER`; this exists mainly for ABI conformance tests.
#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
pub mod raw {
    #[link(wasm_import_module = "penguin")]
    unsafe extern "C" {
        #[link_name = "call_tool"]
        fn host_call_tool(np: i32, nl: i32, ap: i32, al: i32, op: i32, oc: i32) -> i32;
    }

    /// Invokes the import with raw pointer/length pairs and returns the host's
    /// result (byte length written, or a negative ABI code).
    #[allow(unsafe_code)]
    pub fn call_tool(np: i32, nl: i32, ap: i32, al: i32, op: i32, oc: i32) -> i32 {
        // SAFETY: the host bounds-checks all pointers against guest memory and
        // never dereferences them unchecked; arbitrary integers are sound.
        unsafe { host_call_tool(np, nl, ap, al, op, oc) }
    }
}

/// Turns the host's return code and filled buffer into the call result:
/// negative codes map to [`AbiError`], a length beyond the buffer is
/// `BufferTooSmall`, and `0` is a valid empty result.
pub fn finish_call(rc: i32, mut out: Vec<u8>) -> Result<Vec<u8>, AbiError> {
    if rc < 0 {
        return Err(AbiError::from(rc));
    }
    let len = rc as usize;
    if len > out.len() {
        return Err(AbiError::BufferTooSmall);
    }
    out.truncate(len);
    Ok(out)
}

/// The host's tool surface, backed by the `penguin.call_tool` import.
/// Only exists on wasm32: using it elsewhere is a compile error, not a stub.
#[cfg(target_arch = "wasm32")]
#[derive(Debug, Default, Clone, Copy)]
pub struct HostTools;

#[cfg(target_arch = "wasm32")]
impl ToolCaller for HostTools {
    /// Marshals the call across the ABI into a `MAX_OUTPUT_BYTES` buffer and
    /// returns exactly the bytes the host wrote, or the mapped [`AbiError`].
    fn call(&self, tool_id: &str, req: &[u8]) -> Result<Vec<u8>, AbiError> {
        if req.len() > MAX_ARGS_BYTES {
            return Err(AbiError::InvalidArgs);
        }
        let (Ok(nl), Ok(al)) = (i32::try_from(tool_id.len()), i32::try_from(req.len())) else {
            return Err(AbiError::InvalidArgs);
        };
        let mut out = vec![0u8; MAX_OUTPUT_BYTES];
        let cap = MAX_OUTPUT_BYTES as i32;
        // wasm32 pointers are 32-bit, so these casts are lossless.
        let rc = raw::call_tool(
            tool_id.as_ptr() as i32,
            nl,
            req.as_ptr() as i32,
            al,
            out.as_mut_ptr() as i32,
            cap,
        );
        finish_call(rc, out)
    }
}

/// Reads this run's input (the bytes the host passed to `run_with_input`)
/// through the built-in `invocation` tool; empty when none was supplied.
pub fn invocation<T: ToolCaller>(tools: &T) -> Result<Vec<u8>, AbiError> {
    tools.call("invocation", b"{}")
}

/// Exports `run() -> i32` for the host from a `fn(&HostTools) -> Result<(), AbiError>`.
/// Returns 0 on `Ok`, or the error's negative ABI code on `Err`.
#[macro_export]
macro_rules! export_run {
    ($f:path) => {
        /// Entry point the host calls once per run.
        #[allow(unsafe_code)]
        #[unsafe(no_mangle)]
        pub extern "C" fn run() -> i32 {
            let tools = $crate::HostTools;
            match $f(&tools) {
                Ok(()) => 0,
                Err(e) => e.code(),
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every known code round-trips through `AbiError`.
    #[test]
    fn codes_round_trip() {
        for c in -9..=-1 {
            let e = AbiError::from(c);
            assert!(!matches!(e, AbiError::Unknown(_)), "code {c}");
            assert_eq!(e.code(), c);
        }
        assert_eq!(AbiError::from(-42), AbiError::Unknown(-42));
        assert_eq!(AbiError::Unknown(-42).code(), -42);
    }

    /// A zero-length host result is a valid empty body, not an error.
    #[test]
    fn empty_result_is_ok_empty() {
        assert_eq!(finish_call(0, vec![7; 8]), Ok(Vec::new()));
    }

    /// The result is exactly the bytes the host wrote.
    #[test]
    fn result_is_truncated_to_written_length() {
        assert_eq!(finish_call(2, vec![1, 2, 3, 4]), Ok(vec![1, 2]));
    }

    /// Negative codes (incl. buffer-too-small) surface as `AbiError`; a
    /// length beyond the buffer is never trusted.
    #[test]
    fn errors_and_overlong_lengths_are_rejected() {
        assert_eq!(
            finish_call(E_BUFFER_TOO_SMALL, vec![0; 4]),
            Err(AbiError::BufferTooSmall)
        );
        assert_eq!(
            finish_call(E_FORBIDDEN, vec![0; 4]),
            Err(AbiError::Forbidden)
        );
        assert_eq!(finish_call(5, vec![0; 4]), Err(AbiError::BufferTooSmall));
    }
}
