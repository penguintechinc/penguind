//! The built-in `invocation` tool: per-run input handed to the guest.

mod support;

use std::sync::Arc;

use penguin_wasm_host::runtime::abi;
use penguin_wasm_host::{WasmHostError, WasmRuntime};
use support::{Flags, RecordingLogger, open_limits, registry};

/// A guest that calls `invocation` once and exits with the byte count it got
/// (or the negative code), leaving the bytes at memory offset 1024.
fn reader(cap: u32) -> Vec<u8> {
    support::caller_wasm("invocation", "{}", cap)
}

fn runtime() -> WasmRuntime {
    let logger = Arc::new(RecordingLogger::default());
    WasmRuntime::new(Arc::new(registry(logger)), Flags::on()).expect("runtime")
}

#[tokio::test(flavor = "multi_thread")]
async fn invocation_returns_run_input() {
    let rt = runtime();
    // No allowlist entry needed: `invocation` is built in.
    let out = rt
        .run_with_input(
            &reader(256),
            penguin_wasm_host::ModuleLimits::default(),
            b"\x00hello\xff",
        )
        .await
        .expect("run");
    assert_eq!(out.exit_code, 7, "length of the verbatim (non-JSON) input");
    assert_eq!(out.calls[0].tool, "invocation");
}

#[tokio::test(flavor = "multi_thread")]
async fn invocation_isolated_between_runs() {
    let rt = runtime();
    let limits = || penguin_wasm_host::ModuleLimits::default();
    let a = rt
        .run_with_input(&reader(256), limits(), b"first-run-input")
        .await
        .expect("a");
    let b = rt
        .run_with_input(&reader(256), limits(), b"xy")
        .await
        .expect("b");
    let c = rt.run(&reader(256), open_limits()).await.expect("c");
    assert_eq!(a.exit_code, 15);
    assert_eq!(b.exit_code, 2, "second run sees only its own input");
    assert_eq!(c.exit_code, 0, "plain run has empty input");
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_input_rejected() {
    let rt = runtime();
    let big = vec![b'x'; abi::MAX_OUTPUT_BYTES + 1];
    let err = rt
        .run_with_input(
            &reader(256),
            penguin_wasm_host::ModuleLimits::default(),
            &big,
        )
        .await
        .expect_err("must refuse");
    assert!(matches!(err, WasmHostError::InputTooLarge { .. }), "{err}");
}
