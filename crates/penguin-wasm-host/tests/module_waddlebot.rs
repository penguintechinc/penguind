//! Runs the real waddlebot wasm guest (built with `--features wasm` for
//! wasm32-unknown-unknown) through the real `WasmRuntime`, flag ON.
//!
//! Every waddlebot command talks to the hub with a Community Access Token
//! held in the daemon's secret store, and no host tool carries that
//! credential, so every command is native-only: the guest must refuse each
//! one loudly rather than fake a result.

mod support;

use std::sync::Arc;

use penguin_wasm_host::runtime::abi;
use penguin_wasm_host::testing::load_module_wasm;
use penguin_wasm_host::{RunOutcome, WasmRuntime};
use serde_json::{Value, json};
use support::{Flags, RecordingLogger, open_limits, registry};

/// Runs the waddlebot guest with `invocation` as input; returns the outcome
/// and every record the guest logged.
async fn run(invocation: &Value) -> (RunOutcome, usize) {
    let wasm = load_module_wasm("waddlebot");
    let logger = Arc::new(RecordingLogger::default());
    let rt = WasmRuntime::new(Arc::new(registry(logger.clone())), Flags::on()).expect("runtime");
    let input = serde_json::to_vec(invocation).expect("ser");
    let out = rt
        .run_with_input(&wasm, open_limits(), &input)
        .await
        .expect("run");
    let logged = logger.0.lock().expect("lock").len();
    (out, logged)
}

/// The guest loads, instantiates and runs under the host: it reads the
/// invocation and reports the native-only command as not implemented.
#[tokio::test(flavor = "multi_thread")]
async fn waddlebot_wasm_runs_under_host() {
    let (out, logged) = run(&json!({"command": "status"})).await;
    assert_eq!(out.exit_code, abi::E_NOT_IMPLEMENTED, "{:?}", out.calls);
    let tools: Vec<&str> = out.calls.iter().map(|c| c.tool.as_str()).collect();
    assert_eq!(tools, ["invocation"]);
    assert_eq!(logged, 0, "a refused command logs no result");
}

/// The guest dispatches the command it was asked for: a native-only command
/// and an unknown one end with different outcomes.
#[tokio::test(flavor = "multi_thread")]
async fn waddlebot_wasm_dispatches_requested_command() {
    let (out, _) = run(&json!({"command": "token.create", "args": {"flags": {"name": "x"}}})).await;
    assert_eq!(out.exit_code, abi::E_NOT_IMPLEMENTED, "{:?}", out.calls);

    let (out, _) = run(&json!({"command": "music.station.list"})).await;
    assert_eq!(out.exit_code, abi::E_NOT_IMPLEMENTED, "{:?}", out.calls);

    let (out, _) = run(&json!({"command": "no.such.command"})).await;
    assert_eq!(out.exit_code, abi::E_UNKNOWN_TOOL, "{:?}", out.calls);
}

/// Unknown commands and malformed invocations fail loudly, never default.
#[tokio::test(flavor = "multi_thread")]
async fn waddlebot_wasm_unknown_command_fails() {
    let (out, logged) = run(&json!({"command": "bogus"})).await;
    assert_eq!(out.exit_code, abi::E_UNKNOWN_TOOL);
    assert_eq!(logged, 0);
    let (out, _) = run(&json!({"args": {}})).await;
    assert_eq!(out.exit_code, abi::E_INVALID_ARGS);
}
