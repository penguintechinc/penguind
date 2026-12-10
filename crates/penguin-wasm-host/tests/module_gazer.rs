//! Runs the real gazer wasm guest (built with `--features wasm` for
//! wasm32-unknown-unknown) through the real `WasmRuntime`. Every gazer
//! command needs an authenticated hub call, which stays native-only, so the
//! guest must refuse loudly rather than pretend.

mod support;

use std::sync::Arc;

use penguin_sdk::LogLevel;
use penguin_wasm_host::runtime::abi;
use penguin_wasm_host::testing::load_module_wasm;
use penguin_wasm_host::{ModuleLimits, RunOutcome, WasmHostError, WasmRuntime};
use serde_json::{Value, json};
use support::{Flags, RecordingLogger, open_limits, registry};

/// Runs the gazer guest with `invocation` as input under `limits`; returns
/// the outcome and every logged record.
async fn run_with(
    invocation: &Value,
    limits: ModuleLimits,
    flags: Arc<Flags>,
) -> (Result<RunOutcome, WasmHostError>, Vec<(LogLevel, String)>) {
    let wasm = load_module_wasm("gazer");
    let logger = Arc::new(RecordingLogger::default());
    let rt = WasmRuntime::new(Arc::new(registry(logger.clone())), flags).expect("runtime");
    let input = serde_json::to_vec(invocation).expect("ser");
    let out = rt.run_with_input(&wasm, limits, &input).await;
    let seen = logger.0.lock().expect("lock").clone();
    (out, seen)
}

/// Runs the guest with the flag on and open limits.
async fn run(invocation: &Value) -> RunOutcome {
    run_with(invocation, open_limits(), Flags::on())
        .await
        .0
        .expect("run")
}

#[tokio::test(flavor = "multi_thread")]
async fn gazer_wasm_runs_under_host() {
    // The guest loads, instantiates and reads its invocation; a hub command
    // is refused loudly (native-only), never a silent success.
    let out = run(&json!({"command": "status"})).await;
    assert_eq!(out.exit_code, abi::E_NOT_IMPLEMENTED, "{:?}", out.calls);
    assert_eq!(out.calls[0].tool, "invocation");
}

#[tokio::test(flavor = "multi_thread")]
async fn gazer_wasm_dispatches_requested_command() {
    // Two different commands -> two different outcomes: a known native-only
    // command is NotImplemented, a nested one too, but a non-command is
    // UnknownTool; the guest really dispatched on the requested id.
    let native = run(
        &json!({"command": "destination.add", "args": {"flags": {"stream-key-value": "sk-LEAK"}}}),
    )
    .await;
    assert_eq!(
        native.exit_code,
        abi::E_NOT_IMPLEMENTED,
        "{:?}",
        native.calls
    );
    let tools: Vec<&str> = native.calls.iter().map(|c| c.tool.as_str()).collect();
    assert_eq!(tools, ["invocation"], "no hub/host tool may be used");

    let unknown = run(&json!({"command": "destination.bogus"})).await;
    assert_eq!(unknown.exit_code, abi::E_UNKNOWN_TOOL);
    assert_ne!(native.exit_code, unknown.exit_code);

    // The secret-bearing args are never logged by the guest.
    let (_, logged) = run_with(
        &json!({"command": "destination.add", "args": {"flags": {"stream-key-value": "sk-LEAK"}}}),
        open_limits(),
        Flags::on(),
    )
    .await;
    assert!(
        logged.iter().all(|(_, m)| !m.contains("sk-LEAK")),
        "{logged:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn gazer_wasm_unknown_command_fails() {
    let out = run(&json!({"command": "bogus"})).await;
    assert_eq!(out.exit_code, abi::E_UNKNOWN_TOOL);
    // Missing / malformed invocation is a non-zero exit, never a default command.
    let out = run(&json!({"args": {}})).await;
    assert_eq!(out.exit_code, abi::E_INVALID_ARGS);
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_module_hits_fuel_limit() {
    // The real guest under a tiny fuel budget traps with FuelExhausted.
    let limits = ModuleLimits {
        fuel: 1_000,
        ..open_limits()
    };
    let (out, _) = run_with(&json!({"command": "status"}), limits, Flags::on()).await;
    let err = out.expect_err("must trap");
    assert!(matches!(err, WasmHostError::FuelExhausted), "{err:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn wasm_load_refused_when_flag_off() {
    let (out, _) = run_with(&json!({"command": "status"}), open_limits(), Flags::off()).await;
    let err = out.expect_err("flag off");
    assert!(matches!(err, WasmHostError::FlagDisabled(_)), "{err:?}");
}
