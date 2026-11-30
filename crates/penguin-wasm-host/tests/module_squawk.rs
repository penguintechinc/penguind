//! Runs the real squawk wasm guest (built with `--features wasm` for
//! wasm32-unknown-unknown) through the real `WasmRuntime`, flag ON.

mod support;

use std::sync::Arc;

use penguin_sdk::LogLevel;
use penguin_wasm_host::executors::{ConfigReadExecutor, LoggerExecutor};
use penguin_wasm_host::runtime::abi;
use penguin_wasm_host::testing::load_module_wasm;
use penguin_wasm_host::{RunOutcome, ToolRegistry, WasmRuntime};
use serde_json::{Value, json};
use support::{Flags, RecordingLogger, open_limits, registry};

/// Runs the squawk guest with `invocation` as input; returns the outcome and
/// the first logged result record (if any).
async fn run(invocation: &Value) -> (RunOutcome, Option<Value>) {
    let wasm = load_module_wasm("squawk");
    let logger = Arc::new(RecordingLogger::default());
    let rt = WasmRuntime::new(Arc::new(registry(logger.clone())), Flags::on()).expect("runtime");
    let input = serde_json::to_vec(invocation).expect("ser");
    let out = rt
        .run_with_input(&wasm, open_limits(), &input)
        .await
        .expect("run");
    let seen = logger.0.lock().expect("lock").clone();
    let record = seen.first().map(|(level, msg)| {
        assert_eq!(*level, LogLevel::Info);
        serde_json::from_str(msg).expect("result record is JSON")
    });
    (out, record)
}

#[tokio::test(flavor = "multi_thread")]
async fn squawk_wasm_dispatches_requested_command() {
    // Command 1: config -> invocation, config_read, logger; summary logged.
    let (out, rec) = run(&json!({"command": "config"})).await;
    assert_eq!(out.exit_code, 0, "{:?}", out.calls);
    let tools: Vec<&str> = out.calls.iter().map(|c| c.tool.as_str()).collect();
    assert_eq!(tools, ["invocation", "config_read", "logger"]);
    let rec = rec.expect("logged");
    assert_eq!(rec["command"], "config");
    assert_eq!(rec["exit_code"], 0);
    assert!(rec.get("result").is_none(), "body must not be logged");

    // Command 2: license -> a different tool path and a different outcome.
    // The host has no license_verify executor, so the guest fails loudly.
    let (out, rec) = run(&json!({"command": "license"})).await;
    assert_eq!(out.exit_code, abi::E_FAILED, "{:?}", out.calls);
    assert!(rec.is_none());
    let tools: Vec<&str> = out.calls.iter().map(|c| c.tool.as_str()).collect();
    assert_eq!(tools[0], "invocation");
    assert_ne!(tools, ["invocation", "config_read", "logger"]);
}

/// Secret-looking config keys never reach the host log, whatever their shape.
#[tokio::test(flavor = "multi_thread")]
async fn squawk_wasm_config_never_logs_secrets() {
    let wasm = load_module_wasm("squawk");
    let logger = Arc::new(RecordingLogger::default());
    let mut reg = ToolRegistry::from_embedded().expect("defs");
    reg.register(Arc::new(LoggerExecutor::new(logger.clone())))
        .expect("logger");
    let yaml = b"doh:\n  auth_token: supersecret-LEAK\n  db_password: pw-LEAK\napi:\n  secret: nested-LEAK\nlicense:\n  user_token: 123456789\n";
    reg.register(Arc::new(ConfigReadExecutor::new(yaml).expect("cfg")))
        .expect("config_read");
    let rt = WasmRuntime::new(Arc::new(reg), Flags::on()).expect("runtime");
    let input = serde_json::to_vec(&json!({"command": "config"})).expect("ser");
    let out = rt
        .run_with_input(&wasm, open_limits(), &input)
        .await
        .expect("run");
    assert_eq!(out.exit_code, 0);
    let logged = logger.0.lock().expect("lock").clone();
    assert_eq!(logged.len(), 1);
    for (_, msg) in logged {
        for leak in ["LEAK", "supersecret", "123456789", "secret"] {
            assert!(!msg.contains(leak), "{leak} leaked: {msg}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn squawk_wasm_unknown_command_fails() {
    let (out, rec) = run(&json!({"command": "bogus"})).await;
    assert_eq!(out.exit_code, abi::E_UNKNOWN_TOOL);
    assert!(rec.is_none());
    // Native-only commands are refused loudly too.
    let (out, _) = run(&json!({"command": "time"})).await;
    assert_eq!(out.exit_code, abi::E_NOT_IMPLEMENTED);
    // Missing / malformed invocation is a non-zero exit, never a default command.
    let (out, _) = run(&json!({"args": {}})).await;
    assert_eq!(out.exit_code, abi::E_INVALID_ARGS);
}
