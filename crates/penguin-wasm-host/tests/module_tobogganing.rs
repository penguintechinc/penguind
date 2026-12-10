//! Runs the real tobogganing wasm guest (built with `--features wasm` for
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

/// Runs the tobogganing guest with `invocation` as input; returns the outcome
/// and the first logged result record (if any).
async fn run(invocation: &Value) -> (RunOutcome, Option<Value>) {
    let wasm = load_module_wasm("tobogganing");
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

/// The guest loads and runs under the host; `status` reads config and logs.
#[tokio::test(flavor = "multi_thread")]
async fn tobogganing_wasm_runs_under_host() {
    let (out, _) = run(&json!({"command": "status"})).await;
    let tools: Vec<&str> = out.calls.iter().map(|c| c.tool.as_str()).collect();
    assert_eq!(tools.first().copied(), Some("invocation"), "{tools:?}");
}

/// Two different commands produce two different outcomes.
#[tokio::test(flavor = "multi_thread")]
async fn tobogganing_wasm_dispatches_requested_command() {
    let wasm = load_module_wasm("tobogganing");
    let logger = Arc::new(RecordingLogger::default());
    let mut reg = ToolRegistry::from_embedded().expect("defs");
    reg.register(Arc::new(LoggerExecutor::new(logger.clone())))
        .expect("logger");
    let yaml = b"manager_url: https://user:pw-LEAK@mgr.example\nnode_id: n1\ninterface_name: wg1\nmtu: 1400\ndns: [\"1.1.1.1\"]\nallowed_ips: [\"10.0.0.0/8\"]\nkeepalive: 25\nembedded: false\nsecret_key: sk-LEAK\napi:\n  token: nested-LEAK\n";
    reg.register(Arc::new(ConfigReadExecutor::new(yaml).expect("cfg")))
        .expect("config_read");
    let rt = WasmRuntime::new(Arc::new(reg), Flags::on()).expect("runtime");

    // Command 1: status -> invocation, config_read, logger; summary logged.
    let input = serde_json::to_vec(&json!({"command": "status"})).expect("ser");
    let out = rt
        .run_with_input(&wasm, open_limits(), &input)
        .await
        .expect("run");
    assert_eq!(out.exit_code, 0, "{:?}", out.calls);
    let tools: Vec<&str> = out.calls.iter().map(|c| c.tool.as_str()).collect();
    assert_eq!(tools, ["invocation", "config_read", "logger"]);
    let logged = logger.0.lock().expect("lock").clone();
    assert_eq!(logged.len(), 1);
    let rec: Value = serde_json::from_str(&logged[0].1).expect("json record");
    assert_eq!(rec["command"], "status");
    assert_eq!(rec["exit_code"], 0);
    assert!(rec.get("result").is_none(), "body must not be logged");
    for leak in ["LEAK", "pw-", "sk-"] {
        assert!(!logged[0].1.contains(leak), "{leak} leaked");
    }

    // Command 2: connect is native-only -> a different, loud outcome with no
    // config_read / logger calls.
    let input = serde_json::to_vec(&json!({"command": "connect"})).expect("ser");
    let out = rt
        .run_with_input(&wasm, open_limits(), &input)
        .await
        .expect("run");
    assert_eq!(out.exit_code, abi::E_NOT_IMPLEMENTED, "{:?}", out.calls);
    let tools: Vec<&str> = out.calls.iter().map(|c| c.tool.as_str()).collect();
    assert_eq!(tools, ["invocation"]);
}

/// Unknown, native-only and malformed invocations all fail loudly.
#[tokio::test(flavor = "multi_thread")]
async fn tobogganing_wasm_unknown_command_fails() {
    let (out, rec) = run(&json!({"command": "bogus"})).await;
    assert_eq!(out.exit_code, abi::E_UNKNOWN_TOOL);
    assert!(rec.is_none());
    for native_only in ["connect", "disconnect", "rotate"] {
        let (out, _) = run(&json!({"command": native_only})).await;
        assert_eq!(out.exit_code, abi::E_NOT_IMPLEMENTED, "{native_only}");
    }
    let (out, _) = run(&json!({"args": {}})).await;
    assert_eq!(out.exit_code, abi::E_INVALID_ARGS);
}
