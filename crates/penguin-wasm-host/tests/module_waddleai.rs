//! Runs the real waddleai wasm guest (built with `--features wasm` for
//! wasm32-unknown-unknown) through the real `WasmRuntime`, flag ON.

mod support;

use std::sync::Arc;

use penguin_sdk::LogLevel;
use penguin_wasm_host::executors::{ConfigReadExecutor, LoggerExecutor};
use penguin_wasm_host::runtime::abi;
use penguin_wasm_host::testing::load_module_wasm;
use penguin_wasm_host::{RunOutcome, ToolRegistry, WasmRuntime};
use serde_json::{Value, json};
use support::{Flags, RecordingLogger, open_limits};

const CONFIG: &[u8] = b"server:\n  base_url: \"https://user:hunter2-LEAK@waddleai.example/api/v1\"\ndenylist:\n  sync_interval_secs: 600\nhooks:\n  claude: true\ndb_password: pw-LEAK\napi:\n  secret: nested-LEAK\n";

/// Runs the waddleai guest with `invocation` as input against [`CONFIG`];
/// returns the outcome and every logged record.
async fn run(invocation: &Value) -> (RunOutcome, Vec<(LogLevel, String)>) {
    let wasm = load_module_wasm("waddleai");
    let logger = Arc::new(RecordingLogger::default());
    let mut reg = ToolRegistry::from_embedded().expect("defs");
    reg.register(Arc::new(LoggerExecutor::new(logger.clone())))
        .expect("logger");
    reg.register(Arc::new(ConfigReadExecutor::new(CONFIG).expect("cfg")))
        .expect("config_read");
    let rt = WasmRuntime::new(Arc::new(reg), Flags::on()).expect("runtime");
    let input = serde_json::to_vec(invocation).expect("ser");
    let out = rt
        .run_with_input(&wasm, open_limits(), &input)
        .await
        .expect("run");
    let seen = logger.0.lock().expect("lock").clone();
    (out, seen)
}

#[tokio::test(flavor = "multi_thread")]
async fn waddleai_wasm_runs_under_host() {
    let (out, logs) = run(&json!({"command": "status"})).await;
    assert_eq!(out.exit_code, 0, "{:?}", out.calls);
    let tools: Vec<&str> = out.calls.iter().map(|c| c.tool.as_str()).collect();
    assert_eq!(tools, ["invocation", "config_read", "logger"]);
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].0, LogLevel::Info);
}

#[tokio::test(flavor = "multi_thread")]
async fn waddleai_wasm_dispatches_requested_command() {
    // wasm command: config-derived status, summary logged, body never logged.
    let (out, logs) = run(&json!({"command": "status"})).await;
    assert_eq!(out.exit_code, 0);
    let rec: Value = serde_json::from_str(&logs[0].1).expect("JSON summary");
    assert_eq!(rec["command"], "status");
    assert_eq!(rec["exit_code"], 0);
    assert!(rec.get("result").is_none(), "body must not be logged");
    for leak in ["LEAK", "hunter2", "db_password", "secret"] {
        assert!(!logs[0].1.contains(leak), "{leak} leaked: {}", logs[0].1);
    }

    // A native-only command: different outcome, no host tool besides invocation.
    let (out2, logs2) = run(&json!({"command": "key.status"})).await;
    assert_eq!(out2.exit_code, abi::E_NOT_IMPLEMENTED);
    assert!(logs2.is_empty());
    let tools: Vec<&str> = out2.calls.iter().map(|c| c.tool.as_str()).collect();
    assert_eq!(tools, ["invocation"]);
    assert_ne!(out.exit_code, out2.exit_code);
}

#[tokio::test(flavor = "multi_thread")]
async fn waddleai_wasm_unknown_command_fails() {
    let (out, logs) = run(&json!({"command": "bogus"})).await;
    assert_eq!(out.exit_code, abi::E_UNKNOWN_TOOL);
    assert!(logs.is_empty());
    for native_only in [
        "hook.pre-tool-use",
        "hooks.install",
        "denylist.sync",
        "key.set",
    ] {
        let (out, _) = run(&json!({"command": native_only})).await;
        assert_eq!(out.exit_code, abi::E_NOT_IMPLEMENTED, "{native_only}");
    }
    let (out, _) = run(&json!({"args": {}})).await;
    assert_eq!(out.exit_code, abi::E_INVALID_ARGS);
}
