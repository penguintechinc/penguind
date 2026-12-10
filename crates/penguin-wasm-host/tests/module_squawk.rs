//! Runs the real squawk wasm guest (built with `--features wasm` for
//! wasm32-unknown-unknown) through the real `WasmRuntime`, flag ON.

mod support;

use std::sync::Arc;

use penguin_sdk::LogLevel;
use penguin_wasm_host::executors::{ConfigReadExecutor, LoggerExecutor, WASM_LICENSE_VERIFY_FLAG};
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
    // `license_verify` is not allowlisted by `open_limits` (and has no
    // executor here), so the guest fails loudly rather than guessing.
    let (out, rec) = run(&json!({"command": "license"})).await;
    assert_eq!(out.exit_code, abi::E_FORBIDDEN, "{:?}", out.calls);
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

// ---- license_verify (F2) -------------------------------------------------

const KEY: &str = "SECRET-LICENSE-KEY-4242";

/// Serves one canned license-server answer per connection (`None` = a dead
/// port). Returns the base URL.
async fn license_server(status: u16, body: &'static str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    url
}

async fn dead_url() -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", l.local_addr().expect("addr"));
    drop(l);
    url
}

/// Runs squawk `license` with the real executor + real license client.
async fn run_license(
    flags: &[&str],
    base_url: &str,
    cache: &std::path::Path,
) -> (RunOutcome, Vec<(LogLevel, String)>) {
    use penguin_wasm_host::executors::{LicenseServerVerifier, LicenseVerifyExecutor};
    let wasm = load_module_wasm("squawk");
    let logger = Arc::new(RecordingLogger::default());
    let mut reg = registry(logger.clone());
    let yaml = format!("license:\n  license_key: {KEY}\n");
    let flag_set: Arc<Flags> = Arc::new(Flags(flags.iter().map(|f| f.to_string()).collect()));
    let verifier = LicenseServerVerifier::new(base_url, Some(cache.to_path_buf()));
    let exec = LicenseVerifyExecutor::new(yaml.as_bytes(), flag_set.clone(), Arc::new(verifier))
        .expect("exec");
    reg.register(Arc::new(exec)).expect("license_verify");
    let limits = open_limits().allowing(["logger", "config_read", "license_verify"]);
    let rt = WasmRuntime::new(Arc::new(reg), flag_set).expect("runtime");
    let input = serde_json::to_vec(&json!({"command": "license"})).expect("ser");
    let out = rt.run_with_input(&wasm, limits, &input).await.expect("run");
    let logs = logger.0.lock().expect("lock").clone();
    (out, logs)
}

const BOTH: [&str; 2] = [
    penguin_wasm_host::WASM_MODULES_FLAG,
    WASM_LICENSE_VERIFY_FLAG,
];

fn assert_no_key(out: &RunOutcome, logs: &[(LogLevel, String)]) {
    assert!(!format!("{out:?}").contains(KEY), "key in call log");
    for (_, m) in logs {
        assert!(!m.contains(KEY), "key in log: {m}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn squawk_license_succeeds_with_flag_on_and_never_exposes_key() {
    let dir = tempfile::tempdir().expect("tmp");
    let url = license_server(
        200,
        r#"{"tier":"professional","features":[{"name":"penguin.squawk","entitled":true}]}"#,
    )
    .await;
    let (out, logs) = run_license(&BOTH, &url, dir.path()).await;
    assert_eq!(out.exit_code, 0, "{:?}", out.calls);
    let tools: Vec<&str> = out.calls.iter().map(|c| c.tool.as_str()).collect();
    assert_eq!(tools, ["invocation", "license_verify", "logger"]);
    assert!(logs.iter().any(|(_, m)| m.contains("\"license\"")));
    assert_no_key(&out, &logs);
}

#[tokio::test(flavor = "multi_thread")]
async fn squawk_license_flag_off_fails_loud() {
    let dir = tempfile::tempdir().expect("tmp");
    let url = license_server(200, r#"{"tier":"professional","features":[]}"#).await;
    let (out, logs) = run_license(&[penguin_wasm_host::WASM_MODULES_FLAG], &url, dir.path()).await;
    assert_eq!(out.exit_code, abi::E_NOT_IMPLEMENTED, "{:?}", out.calls);
    assert!(logs.is_empty());
    assert_no_key(&out, &logs);
}

#[tokio::test(flavor = "multi_thread")]
async fn squawk_license_rejected_key_is_invalid_not_an_error() {
    let dir = tempfile::tempdir().expect("tmp");
    let url = license_server(401, r#"{"error":"expired"}"#).await;
    let (out, logs) = run_license(&BOTH, &url, dir.path()).await;
    // Command ran to completion (host answered); exit 1 = license not valid.
    assert_eq!(out.exit_code, 0, "{:?}", out.calls);
    let rec: Value = serde_json::from_str(&logs[0].1).expect("record");
    assert_eq!(rec["exit_code"], 1);
    assert_no_key(&out, &logs);
}

#[tokio::test(flavor = "multi_thread")]
async fn squawk_license_unreachable_server_uses_cache_then_fails_closed() {
    let dir = tempfile::tempdir().expect("tmp");
    // Warm the per-module cache with a good answer.
    let ok = license_server(200, r#"{"tier":"enterprise","features":[]}"#).await;
    let (out, _) = run_license(&BOTH, &ok, dir.path()).await;
    let rec_ok = out.exit_code;
    assert_eq!(rec_ok, 0);
    // Server gone: cached last-known grant still verifies, no crash.
    let dead = dead_url().await;
    let (out, logs) = run_license(&BOTH, &dead, dir.path()).await;
    assert_eq!(out.exit_code, 0);
    let rec: Value = serde_json::from_str(&logs[0].1).expect("record");
    assert_eq!(rec["exit_code"], 0);
    // No cache at all: unverifiable = invalid, still no crash.
    let empty = tempfile::tempdir().expect("tmp");
    let (out, logs) = run_license(&BOTH, &dead, empty.path()).await;
    assert_eq!(out.exit_code, 0);
    let rec: Value = serde_json::from_str(&logs[0].1).expect("record");
    assert_eq!(rec["exit_code"], 1);
    assert_no_key(&out, &logs);
}
