//! Real-path tests for `penguin-wasm-guest`: a fixture guest built with the
//! guest crate for wasm32-unknown-unknown and run through the real `WasmRuntime`.

mod support;

use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use penguin_sdk::LogLevel;
use penguin_wasm_host::ToolRegistry;
use penguin_wasm_host::WasmRuntime;
use penguin_wasm_host::executors::ToolExecutor;
use penguin_wasm_host::runtime::abi;
use serde_json::{Value, json};
use support::{Flags, RecordingLogger, open_limits, registry};

static BUILD_LOCK: Mutex<()> = Mutex::new(());

/// Builds the guest-min fixture (optionally with a feature). Targets
/// wasm32-unknown-unknown because the host provides no WASI imports (a std
/// guest on wasip1 imports `environ_get`/`fd_write` and cannot instantiate).
/// Returns the wasm bytes; fails loudly if the target or build is missing.
fn build_fixture(feature: Option<&str>) -> Vec<u8> {
    let _guard = BUILD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/guest-min");
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| dir.join("target"));
    let target_dir = base.join(format!("guest-min-{}", feature.unwrap_or("default")));
    let mut cmd = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.current_dir(&dir)
        .args(["build", "--target", "wasm32-unknown-unknown", "--release"])
        .arg("--target-dir")
        .arg(&target_dir);
    if let Some(f) = feature {
        cmd.args(["--features", f]);
    }
    let out = cmd.output().expect("failed to spawn cargo");
    assert!(
        out.status.success(),
        "building guest-min failed (is the wasm32-unknown-unknown target installed? run \
         `rustup target add wasm32-unknown-unknown`):\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read(target_dir.join("wasm32-unknown-unknown/release/guest_min.wasm"))
        .expect("guest_min.wasm")
}

#[tokio::test(flavor = "multi_thread")]
async fn guest_crate_roundtrip_logger() {
    let wasm = build_fixture(None);
    let logger = Arc::new(RecordingLogger::default());
    let rt = WasmRuntime::new(Arc::new(registry(logger.clone())), Flags::on()).expect("runtime");
    let out = rt.run(&wasm, open_limits()).await.expect("run");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.calls.len(), 1);
    assert_eq!(out.calls[0].tool, "logger");
    assert_eq!(out.calls[0].code, 4); // "null"
    let seen = logger.0.lock().expect("lock").clone();
    assert_eq!(seen, vec![(LogLevel::Info, "hello from guest".to_string())]);
}

#[tokio::test(flavor = "multi_thread")]
async fn guest_oob_ptr_returns_error() {
    let wasm = build_fixture(Some("oob"));
    let logger = Arc::new(RecordingLogger::default());
    let rt = WasmRuntime::new(Arc::new(registry(logger.clone())), Flags::on()).expect("runtime");
    let out = rt.run(&wasm, open_limits()).await.expect("run");
    // The guest maps the host's code through AbiError and exits with it.
    assert_eq!(out.exit_code, abi::E_BAD_POINTER);
    assert_eq!(out.calls[0].code, abi::E_BAD_POINTER);
    assert!(logger.0.lock().expect("lock").is_empty());
}

/// Test tool whose result is larger than the guest's output buffer.
struct Big;

#[async_trait]
impl ToolExecutor for Big {
    fn id(&self) -> &str {
        "big"
    }
    async fn execute(&self, _args: Value) -> Result<Value, String> {
        Ok(Value::String("x".repeat(abi::MAX_OUTPUT_BYTES)))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn guest_result_over_buffer_is_buffer_too_small() {
    let wasm = build_fixture(Some("bigres"));
    let defs = json!({"tools":[{"id":"big","description":"big result",
        "parameters":{"type":"object"},"return_type":"string"}]});
    let mut reg = ToolRegistry::from_json(&defs.to_string()).expect("defs");
    reg.register(Arc::new(Big)).expect("big");
    let rt = WasmRuntime::new(Arc::new(reg), Flags::on()).expect("runtime");
    let out = rt
        .run(&wasm, open_limits().allowing(["big"]))
        .await
        .expect("run");
    assert_eq!(out.exit_code, abi::E_BUFFER_TOO_SMALL);
    assert_eq!(out.calls[0].tool, "big");
    assert_eq!(out.calls[0].code, abi::E_BUFFER_TOO_SMALL);
}

#[tokio::test(flavor = "multi_thread")]
async fn guest_oversize_args_rejected_before_host_call() {
    let wasm = build_fixture(Some("bigargs"));
    let logger = Arc::new(RecordingLogger::default());
    let rt = WasmRuntime::new(Arc::new(registry(logger.clone())), Flags::on()).expect("runtime");
    let out = rt.run(&wasm, open_limits()).await.expect("run");
    assert_eq!(out.exit_code, abi::E_INVALID_ARGS);
    assert!(out.calls.is_empty(), "guest must not cross the ABI");
}
