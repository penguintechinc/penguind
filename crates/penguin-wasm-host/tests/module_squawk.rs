//! Runs the real squawk wasm guest (built with `--features wasm` for
//! wasm32-unknown-unknown) through the real `WasmRuntime`, flag ON.

mod support;

use std::sync::Arc;

use penguin_sdk::LogLevel;
use penguin_wasm_host::WasmRuntime;
use penguin_wasm_host::testing::load_module_wasm;
use support::{Flags, RecordingLogger, open_limits, registry};

#[tokio::test(flavor = "multi_thread")]
async fn squawk_wasm_runs_under_host() {
    let wasm = load_module_wasm("squawk");
    let logger = Arc::new(RecordingLogger::default());
    let rt = WasmRuntime::new(Arc::new(registry(logger.clone())), Flags::on()).expect("runtime");
    let out = rt.run(&wasm, open_limits()).await.expect("run");
    assert_eq!(out.exit_code, 0, "guest failed: {:?}", out.calls);
    let tools: Vec<&str> = out.calls.iter().map(|c| c.tool.as_str()).collect();
    assert_eq!(tools, ["config_read", "logger"]);
    let seen = logger.0.lock().expect("lock").clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, LogLevel::Info);
    assert!(seen[0].1.contains("squawk config"), "{}", seen[0].1);
    assert!(seen[0].1.contains("\"b\":42"), "{}", seen[0].1);
}
