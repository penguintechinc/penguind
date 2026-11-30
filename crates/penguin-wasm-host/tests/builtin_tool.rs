//! `invocation` is a built-in: declared, but never executor-backed or grantable.

mod support;

use std::sync::Arc;

use penguin_wasm_host::executors::ToolExecutor;
use penguin_wasm_host::tools::RegistryError;
use penguin_wasm_host::{ModuleLimits, ToolRegistry, WasmHostError, WasmRuntime};
use support::{Flags, RecordingLogger, registry};

/// A stand-in executor claiming the built-in id.
struct Fake;

#[async_trait::async_trait]
impl ToolExecutor for Fake {
    fn id(&self) -> &str {
        "invocation"
    }
    async fn execute(&self, _args: serde_json::Value) -> Result<serde_json::Value, String> {
        Ok(serde_json::Value::String(String::new()))
    }
}

#[test]
fn registry_rejects_executor_for_builtin() {
    let mut reg = ToolRegistry::from_embedded().expect("registry");
    assert!(reg.definition("invocation").expect("declared").builtin);
    assert!(matches!(
        reg.register(Arc::new(Fake)),
        Err(RegistryError::BuiltinExecutor(_))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn manifest_allowlisting_builtin_is_rejected() {
    let logger = Arc::new(RecordingLogger::default());
    let rt = WasmRuntime::new(Arc::new(registry(logger)), Flags::on()).expect("runtime");
    let limits = ModuleLimits::default().allowing(["invocation"]);
    let err = rt
        .run(b"\0asm\x01\0\0\0", limits)
        .await
        .expect_err("rejected");
    assert!(matches!(
        err,
        WasmHostError::Allowlist(RegistryError::BadAllowlistEntry(_))
    ));
}
