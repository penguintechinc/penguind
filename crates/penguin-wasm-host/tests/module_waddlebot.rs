//! Runs the real waddlebot wasm guest (built with `--features wasm` for
//! wasm32-unknown-unknown) through the real `WasmRuntime`, flag ON.
//!
//! `status` is wasm-capable: it reads the hub URL from module config and
//! probes the hub through the credential-attaching `http_request` host tool
//! (the host attaches the Community Access Token; the guest never holds it),
//! here against a loopback mock hub. Every other command is native-only and
//! the guest must refuse it loudly rather than fake a result.

mod support;

use std::sync::Arc;

use penguin_wasm_host::runtime::abi;
use penguin_wasm_host::testing::load_module_wasm;
use penguin_wasm_host::{RunOutcome, WasmRuntime};
use serde_json::{Value, json};
use support::{Flags, RecordingLogger, open_limits, registry};

use std::sync::Mutex;

use async_trait::async_trait;
use penguin_sdk::{LicenseChecker, SecretError, SecretStore};
use penguin_wasm_host::distribution::NetworkPolicy;
use penguin_wasm_host::executors::{ConfigReadExecutor, LoggerExecutor};
use penguin_wasm_host::tools::{
    CredentialSpec, HTTP_REQUEST_FLAG, HttpRequestExecutor, HttpRequestSetup,
};
use penguin_wasm_host::{ModuleLimits, ToolRegistry, WASM_MODULES_FLAG};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const CAT: &str = "wdl_c_hubtoken_abc123";

/// In-memory secret store holding the Community Access Token under `cat`.
struct Cat;

#[async_trait]
impl SecretStore for Cat {
    async fn get(&self, key: &str) -> Result<Vec<u8>, SecretError> {
        if key == "cat" {
            Ok(CAT.as_bytes().to_vec())
        } else {
            Err(SecretError::NotFound)
        }
    }
    async fn set(&self, _k: &str, _v: &[u8]) -> Result<(), SecretError> {
        Ok(())
    }
    async fn delete(&self, _k: &str) -> Result<(), SecretError> {
        Ok(())
    }
}

/// Flag double: wasm host flag always on, `http_request` flag configurable.
struct HttpFlag(bool);
impl LicenseChecker for HttpFlag {
    fn feature_enabled(&self, key: &str) -> bool {
        key == WASM_MODULES_FLAG || (key == HTTP_REQUEST_FLAG && self.0)
    }
    fn tier(&self) -> String {
        "free".into()
    }
}

/// A mock hub: `GET /api/communities/my` is 200 with the right bearer token,
/// 401 otherwise. Returns its port and the authorization headers it saw.
async fn mock_hub() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let auth = req
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("authorization:")
                            .map(|_| l[14..].trim().to_string())
                    })
                    .unwrap_or_default();
                let first = req.lines().next().unwrap_or("").to_string();
                log.lock().expect("lock").push(format!("{first} | {auth}"));
                let ok =
                    first.starts_with("GET /api/communities/my") && auth == format!("Bearer {CAT}");
                let (status, body) = if ok {
                    ("200 OK", r#"{"success":true,"communities":[]}"#)
                } else {
                    ("401 Unauthorized", r#"{"error":"bad token"}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, seen)
}

/// A registry with logger, config (hub URL + community) and `http_request`.
fn hub_registry(
    port: u16,
    flag: bool,
    logger: Arc<RecordingLogger>,
) -> (ToolRegistry, Arc<HttpFlag>) {
    let config = format!("hub:\n  base_url: http://127.0.0.1:{port}/api\ncommunity_id: 42\n");
    let license = Arc::new(HttpFlag(flag));
    let mut reg = ToolRegistry::from_embedded().expect("defs");
    reg.register(Arc::new(LoggerExecutor::new(logger)))
        .expect("logger");
    reg.register(Arc::new(
        ConfigReadExecutor::new(config.as_bytes()).expect("cfg"),
    ))
    .expect("config_read");
    let setup = HttpRequestSetup {
        credentials: [(
            "hub".to_string(),
            CredentialSpec {
                base_url_config_key: "hub.base_url".into(),
                secret_key: "cat".into(),
            },
        )]
        .into(),
        config_yaml: config.into_bytes(),
        secrets: Arc::new(Cat),
        license: license.clone(),
        policy: NetworkPolicy::default().with_loopback(true),
        allow_insecure_loopback: true,
    };
    reg.register(Arc::new(HttpRequestExecutor::new(setup).expect("http")))
        .expect("register http_request");
    (reg, license)
}

/// `status` end to end: guest -> config_read + http_request -> mock hub. The
/// hub saw the bearer token; the guest's logged output never contains it.
#[tokio::test(flavor = "multi_thread")]
async fn waddlebot_status_runs_through_http_request() {
    let (port, seen) = mock_hub().await;
    let logger = Arc::new(RecordingLogger::default());
    let (reg, license) = hub_registry(port, true, logger.clone());
    let wasm = load_module_wasm("waddlebot");
    let rt = WasmRuntime::new(Arc::new(reg), license).expect("runtime");
    let limits = ModuleLimits::default().allowing(["logger", "config_read", "http_request"]);
    let input = serde_json::to_vec(&json!({"command": "status"})).expect("ser");
    let out = rt.run_with_input(&wasm, limits, &input).await.expect("run");
    assert_eq!(out.exit_code, 0, "{:?}", out.calls);
    let tools: Vec<&str> = out.calls.iter().map(|c| c.tool.as_str()).collect();
    assert_eq!(
        tools,
        [
            "invocation",
            "config_read",
            "config_read",
            "http_request",
            "logger"
        ]
    );
    let hub_saw = seen.lock().expect("lock").clone();
    assert_eq!(hub_saw.len(), 1);
    assert_eq!(
        hub_saw[0],
        format!("GET /api/communities/my HTTP/1.1 | Bearer {CAT}")
    );
    let logged = format!("{:?}", logger.0.lock().expect("lock"));
    assert!(!logged.contains(CAT) && !format!("{:?}", out.calls).contains(CAT));
}

/// With the `http_request` flag off the command fails loudly as
/// not-implemented and the hub is never contacted.
#[tokio::test(flavor = "multi_thread")]
async fn waddlebot_status_with_flag_off_fails_loudly() {
    let (port, seen) = mock_hub().await;
    let (reg, license) = hub_registry(port, false, Arc::new(RecordingLogger::default()));
    let wasm = load_module_wasm("waddlebot");
    let rt = WasmRuntime::new(Arc::new(reg), license).expect("runtime");
    let limits = ModuleLimits::default().allowing(["logger", "config_read", "http_request"]);
    let input = serde_json::to_vec(&json!({"command": "status"})).expect("ser");
    let out = rt.run_with_input(&wasm, limits, &input).await.expect("run");
    assert_eq!(out.exit_code, abi::E_NOT_IMPLEMENTED, "{:?}", out.calls);
    assert!(seen.lock().expect("lock").is_empty());
}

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
/// invocation and reports a native-only command as not implemented.
#[tokio::test(flavor = "multi_thread")]
async fn waddlebot_wasm_runs_under_host() {
    let (out, logged) = run(&json!({"command": "token.list"})).await;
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
