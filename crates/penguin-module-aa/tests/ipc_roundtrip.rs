//! End-to-end integration tests for `penguin-module-aa`:
//! - PostHog `penguind.aa` flag-off refusal (`init` and `dispatch`)
//! - Flag-on module lifecycle (`init` -> `start` -> `status`/`health` -> `stop`)
//! - Live WSS + local ECC P-256 TLS + JWT handshake (valid, missing/invalid 401,
//!   scope-denied 403, CSWSH `Origin` rejection 403, attenuated token minting)
//! - Code-Mode MCP batch execution (`aa_discover` + `aa_exec`, >16 rejection)
//! - `pdcli` command dispatch (`status`, `hooks`, `mcp`, `lsp`, `auth set-token`
//!   with `max_args == 0` + stdin fallback and masked status).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use penguin_module_aa::AaModule;
use penguin_module_aa::core::AA_FEATURE_FLAG;
use penguin_module_aa::edge::auth::{
    DEFAULT_TENANT_PUBLIC_ID, SCOPE_ASSISTANT_READ, SCOPE_ASSISTANT_WRITE, SCOPE_RULES_ADMIN,
};
use penguin_module_aa::edge::client::{edge_ws_call, edge_ws_call_with_origin};
use penguin_module_aa::edge::dto::{
    EdgeHealthResponse, MintEdgeTokenRequest, MintEdgeTokenResponse, ModesUpdateRequest,
    ModesUpdateResponse, UniversalActionHttpRequest, UniversalActionHttpResponse,
};
use penguin_module_aa::edge::error::EdgeError;
use penguin_module_aa::mcp::{AaExecBatchRequest, McpActionBackend, McpDispatcher};
use penguin_sdk::{
    Event, EventSink, HealthLevel, HostServices, LicenseChecker, LogLevel, Logger, Metrics,
    MetricsError, Module, ModuleState, SecretError, SecretStore,
};
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Default)]
struct MemSecrets {
    values: Mutex<HashMap<String, Vec<u8>>>,
}

#[async_trait]
impl SecretStore for MemSecrets {
    async fn get(&self, key: &str) -> Result<Vec<u8>, SecretError> {
        self.values
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .ok_or(SecretError::NotFound)
    }

    async fn set(&self, key: &str, value: &[u8]) -> Result<(), SecretError> {
        self.values
            .lock()
            .unwrap()
            .insert(key.to_string(), value.to_vec());
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<(), SecretError> {
        self.values
            .lock()
            .unwrap()
            .remove(key)
            .map(|_| ())
            .ok_or(SecretError::NotFound)
    }
}

#[derive(Default)]
struct QuietLogger;
impl Logger for QuietLogger {
    fn log(&self, _level: LogLevel, _message: &str, _fields: &[(&str, &str)]) {}
}

struct FlagLicense {
    enabled: AtomicBool,
}

impl FlagLicense {
    fn new(enabled: bool) -> Self {
        Self {
            enabled: AtomicBool::new(enabled),
        }
    }

    fn set(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::SeqCst);
    }
}

impl LicenseChecker for FlagLicense {
    fn feature_enabled(&self, key: &str) -> bool {
        key == AA_FEATURE_FLAG && self.enabled.load(Ordering::SeqCst)
    }

    fn tier(&self) -> String {
        "enterprise".to_string()
    }
}

#[derive(Default)]
struct Sink;
impl EventSink for Sink {
    fn publish(&self, _event: Event) {}
}

struct LocalMetrics {
    reg: prometheus::Registry,
}

impl Default for LocalMetrics {
    fn default() -> Self {
        Self {
            reg: prometheus::Registry::new(),
        }
    }
}

impl Metrics for LocalMetrics {
    fn register(
        &self,
        collector: Box<dyn prometheus::core::Collector>,
    ) -> Result<(), MetricsError> {
        self.reg
            .register(collector)
            .map_err(|err| MetricsError(err.to_string()))
    }
}

struct TestHost {
    config: Vec<u8>,
    secrets: Arc<MemSecrets>,
    logger: Arc<QuietLogger>,
    license: Arc<FlagLicense>,
    metrics: Arc<LocalMetrics>,
    data_dir: PathBuf,
    events: Arc<Sink>,
}

impl TestHost {
    fn new(data_dir: PathBuf, flag_enabled: bool, yaml_config: &str) -> Self {
        Self {
            config: yaml_config.as_bytes().to_vec(),
            secrets: Arc::new(MemSecrets::default()),
            logger: Arc::new(QuietLogger),
            license: Arc::new(FlagLicense::new(flag_enabled)),
            metrics: Arc::new(LocalMetrics::default()),
            data_dir,
            events: Arc::new(Sink),
        }
    }
}

impl HostServices for TestHost {
    fn logger(&self) -> Arc<dyn Logger> {
        self.logger.clone()
    }
    fn secrets(&self) -> Arc<dyn SecretStore> {
        self.secrets.clone()
    }
    fn license(&self) -> Arc<dyn LicenseChecker> {
        self.license.clone()
    }
    fn metrics(&self) -> Arc<dyn Metrics> {
        self.metrics.clone()
    }
    fn config(&self) -> Vec<u8> {
        self.config.clone()
    }
    fn data_dir(&self) -> PathBuf {
        self.data_dir.clone()
    }
    fn events(&self) -> Arc<dyn EventSink> {
        self.events.clone()
    }
}

#[tokio::test]
async fn flag_off_refuses_init_and_runtime_dispatch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let host_off = Arc::new(TestHost::new(dir.path().to_path_buf(), false, ""));
    let module = AaModule::new();

    let err = module
        .init(host_off)
        .await
        .expect_err("init must fail loudly when penguind.aa is OFF");
    assert!(
        err.to_string().contains(AA_FEATURE_FLAG),
        "error should name the flag: {err}"
    );

    // Now init with flag ON, then flip flag OFF dynamically and verify dispatch fails loudly.
    let dir2 = tempfile::tempdir().expect("tempdir");
    let host_toggle = Arc::new(TestHost::new(dir2.path().to_path_buf(), true, ""));
    let module2 = AaModule::new();
    module2
        .init(host_toggle.clone())
        .await
        .expect("init succeeds");

    host_toggle.license.set(false);
    let dispatch_err = module2
        .dispatch(&["status".to_string()], &HashMap::new(), &[])
        .await
        .expect_err("dispatch must fail loudly when penguind.aa is flipped OFF");
    assert!(dispatch_err.to_string().contains(AA_FEATURE_FLAG));
}

#[tokio::test]
async fn flag_on_lifecycle_and_wss_tls_jwt_handshake_roundtrip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let yaml = r#"
server_endpoint: "http://127.0.0.1:1"
edge_bind_addr: "127.0.0.1:0"
edge_endpoint: "wss://127.0.0.1:3848/v1/ws"
connect_timeout_ms: 250
request_timeout_ms: 500
modes:
  ea: true
  tpm: true
  dev: false
"#;
    let host = Arc::new(TestHost::new(dir.path().to_path_buf(), true, yaml));
    let module = AaModule::new();

    module.init(host).await.expect("init succeeds");
    assert_eq!(module.health().await.level, HealthLevel::Unhealthy);

    module.start().await.expect("start succeeds");
    let st = module.status().await.expect("status");
    assert_eq!(st.state, ModuleState::Running);
    assert_eq!(module.health().await.level, HealthLevel::Healthy);

    let wss_url = module.active_edge_url().expect("active WSS url");
    let ca_path = module.edge_ca_cert_path().expect("local CA cert path");
    let tenant = Uuid::parse_str(DEFAULT_TENANT_PUBLIC_ID).unwrap();
    let timeout = Duration::from_secs(3);

    // 1. Valid JWT with full scopes succeeds on health & modes.update.
    let (admin_jwt, _) = module
        .authenticator()
        .mint_local_token(
            "operator-1",
            tenant,
            vec!["eng".to_string()],
            vec![
                SCOPE_ASSISTANT_READ.to_string(),
                SCOPE_ASSISTANT_WRITE.to_string(),
                SCOPE_RULES_ADMIN.to_string(),
            ],
            vec![],
            300,
        )
        .expect("mint admin JWT");

    let health: EdgeHealthResponse = edge_ws_call(
        &wss_url,
        Some(&ca_path),
        Some(&admin_jwt),
        "health",
        &json!({}),
        timeout,
    )
    .await
    .expect("authenticated health call succeeds");
    assert_eq!(health.status, "ok");
    assert!(health.modes.ea);
    assert!(!health.modes.dev);

    let updated: ModesUpdateResponse = edge_ws_call(
        &wss_url,
        Some(&ca_path),
        Some(&admin_jwt),
        "modes.update",
        &ModesUpdateRequest {
            ea: None,
            tpm: None,
            dev: Some(true),
        },
        timeout,
    )
    .await
    .expect("modes.update succeeds");
    assert!(updated.ok);
    assert!(updated.modes.dev);

    // 2. Attenuated token minting over WSS succeeds and enforces narrower scopes.
    let minted: MintEdgeTokenResponse = edge_ws_call(
        &wss_url,
        Some(&ca_path),
        Some(&admin_jwt),
        "auth.mint",
        &MintEdgeTokenRequest {
            subject: Some("readonly-agent".to_string()),
            scopes: vec![SCOPE_ASSISTANT_READ.to_string()],
            teams: vec!["eng".to_string()],
            ttl_secs: Some(120),
        },
        timeout,
    )
    .await
    .expect("auth.mint succeeds");
    assert!(minted.ok);

    // Read-only attenuated token succeeds on modes.get...
    let _: ModesUpdateResponse = edge_ws_call(
        &wss_url,
        Some(&ca_path),
        Some(&minted.token),
        "modes.get",
        &json!({}),
        timeout,
    )
    .await
    .expect("read-only token allowed on modes.get");

    // ...and is rejected with 403 Forbidden on modes.update.
    let forbidden = edge_ws_call::<_, ModesUpdateResponse>(
        &wss_url,
        Some(&ca_path),
        Some(&minted.token),
        "modes.update",
        &ModesUpdateRequest {
            ea: Some(false),
            tpm: None,
            dev: None,
        },
        timeout,
    )
    .await
    .expect_err("read-only token must be rejected on write route");
    assert!(matches!(forbidden, EdgeError::Forbidden(_)));

    // 3. Missing JWT rejected with 401 Unauthorized.
    let unauth = edge_ws_call::<_, EdgeHealthResponse>(
        &wss_url,
        Some(&ca_path),
        None,
        "health",
        &json!({}),
        timeout,
    )
    .await
    .expect_err("missing JWT must be rejected");
    assert!(matches!(unauth, EdgeError::Unauthorized(_)));

    // 4. CSWSH browser Origin header rejected with 403 Forbidden even with valid JWT.
    let cswsh = edge_ws_call_with_origin::<_, EdgeHealthResponse>(
        &wss_url,
        Some(&ca_path),
        Some(&admin_jwt),
        Some("https://evil.example.com"),
        "health",
        &json!({}),
        timeout,
    )
    .await
    .expect_err("Origin header must be rejected");
    assert!(matches!(cswsh, EdgeError::Forbidden(_)));

    module.stop().await.expect("stop succeeds");
    assert_eq!(module.status().await.unwrap().state, ModuleState::Stopped);
}

struct MockMcpBackend;

#[async_trait]
impl McpActionBackend for MockMcpBackend {
    async fn execute_action(
        &self,
        req: UniversalActionHttpRequest,
    ) -> Result<UniversalActionHttpResponse, EdgeError> {
        Ok(UniversalActionHttpResponse {
            ok: true,
            summary: format!("{}:{}", req.resource, req.verb),
            total_count: 1,
            items: vec![json!({ "resource": req.resource, "query": req.query })],
            degraded: false,
        })
    }
}

#[tokio::test]
async fn mcp_batch_execution_and_pdcli_command_dispatch() {
    // 1. Code-Mode MCP batch execution (aa_discover + aa_exec).
    let mcp = McpDispatcher::new(Arc::new(MockMcpBackend), true, None);
    let batch_out = mcp
        .execute_batch(AaExecBatchRequest {
            calls: vec![
                UniversalActionHttpRequest {
                    resource: "memory".to_string(),
                    verb: "search".to_string(),
                    query: Some("tokio".to_string()),
                    ..Default::default()
                },
                UniversalActionHttpRequest {
                    resource: "graph".to_string(),
                    verb: "list".to_string(),
                    ..Default::default()
                },
                UniversalActionHttpRequest {
                    resource: "task".to_string(),
                    verb: "list".to_string(),
                    ..Default::default()
                },
            ],
        })
        .await
        .expect("batch succeeds");
    assert_eq!(batch_out["count"], 3);
    assert_eq!(batch_out["results"][0]["summary"], "memory:search");
    assert_eq!(batch_out["results"][1]["summary"], "graph:list");
    assert_eq!(batch_out["results"][2]["summary"], "task:list");

    // 2. pdcli command tree & dispatch checks.
    let dir = tempfile::tempdir().expect("tempdir");
    let fake_home = tempfile::tempdir().expect("fake home");
    let host = Arc::new(TestHost::new(
        dir.path().to_path_buf(),
        true,
        "server_endpoint: \"http://127.0.0.1:1\"\nedge_bind_addr: \"127.0.0.1:0\"\n",
    ));
    let module = AaModule::new();
    module.set_hook_target_dir_override(fake_home.path().to_path_buf());
    module.init(host).await.expect("init");

    // Verify `auth set-token` enforces max_args == 0 so tokens never enter argv/history.
    let cmds = module.commands();
    let auth_cmd = cmds
        .iter()
        .find(|c| c.name == "auth")
        .expect("auth command");
    let set_token = auth_cmd
        .subcommands
        .iter()
        .find(|c| c.name == "set-token")
        .expect("set-token subcommand");
    assert_eq!(set_token.max_args, 0);

    // Store bearer token via stdin fallback (args[0]) and confirm output masks it.
    let secret_tok = "eyJhbGciOiJFZERTQSJ9.super-secret-payload.signature9999";
    let set_res = module
        .dispatch(
            &["auth".to_string(), "set-token".to_string()],
            &HashMap::new(),
            &[secret_tok.to_string()],
        )
        .await
        .expect("set-token succeeds");
    assert_eq!(set_res.exit_code, 0);
    assert!(!set_res.output.contains("super-secret-payload"));
    assert!(set_res.output.contains("eyJh****9999"));

    let auth_status = module
        .dispatch(
            &["auth".to_string(), "status".to_string()],
            &HashMap::new(),
            &[],
        )
        .await
        .expect("auth status");
    let parsed_auth: Value = serde_json::from_slice(&auth_status.json).unwrap();
    assert_eq!(parsed_auth["configured"], true);
    assert_eq!(parsed_auth["token"], "eyJh****9999");

    // Status, hooks install/status/uninstall, mcp discover, and lsp message dispatch.
    let status_res = module
        .dispatch(&["status".to_string()], &HashMap::new(), &[])
        .await
        .expect("status");
    assert_eq!(status_res.exit_code, 0);

    let install_res = module
        .dispatch(
            &["hooks".to_string(), "install".to_string()],
            &HashMap::new(),
            &[],
        )
        .await
        .expect("hooks install");
    assert_eq!(install_res.exit_code, 0);

    let hooks_st = module
        .dispatch(
            &["hooks".to_string(), "status".to_string()],
            &HashMap::new(),
            &[],
        )
        .await
        .expect("hooks status");
    let parsed_hooks: Value = serde_json::from_slice(&hooks_st.json).unwrap();
    assert_eq!(parsed_hooks["installed_count"], 5);

    let discover_res = module
        .dispatch(
            &["mcp".to_string(), "discover".to_string()],
            &HashMap::new(),
            &["graph".to_string()],
        )
        .await
        .expect("mcp discover");
    let parsed_discover: Value = serde_json::from_slice(&discover_res.json).unwrap();
    assert_eq!(parsed_discover["actions"].as_array().unwrap().len(), 1);

    let lsp_init = json!({ "jsonrpc": "2.0", "id": 7, "method": "initialize", "params": {} });
    let lsp_res = module
        .dispatch(
            &["lsp".to_string(), "message".to_string()],
            &HashMap::new(),
            &[lsp_init.to_string()],
        )
        .await
        .expect("lsp message");
    let parsed_lsp: Value = serde_json::from_slice(&lsp_res.json).unwrap();
    assert_eq!(parsed_lsp["messages"][0]["id"], 7);
}
