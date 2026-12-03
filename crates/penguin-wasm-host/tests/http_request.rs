//! `http_request` against a real loopback socket: credential refs, URL
//! escapes, secret echo, redirects, the flag, egress and size limits.

mod support;

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use penguin_sdk::tools::ToolError;
use penguin_sdk::{LicenseChecker, SecretError, SecretStore};
use penguin_wasm_host::distribution::{NetworkPolicy, Resolver};
use penguin_wasm_host::runtime::abi;
use penguin_wasm_host::tools::{
    CredentialSpec, HTTP_REQUEST_FLAG, HttpRequestExecutor, HttpRequestSetup,
};
use penguin_wasm_host::{ModuleLimits, ToolRegistry, WASM_MODULES_FLAG, WasmRuntime};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SECRET: &str = "wdl_c_SUPERSECRET_token_123";

/// What the mock upstream saw for one request.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: String,
}

/// A loopback HTTP server answering by path; records every request.
struct Mock {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Mock {
    /// Starts the server; `evil_port` is where `/redir` points.
    async fn start(evil_port: u16) -> Mock {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let log = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let log = log.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let (head_end, len) = loop {
                        let n = sock.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&buf).to_string();
                        if let Some(i) = text.find("\r\n\r\n") {
                            let cl = text[..i]
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                                })
                                .unwrap_or(0);
                            if buf.len() >= i + 4 + cl {
                                break (i, cl);
                            }
                        }
                    };
                    let text = String::from_utf8_lossy(&buf).to_string();
                    let mut lines = text[..head_end].lines();
                    let mut first = lines.next().unwrap_or("").split_whitespace();
                    let (method, target) = (
                        first.next().unwrap_or("").to_string(),
                        first.next().unwrap_or("").to_string(),
                    );
                    let headers: HashMap<String, String> = lines
                        .filter_map(|l| l.split_once(':'))
                        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
                        .collect();
                    let body = text[head_end + 4..head_end + 4 + len].to_string();
                    let auth = headers.get("authorization").cloned().unwrap_or_default();
                    log.lock().expect("lock").push(Seen {
                        method,
                        target: target.clone(),
                        headers,
                        body,
                    });
                    let path = target.split('?').next().unwrap_or("");
                    let (status, extra, payload) = match path {
                        "/api/ok" => (
                            "200 OK",
                            "content-type: application/json\r\nset-cookie: sid=abc\r\nx-internal: nope\r\n".to_string(),
                            r#"{"ok":true}"#.to_string(),
                        ),
                        "/api/echo" => (
                            "200 OK",
                            format!("content-type: text/plain\r\nx-echo: {auth}\r\n"),
                            format!("you sent {auth}"),
                        ),
                        "/api/echo-header" => (
                            "200 OK",
                            format!("content-type: text/plain\r\netag: {}\r\n", auth.trim_start_matches("Bearer ")),
                            "hello".to_string(),
                        ),
                        "/api/redir" => (
                            "302 Found",
                            format!("location: http://127.0.0.1:{evil_port}/stolen\r\n"),
                            String::new(),
                        ),
                        "/api/big" => ("200 OK", String::new(), "x".repeat(200_000)),
                        _ => ("404 Not Found", String::new(), "nope".to_string()),
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\n{extra}content-length: {}\r\nconnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(payload.as_bytes()).await;
                });
            }
        });
        Mock { port, seen }
    }

    fn count(&self) -> usize {
        self.seen.lock().expect("lock").len()
    }
}

/// Secret store counting every `get` (to prove "no lookup performed").
struct CountingSecrets {
    value: Option<&'static str>,
    gets: AtomicUsize,
}

#[async_trait]
impl SecretStore for CountingSecrets {
    async fn get(&self, _k: &str) -> Result<Vec<u8>, SecretError> {
        self.gets.fetch_add(1, Ordering::SeqCst);
        self.value
            .map(|v| v.as_bytes().to_vec())
            .ok_or(SecretError::NotFound)
    }
    async fn set(&self, _k: &str, _v: &[u8]) -> Result<(), SecretError> {
        Ok(())
    }
    async fn delete(&self, _k: &str) -> Result<(), SecretError> {
        Ok(())
    }
}

struct Flagset(HashSet<String>);
impl LicenseChecker for Flagset {
    fn feature_enabled(&self, key: &str) -> bool {
        self.0.contains(key)
    }
    fn tier(&self) -> String {
        "free".into()
    }
}

fn flags(on: bool) -> Arc<Flagset> {
    let mut set: HashSet<String> = [WASM_MODULES_FLAG.to_string()].into();
    if on {
        set.insert(HTTP_REQUEST_FLAG.to_string());
    }
    Arc::new(Flagset(set))
}

struct Fixed(IpAddr);
#[async_trait]
impl Resolver for Fixed {
    async fn resolve(&self, _h: &str) -> std::io::Result<Vec<IpAddr>> {
        Ok(vec![self.0])
    }
}

struct Harness {
    mock: Mock,
    evil: Mock,
    secrets: Arc<CountingSecrets>,
    registry: Arc<ToolRegistry>,
}

async fn harness_with(flag_on: bool, loopback: bool, secret: Option<&'static str>) -> Harness {
    let evil = Mock::start(0).await;
    let mock = Mock::start(evil.port).await;
    let secrets = Arc::new(CountingSecrets {
        value: secret,
        gets: AtomicUsize::new(0),
    });
    let config = format!("hub:\n  base_url: http://127.0.0.1:{}/api/\n", mock.port);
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
        secrets: secrets.clone(),
        license: flags(flag_on),
        policy: NetworkPolicy::default().with_loopback(loopback),
        allow_insecure_loopback: true,
    };
    let mut reg = ToolRegistry::from_embedded().expect("defs");
    reg.register(Arc::new(HttpRequestExecutor::new(setup).expect("executor")))
        .expect("register");
    Harness {
        mock,
        evil,
        secrets,
        registry: Arc::new(reg),
    }
}

async fn harness() -> Harness {
    harness_with(true, true, Some(SECRET)).await
}

fn allow() -> HashSet<String> {
    ["http_request".to_string()].into()
}

async fn call(h: &Harness, args: Value) -> Result<Value, ToolError> {
    h.registry
        .call_scoped("http_request", args, Some(&allow()))
        .await
}

fn get(path: &str) -> Value {
    json!({"credential_ref": "hub", "method": "GET", "path": path})
}

/// Happy path: upstream saw the bearer token, the guest got status + body +
/// allowlisted headers only.
#[tokio::test]
async fn attaches_bearer_and_returns_status_headers_body() {
    let h = harness().await;
    let out = call(
        &h,
        json!({"credential_ref":"hub","method":"POST","path":"/ok",
               "query":{"a":"x y","n":3},"body":{"k":"v"}}),
    )
    .await
    .expect("ok");
    assert_eq!(out["status"], 200);
    assert_eq!(out["body"], r#"{"ok":true}"#);
    assert_eq!(
        out["headers_allowlisted"]["content-type"],
        "application/json"
    );
    let hdrs = out["headers_allowlisted"].as_object().expect("obj");
    assert!(!hdrs.contains_key("set-cookie") && !hdrs.contains_key("x-internal"));
    let seen = h.mock.seen.lock().expect("lock");
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[0].target, "/api/ok?a=x+y&n=3");
    assert_eq!(seen[0].headers["authorization"], format!("Bearer {SECRET}"));
    assert_eq!(seen[0].body, r#"{"k":"v"}"#);
    assert!(!out.to_string().contains(SECRET));
}

/// Review focus 1: an undeclared credential ref is forbidden and the secret
/// store is never consulted; no request leaves.
#[tokio::test]
async fn undeclared_credential_ref_is_forbidden_without_secret_lookup() {
    let h = harness().await;
    let err = call(
        &h,
        json!({"credential_ref":"other","method":"GET","path":"/ok"}),
    )
    .await
    .expect_err("denied");
    assert!(matches!(err, ToolError::Forbidden(_)), "{err:?}");
    assert_eq!(abi::code_for(&err), abi::E_FORBIDDEN);
    assert_eq!(h.secrets.gets.load(Ordering::SeqCst), 0, "no secret lookup");
    assert_eq!(h.mock.count(), 0);
}

/// Review focus 2: every URL-escape attempt is rejected before the secret
/// store or the network is touched.
#[tokio::test]
async fn path_and_url_escapes_are_rejected_before_any_io() {
    let h = harness().await;
    let evil_url = format!("http://127.0.0.1:{}/x", h.evil.port);
    for path in [
        "ok",
        "//evil.example/ok",
        "/ok/../../admin",
        "/%2e%2e/admin",
        "/ok@evil.example",
        "http://evil.example/ok",
        "/ok\\..\\x",
        "/ok?x=1",
        "/a//b",
        evil_url.as_str(),
    ] {
        let err = call(&h, get(path)).await.expect_err(path);
        assert!(matches!(err, ToolError::Failed { .. }), "{path}: {err:?}");
    }
    // A guest-supplied `url` / `headers` / `jwt_token` is not part of the schema.
    for extra in ["url", "headers", "jwt_token", "authorization"] {
        let mut args = get("/ok");
        args[extra] = json!("x");
        let err = call(&h, args).await.expect_err(extra);
        assert!(
            matches!(err, ToolError::InvalidArgs { .. }),
            "{extra}: {err:?}"
        );
    }
    assert_eq!(h.secrets.gets.load(Ordering::SeqCst), 0, "no secret lookup");
    assert_eq!(h.mock.count(), 0);
    assert_eq!(h.evil.count(), 0);
}

/// Review focus 3: the host never echoes the credential. An upstream that
/// reflects it (body or an allowlisted header) is withheld; the call log and
/// every success result carry no secret.
#[tokio::test]
async fn echoed_credentials_never_reach_the_guest_or_the_call_log() {
    let h = harness().await;
    for path in ["/echo", "/echo-header"] {
        let err = call(&h, get(path)).await.expect_err(path);
        assert!(matches!(err, ToolError::Failed { .. }), "{path}: {err:?}");
        assert!(!err.to_string().contains(SECRET), "{path}: {err}");
    }
    // Through a real wasm run: exit code is the typed error, log is secret-free.
    let wasm = support::caller_wasm(
        "http_request",
        r#"{"credential_ref":"hub","method":"GET","path":"/echo"}"#,
        4096,
    );
    let limits = ModuleLimits::default().allowing(["http_request"]);
    let rt = WasmRuntime::new(h.registry.clone(), flags(true)).expect("runtime");
    let out = rt.run(&wasm, limits).await.expect("run");
    assert_eq!(out.exit_code, abi::E_FAILED);
    assert!(!format!("{:?}", out.calls).contains(SECRET));
    // Success results are secret-free too (host never adds the header back).
    let ok = call(&h, get("/ok")).await.expect("ok");
    assert!(!ok.to_string().contains(SECRET));
}

/// Review focus 4: a redirect to another host is not followed.
#[tokio::test]
async fn redirects_are_not_followed() {
    let h = harness().await;
    let out = call(&h, get("/redir")).await.expect("302 surfaced");
    assert_eq!(out["status"], 302);
    assert!(
        !out["headers_allowlisted"]
            .as_object()
            .expect("obj")
            .contains_key("location")
    );
    assert_eq!(h.mock.count(), 1);
    assert_eq!(h.evil.count(), 0, "redirect target never contacted");
}

/// Review focus 5: flag off refuses before any lookup or I/O and the guest
/// sees E_NOT_IMPLEMENTED (unseen flag = off).
#[tokio::test]
async fn flag_off_refuses_loudly_with_not_implemented() {
    let h = harness_with(false, true, Some(SECRET)).await;
    let err = call(&h, get("/ok")).await.expect_err("off");
    assert!(matches!(err, ToolError::NotImplemented(_)), "{err:?}");
    assert_eq!(h.secrets.gets.load(Ordering::SeqCst), 0);
    assert_eq!(h.mock.count(), 0);
    let wasm = support::caller_wasm(
        "http_request",
        r#"{"credential_ref":"hub","method":"GET","path":"/ok"}"#,
        4096,
    );
    let limits = ModuleLimits::default().allowing(["http_request"]);
    let rt = WasmRuntime::new(h.registry.clone(), flags(false)).expect("runtime");
    let out = rt.run(&wasm, limits).await.expect("run");
    assert_eq!(out.exit_code, abi::E_NOT_IMPLEMENTED);
}

/// Egress: loopback is denied unless the policy opts in; an allowlisted name
/// that resolves to private space is denied (rebinding); neither sends a byte.
#[tokio::test]
async fn egress_policy_is_enforced_before_the_secret_or_network() {
    let h = harness_with(true, false, Some(SECRET)).await;
    let err = call(&h, get("/ok")).await.expect_err("loopback denied");
    assert!(matches!(err, ToolError::Forbidden(_)), "{err:?}");
    assert_eq!(h.secrets.gets.load(Ordering::SeqCst), 0);
    assert_eq!(h.mock.count(), 0);

    // Allowlisted FQDN resolving to a private address.
    let secrets = Arc::new(CountingSecrets {
        value: Some(SECRET),
        gets: AtomicUsize::new(0),
    });
    let setup = HttpRequestSetup {
        credentials: [(
            "hub".into(),
            CredentialSpec {
                base_url_config_key: "u".into(),
                secret_key: "cat".into(),
            },
        )]
        .into(),
        config_yaml: b"u: https://hub.example/api\n".to_vec(),
        secrets: secrets.clone(),
        license: flags(true),
        policy: NetworkPolicy::new(vec!["hub.example".into()], vec![]).expect("policy"),
        allow_insecure_loopback: false,
    };
    let ex = HttpRequestExecutor::new(setup)
        .expect("ex")
        .with_resolver(Arc::new(Fixed("10.0.0.5".parse().expect("ip"))))
        .expect("resolver");
    let mut reg = ToolRegistry::from_embedded().expect("defs");
    reg.register(Arc::new(ex)).expect("register");
    let err = reg
        .call("http_request", get("/x"))
        .await
        .expect_err("rebinding denied");
    assert!(matches!(err, ToolError::Forbidden(_)), "{err:?}");
    assert!(
        !err.to_string().contains("10.0.0.5"),
        "resolved IP leaked: {err}"
    );
    assert_eq!(secrets.gets.load(Ordering::SeqCst), 0);
}

/// Oversized responses and a missing secret fail loudly.
#[tokio::test]
async fn oversize_response_and_missing_secret_fail_loudly() {
    let h = harness().await;
    let err = call(&h, get("/big")).await.expect_err("too big");
    assert!(err.to_string().contains("too large"), "{err}");

    let h = harness_with(true, true, None).await;
    let err = call(&h, get("/ok")).await.expect_err("no secret");
    assert!(matches!(err, ToolError::Failed { .. }), "{err:?}");
    assert_eq!(h.mock.count(), 0, "no request without a credential");
}

/// Plain http (even on loopback) is refused unless the dev-only switch is set.
#[tokio::test]
async fn insecure_loopback_base_url_needs_the_explicit_dev_switch() {
    let mock = Mock::start(0).await;
    let setup = HttpRequestSetup {
        credentials: [(
            "hub".into(),
            CredentialSpec {
                base_url_config_key: "u".into(),
                secret_key: "cat".into(),
            },
        )]
        .into(),
        config_yaml: format!("u: http://127.0.0.1:{}/api\n", mock.port).into_bytes(),
        secrets: Arc::new(CountingSecrets {
            value: Some(SECRET),
            gets: AtomicUsize::new(0),
        }),
        license: flags(true),
        policy: NetworkPolicy::default().with_loopback(true),
        allow_insecure_loopback: false,
    };
    let mut reg = ToolRegistry::from_embedded().expect("defs");
    reg.register(Arc::new(HttpRequestExecutor::new(setup).expect("ex")))
        .expect("register");
    let err = reg
        .call("http_request", get("/ok"))
        .await
        .expect_err("http refused");
    assert!(err.to_string().contains("scheme"), "{err}");
    assert_eq!(mock.count(), 0);
}
