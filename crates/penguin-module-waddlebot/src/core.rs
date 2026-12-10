//! Target-neutral waddlebot command logic: compiles for native AND
//! `wasm32-unknown-unknown`, and reaches the outside world only through a
//! [`ToolCaller`] (host tool ids declared in `tool_definitions.json`).
//!
//! Waddlebot commands talk to the hub with a Community Access Token that
//! lives in the daemon's secret store, and a guest must never see it. A
//! command is wasm-capable only when the host's credential-attaching
//! `http_request` tool covers it: the guest names the declared credential ref
//! [`HUB_CREDENTIAL`] plus a relative path and the host attaches the bearer
//! token itself. Today that is `status`; every other known command is
//! refused with [`CoreError::Unsupported`] (fail loud, never a stub) and
//! anything else is rejected as unknown. The native `Module` shares this
//! file's pure argument helpers.

use std::collections::HashMap;

use penguin_wasm_guest::{AbiError, ToolCaller};
use serde::Deserialize;
use serde_json::{Value, json};

/// Command ids (dotted path) that run through host tools, i.e. on wasm.
/// Must match `wasm: true` in `tool_definitions.json` (drift-tested).
pub const WASM_COMMANDS: &[&str] = &["status"];

/// The credential ref the host declares for the hub (base URL from config key
/// `hub.base_url`, Community Access Token from the secret store).
pub const HUB_CREDENTIAL: &str = "hub";

/// Command ids that only exist natively: each needs a hub call the
/// `http_request` flow has not been wired for yet.
pub const NATIVE_ONLY_COMMANDS: &[&str] = &[
    "community.list",
    "community.use",
    "music.settings",
    "music.provider.list",
    "music.provider.disconnect",
    "music.station.list",
    "music.station.add",
    "music.station.remove",
    "browser-sources.list",
    "browser-sources.regenerate",
    "token.list",
    "token.scopes",
    "token.create",
    "token.revoke",
    "token.rotate",
    "announce.list",
    "announce.show",
    "announce.create",
    "announce.publish",
    "workflow.list",
    "workflow.show",
    "workflow.create",
    "workflow.update",
    "workflow.delete",
    "loyalty.config",
    "loyalty.adjust",
];

/// Why a core command failed.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// The request body was not valid for this command.
    #[error("invalid arguments: {0}")]
    InvalidArgs(String),
    /// A known command that needs a native-only capability (no host tool id).
    #[error("command '{0}' is native-only and unavailable in the wasm guest")]
    Unsupported(String),
    /// Not a waddlebot command at all.
    #[error("unknown command '{0}'")]
    UnknownCommand(String),
    /// A host tool the command needs failed or refused (flag off, denied, ...).
    #[error("host tool failed: {0:?}")]
    Tool(AbiError),
}

impl CoreError {
    /// Maps the error to the ABI code a wasm guest exits with.
    pub fn abi_error(&self) -> AbiError {
        match self {
            Self::InvalidArgs(_) => AbiError::InvalidArgs,
            Self::Unsupported(_) => AbiError::NotImplemented,
            Self::UnknownCommand(_) => AbiError::UnknownTool,
            Self::Tool(e) => *e,
        }
    }
}

/// A parsed request body: positional args plus `--flag value` pairs.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Request {
    /// Positional arguments.
    pub args: Vec<String>,
    /// Flag values by long name.
    pub flags: HashMap<String, String>,
}

impl Request {
    /// Parses the JSON request body; an empty body is an empty request.
    pub fn parse(raw: &[u8]) -> Result<Self, CoreError> {
        if raw.is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_slice(raw).map_err(|e| CoreError::InvalidArgs(e.to_string()))
    }
}

/// Parses a wasm invocation `{"command": str, "args": <json>}` into the
/// command id and the raw JSON request body for [`dispatch`] (`args` absent
/// means an empty request). Anything else is `InvalidArgs` — never a default.
pub fn parse_invocation(raw: &[u8]) -> Result<(String, Vec<u8>), CoreError> {
    let doc: Value = serde_json::from_slice(raw)
        .map_err(|e| CoreError::InvalidArgs(format!("invocation: {e}")))?;
    let command = doc["command"]
        .as_str()
        .filter(|c| !c.is_empty())
        .ok_or_else(|| CoreError::InvalidArgs("invocation: missing \"command\"".into()))?
        .to_string();
    let args = match doc.get("args") {
        None | Some(Value::Null) => b"{}".to_vec(),
        Some(v) => serde_json::to_vec(v).map_err(|e| CoreError::InvalidArgs(e.to_string()))?,
    };
    Ok((command, args))
}

/// Runs waddlebot command `cmd` (dotted id, e.g. `status`) with a JSON
/// request body. Generic over [`ToolCaller`] so it runs under the wasm host
/// and in native unit tests. Returns the serialized `{output, exit_code}`.
pub fn dispatch<T: ToolCaller>(tools: &T, cmd: &str, args: &[u8]) -> Result<Vec<u8>, CoreError> {
    let req = Request::parse(args)?;
    if cmd == "status" {
        return status(tools, &req);
    }
    if NATIVE_ONLY_COMMANDS.contains(&cmd) {
        tracing::warn!(command = cmd, "native-only command refused in wasm guest");
        return Err(CoreError::Unsupported(cmd.to_string()));
    }
    Err(CoreError::UnknownCommand(cmd.to_string()))
}

/// Reads one value from the module config through the `config_read` tool.
fn config_value<T: ToolCaller>(tools: &T, path: &str) -> Result<Value, AbiError> {
    let raw = tools.call(
        "config_read",
        json!({ "path": path }).to_string().as_bytes(),
    )?;
    let doc: Value = serde_json::from_slice(&raw).map_err(|_| AbiError::Failed)?;
    Ok(doc["value"].clone())
}

/// `waddlebot status`: the configured hub and community plus an auth probe
/// (`GET /communities/my` with the host-attached Community Access Token).
/// 2xx = `ok`, 401/403 = `unauthorized`, any other status or a failed/timed-out
/// request = `unreachable`; a refused or invalid call (flag off, denied) is an
/// error, never a guessed state.
fn status<T: ToolCaller>(tools: &T, req: &Request) -> Result<Vec<u8>, CoreError> {
    let hub = config_value(tools, "hub.base_url").map_err(CoreError::Tool)?;
    let hub = hub.as_str().unwrap_or_default().to_string();
    // `community_id` defaults to 0 in the config schema; absent = default.
    let community = config_value(tools, "community_id")
        .ok()
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let probe = json!({
        "credential_ref": HUB_CREDENTIAL,
        "method": "GET",
        "path": "/communities/my",
    });
    let auth = match tools.call("http_request", probe.to_string().as_bytes()) {
        Ok(raw) => {
            let doc: Value =
                serde_json::from_slice(&raw).map_err(|_| CoreError::Tool(AbiError::Failed))?;
            match doc["status"].as_u64() {
                Some(200..=299) => "ok",
                Some(401 | 403) => "unauthorized",
                _ => "unreachable",
            }
        }
        Err(AbiError::Failed | AbiError::Timeout) => "unreachable",
        Err(other) => return Err(CoreError::Tool(other)),
    };
    let output = if json_requested(&req.flags) {
        pretty(&json!({"auth": auth, "community": community.to_string(), "hub": hub}))
    } else {
        format!("  auth: {auth}\n  community: {community}\n  hub: {hub}\n")
    };
    serde_json::to_vec(&json!({"output": output, "exit_code": 0}))
        .map_err(|_| CoreError::Tool(AbiError::Failed))
}

/// Whether `--json` was requested (the flag arrives as the string `"true"`).
pub fn json_requested(flags: &HashMap<String, String>) -> bool {
    flags.get("json").map(String::as_str) == Some("true")
}

/// Pretty-prints an opaque hub `Value` — used by every `workflow`/`loyalty`
/// handler, where there is no fixed schema to summarise.
pub fn pretty(value: &Value) -> String {
    // A `Value` always serialises; if that ever breaks, say so in the output
    // rather than returning an empty string that looks like a valid result.
    serde_json::to_string_pretty(value)
        .unwrap_or_else(|err| format!("<failed to render hub response: {err}>"))
}

/// Splits a comma-separated flag into trimmed, non-empty items.
pub fn csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// Parses a numeric id argument; `None` when it is not an `i64`.
pub fn parse_id(raw: &str) -> Option<i64> {
    raw.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `ToolCaller` that fails the test if any tool is called.
    struct NoCalls;

    impl ToolCaller for NoCalls {
        /// Always panics: refused commands must not reach the host.
        fn call(&self, tool: &str, _req: &[u8]) -> Result<Vec<u8>, AbiError> {
            panic!("unexpected host tool call: {tool}");
        }
    }

    /// Invocation parsing accepts command+args and rejects everything else.
    #[test]
    fn invocation_parsing() {
        let (c, a) =
            parse_invocation(br#"{"command":"status","args":{"args":["x"]}}"#).expect("ok");
        assert_eq!(c, "status");
        assert_eq!(a, br#"{"args":["x"]}"#);
        assert_eq!(
            parse_invocation(br#"{"command":"status"}"#).expect("ok").1,
            b"{}"
        );
        for bad in [
            &b""[..],
            b"[]",
            b"{}",
            br#"{"command":""}"#,
            br#"{"command":3}"#,
        ] {
            assert!(matches!(
                parse_invocation(bad),
                Err(CoreError::InvalidArgs(_))
            ));
        }
    }

    /// Every native-only command fails loudly with `Unsupported`, with no
    /// host call, never a stub result.
    #[test]
    fn native_only_commands_are_unsupported() {
        for id in NATIVE_ONLY_COMMANDS {
            let err = dispatch(&NoCalls, id, b"").expect_err("unsupported");
            assert!(matches!(err, CoreError::Unsupported(_)), "{id}");
            assert_eq!(err.abi_error(), AbiError::NotImplemented);
        }
    }

    /// A scripted host: answers `config_read` and `http_request` from fixed values.
    struct Scripted {
        http: Result<&'static str, AbiError>,
        calls: std::cell::RefCell<Vec<(String, String)>>,
    }

    impl ToolCaller for Scripted {
        /// Records the call and replies from the script.
        fn call(&self, tool: &str, req: &[u8]) -> Result<Vec<u8>, AbiError> {
            self.calls
                .borrow_mut()
                .push((tool.to_string(), String::from_utf8_lossy(req).to_string()));
            match tool {
                "config_read" => {
                    let path = serde_json::from_slice::<Value>(req).expect("json")["path"]
                        .as_str()
                        .expect("path")
                        .to_string();
                    match path.as_str() {
                        "hub.base_url" => Ok(
                            br#"{"path":"hub.base_url","value":"https://hub.example/api"}"#
                                .to_vec(),
                        ),
                        "community_id" => Ok(br#"{"path":"community_id","value":42}"#.to_vec()),
                        _ => Err(AbiError::Failed),
                    }
                }
                "http_request" => self.http.map(|b| b.as_bytes().to_vec()),
                other => panic!("unexpected tool {other}"),
            }
        }
    }

    /// The dispatch result plus the `(tool, request)` calls it made.
    type StatusRun = (Result<Vec<u8>, CoreError>, Vec<(String, String)>);

    fn run_status(http: Result<&'static str, AbiError>, args: &[u8]) -> StatusRun {
        let host = Scripted {
            http,
            calls: Default::default(),
        };
        let out = dispatch(&host, "status", args);
        (out, host.calls.into_inner())
    }

    /// `status` maps probe outcomes to auth states, names the hub credential
    /// ref (never a URL or token), and honours `--json`.
    #[test]
    fn status_reports_auth_states_through_http_request() {
        for (http, want) in [
            (
                Ok(r#"{"status":200,"headers_allowlisted":{},"body":"{}"}"#),
                "ok",
            ),
            (
                Ok(r#"{"status":401,"headers_allowlisted":{},"body":""}"#),
                "unauthorized",
            ),
            (
                Ok(r#"{"status":503,"headers_allowlisted":{},"body":""}"#),
                "unreachable",
            ),
            (Err(AbiError::Failed), "unreachable"),
            (Err(AbiError::Timeout), "unreachable"),
        ] {
            let (out, calls) = run_status(http, b"{}");
            let out: Value = serde_json::from_slice(&out.expect("ok")).expect("json");
            let text = out["output"].as_str().expect("output");
            assert!(text.contains(&format!("auth: {want}")), "{want}: {text}");
            assert!(
                text.contains("community: 42") && text.contains("hub: https://hub.example/api")
            );
            let http_call = calls.iter().find(|c| c.0 == "http_request").expect("probe");
            let args: Value = serde_json::from_str(&http_call.1).expect("json");
            assert_eq!(args["credential_ref"], HUB_CREDENTIAL);
            assert_eq!(args["path"], "/communities/my");
            assert!(args.get("url").is_none() && args.get("headers").is_none());
        }
        let (out, _) = run_status(Ok(r#"{"status":200}"#), br#"{"flags":{"json":"true"}}"#);
        let out: Value = serde_json::from_slice(&out.expect("ok")).expect("json");
        let doc: Value =
            serde_json::from_str(out["output"].as_str().expect("o")).expect("json out");
        assert_eq!(doc["auth"], "ok");
    }

    /// A refused probe (flag off, denied) is an error, never a guessed state.
    #[test]
    fn status_propagates_refusals() {
        for e in [
            AbiError::NotImplemented,
            AbiError::Forbidden,
            AbiError::InvalidArgs,
        ] {
            let (out, _) = run_status(Err(e), b"{}");
            assert_eq!(out.expect_err("refused").abi_error(), e);
        }
    }

    /// Unknown commands and malformed bodies map to their own ABI codes.
    #[test]
    fn unknown_and_bad_requests() {
        let err = dispatch(&NoCalls, "bogus", b"").expect_err("unknown");
        assert!(matches!(err, CoreError::UnknownCommand(_)));
        assert_eq!(err.abi_error(), AbiError::UnknownTool);
        let err = dispatch(&NoCalls, "status", b"[1]").expect_err("bad body");
        assert_eq!(err.abi_error(), AbiError::InvalidArgs);
    }

    /// The tables are disjoint and ids are unique.
    #[test]
    fn tables_are_disjoint_and_unique() {
        for id in WASM_COMMANDS {
            assert!(!NATIVE_ONLY_COMMANDS.contains(id));
        }
        let mut seen = std::collections::BTreeSet::new();
        for id in NATIVE_ONLY_COMMANDS {
            assert!(seen.insert(*id), "duplicate {id}");
        }
    }

    /// The shared pure helpers behave as the native handlers rely on.
    #[test]
    fn helpers() {
        assert_eq!(csv(" a, b ,,c"), ["a", "b", "c"]);
        assert_eq!(parse_id("42"), Some(42));
        assert_eq!(parse_id("x"), None);
        let mut f = HashMap::new();
        assert!(!json_requested(&f));
        f.insert("json".to_string(), "true".to_string());
        assert!(json_requested(&f));
        assert_eq!(pretty(&serde_json::json!({"a": 1})), "{\n  \"a\": 1\n}");
    }
}
