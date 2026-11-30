//! Target-neutral tobogganing command logic: compiles for native AND
//! `wasm32-unknown-unknown`, and reaches the outside world only through a
//! [`ToolCaller`] (host tool ids declared in `tool_definitions.json`).
//!
//! The tunnel (manager token, WireGuard interface, reconnect loops) is
//! in-process native state, so `connect`, `disconnect` and `rotate` are
//! native-only and fail loudly with [`CoreError::Unsupported`] in the guest.
//! `status` is the one wasm command: a stateless, config-derived view that
//! says so explicitly (`tunnel: unknown`) rather than guessing a tunnel state.

use std::collections::{BTreeMap, HashMap};

use penguin_wasm_guest::{AbiError, ToolCaller};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Command ids (dotted path) that run through host tools, i.e. on wasm.
/// Must match `wasm: true` in `tool_definitions.json` (drift-tested).
pub const WASM_COMMANDS: &[&str] = &["status"];

/// Command ids that only exist natively (live tunnel + token state).
pub const NATIVE_ONLY_COMMANDS: &[&str] = &["connect", "disconnect", "rotate"];

/// Why a core command failed.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// The request body was not valid for this command.
    #[error("invalid arguments: {0}")]
    InvalidArgs(String),
    /// A known command that needs a native-only capability (no host tool id).
    #[error("command '{0}' is native-only and unavailable in the wasm guest")]
    Unsupported(String),
    /// Not a tobogganing command at all.
    #[error("unknown command '{0}'")]
    UnknownCommand(String),
    /// A host tool call failed.
    #[error("host tool '{tool}' failed: {source}")]
    Tool {
        /// The tool id that failed.
        tool: &'static str,
        /// The ABI failure.
        source: AbiError,
    },
    /// The host returned a result the command could not interpret.
    #[error("bad host result from '{tool}': {reason}")]
    BadResult {
        /// The tool id whose result was malformed.
        tool: &'static str,
        /// What was wrong.
        reason: String,
    },
}

impl CoreError {
    /// Maps the error to the ABI code a wasm guest exits with.
    pub fn abi_error(&self) -> AbiError {
        match self {
            Self::InvalidArgs(_) => AbiError::InvalidArgs,
            Self::Unsupported(_) => AbiError::NotImplemented,
            Self::UnknownCommand(_) => AbiError::UnknownTool,
            Self::Tool { source, .. } => *source,
            Self::BadResult { .. } => AbiError::Failed,
        }
    }
}

/// The serialized form of a command's result, identical on both targets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandOutput {
    /// Human-readable text.
    pub output: String,
    /// Machine-readable payload (`null` when none).
    pub json: Value,
    /// Process-style exit code (0 = success).
    pub exit_code: i32,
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

    /// Whether the boolean flag `name` was passed as `true`.
    pub fn flag_true(&self, name: &str) -> bool {
        self.flags.get(name).map(String::as_str) == Some("true")
    }
}

/// Renders `status` as `State: <state>` followed by each detail entry in key
/// order. Shared by the native module and the guest so both print the same.
pub fn format_status_text(state: &str, detail: &BTreeMap<String, String>) -> String {
    let mut output = format!("State: {state}\n");
    for (key, value) in detail {
        output.push_str(&format!("  {key}: {value}\n"));
    }
    output
}

/// The JSON payload of `status --json`: `{state, detail}` (keys sorted).
pub fn status_json(state: &str, detail: &BTreeMap<String, String>) -> Value {
    json!({"state": state, "detail": detail})
}

/// Strips any `user[:password]@` userinfo from a URL so a credential embedded
/// in `manager_url` never reaches output or logs. Scheme-less values are
/// handled too: any `@` before the first `/`, `?` or `#` marks userinfo and is
/// stripped (fail closed).
pub fn redact_url(url: &str) -> String {
    let (prefix, rest) = match url.split_once("://") {
        Some((scheme, rest)) => (format!("{scheme}://"), rest),
        None => (String::new(), url),
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    // Fail closed: any '@' in the authority marks userinfo, scheme or not.
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    format!("{prefix}{host}{tail}")
}

/// Allowlisted view of the module config: ONLY these known fields exist, so
/// any other key (`api_key`, `{"api":{"secret":..}}`, ...) is dropped at
/// deserialization. Shared by native and the guest so they cannot drift (a
/// test checks it against the native `ModuleConfig` fields). `manager_url`
/// is stripped of embedded credentials on the way in.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct ConfigView {
    /// Manager API base URL (userinfo redacted).
    #[serde(default, deserialize_with = "de_redacted_url")]
    pub manager_url: Option<String>,
    /// This node's identifier.
    pub node_id: Option<String>,
    /// WireGuard interface name.
    pub interface_name: Option<String>,
    /// WireGuard MTU.
    pub mtu: Option<u32>,
    /// Fallback DNS servers.
    pub dns: Option<Vec<String>>,
    /// Persistent keepalive, seconds.
    pub keepalive: Option<u64>,
    /// Fallback allowed IPs.
    pub allowed_ips: Option<Vec<String>>,
    /// Userspace (embedded) WireGuard selected.
    pub embedded: Option<bool>,
}

/// Deserializes `manager_url` as `Option<String>` with userinfo redacted.
fn de_redacted_url<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.map(|u| redact_url(&u)))
}

impl ConfigView {
    /// Builds the allowlisted view from a raw config document. Unknown keys
    /// are dropped; a known field of the wrong type is an error.
    pub fn from_value(raw: &Value) -> Result<Self, CoreError> {
        Self::deserialize(raw).map_err(|e| CoreError::BadResult {
            tool: "config_read",
            reason: e.to_string(),
        })
    }

    /// The status detail map for this view; list fields are comma-joined.
    fn detail(&self) -> BTreeMap<String, String> {
        let mut d = BTreeMap::new();
        d.insert("tunnel".to_string(), "unknown".to_string());
        let mut put = |k: &str, v: Option<String>| {
            if let Some(v) = v {
                d.insert(k.to_string(), v);
            }
        };
        put("endpoint", self.manager_url.clone());
        put("node_id", self.node_id.clone());
        put("interface_name", self.interface_name.clone());
        put("mtu", self.mtu.map(|v| v.to_string()));
        put("keepalive", self.keepalive.map(|v| v.to_string()));
        put("embedded", self.embedded.map(|v| v.to_string()));
        put("dns", self.dns.as_ref().map(|v| v.join(",")));
        put(
            "allowed_ips",
            self.allowed_ips.as_ref().map(|v| v.join(",")),
        );
        d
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

/// Calls `tool` with a JSON body and parses the JSON result.
fn call_json<T: ToolCaller>(t: &T, tool: &'static str, body: &Value) -> Result<Value, CoreError> {
    let req = serde_json::to_vec(body).map_err(|e| CoreError::InvalidArgs(e.to_string()))?;
    let raw = t
        .call(tool, &req)
        .map_err(|source| CoreError::Tool { tool, source })?;
    serde_json::from_slice(&raw).map_err(|e| CoreError::BadResult {
        tool,
        reason: e.to_string(),
    })
}

/// Runs tobogganing command `cmd` with a JSON request body, returning the
/// JSON-serialized [`CommandOutput`]. Generic over [`ToolCaller`] so it runs
/// under the wasm host and in native unit tests.
pub fn dispatch<T: ToolCaller>(t: &T, cmd: &str, args: &[u8]) -> Result<Vec<u8>, CoreError> {
    let request = Request::parse(args)?;
    let out = match cmd {
        "status" => status(t, &request)?,
        id if NATIVE_ONLY_COMMANDS.contains(&id) => {
            tracing::warn!(command = id, "native-only command refused in wasm guest");
            return Err(CoreError::Unsupported(id.to_string()));
        }
        other => return Err(CoreError::UnknownCommand(other.to_string())),
    };
    serde_json::to_vec(&out).map_err(|e| CoreError::InvalidArgs(e.to_string()))
}

/// `status`: the configured endpoint/node via `config_read`. The guest holds
/// no tunnel, so the state is the explicit `unknown`, never a guessed `up`.
/// A config without `manager_url` or `node_id` is a loud error.
fn status<T: ToolCaller>(t: &T, request: &Request) -> Result<CommandOutput, CoreError> {
    let raw = call_json(t, "config_read", &json!({"path": ""}))?;
    let view = ConfigView::from_value(&raw["value"])?;
    for (field, present) in [
        ("manager_url", view.manager_url.is_some()),
        ("node_id", view.node_id.is_some()),
    ] {
        if !present {
            return Err(CoreError::BadResult {
                tool: "config_read",
                reason: format!("config is missing required `{field}`"),
            });
        }
    }
    let detail = view.detail();
    let state = "unknown";
    if request.flag_true("json") {
        let json = status_json(state, &detail);
        return Ok(CommandOutput {
            output: json.to_string(),
            json,
            exit_code: 0,
        });
    }
    Ok(CommandOutput {
        output: format_status_text(state, &detail),
        json: Value::Null,
        exit_code: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reply function a [`Fake`] answers tool calls with.
    type Reply = Box<dyn Fn(&str, &Value) -> Result<Value, AbiError>>;

    /// A canned `ToolCaller` answering from a closure.
    struct Fake(Reply);

    impl ToolCaller for Fake {
        /// Parses the request, defers to the closure, serialises the reply.
        fn call(&self, tool: &str, req: &[u8]) -> Result<Vec<u8>, AbiError> {
            let body: Value = serde_json::from_slice(req).expect("json req");
            (self.0)(tool, &body).map(|v| serde_json::to_vec(&v).expect("ser"))
        }
    }

    /// Decodes a successful dispatch result.
    fn decode(bytes: Vec<u8>) -> CommandOutput {
        serde_json::from_slice(&bytes).expect("CommandOutput")
    }

    /// Invocation parsing accepts command+args and rejects everything else.
    #[test]
    fn invocation_parsing() {
        let (c, a) = parse_invocation(br#"{"command":"status","args":{"flags":{}}}"#).expect("ok");
        assert_eq!(c, "status");
        assert_eq!(a, br#"{"flags":{}}"#);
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

    /// `status` emits only allowlisted fields, with credentials removed from
    /// the manager URL and secret-looking extra keys dropped.
    #[test]
    fn status_is_allowlisted_and_redacted() {
        let raw = json!({"path": "", "value": {
            "manager_url": "https://user:pw-LEAK@mgr.example:8443/api?x=1",
            "node_id": "n1",
            "interface_name": "wg1",
            "dns": ["1.1.1.1", "9.9.9.9"],
            "api_key": "sk-LEAK",
            "api": {"secret": "nested-LEAK"}
        }});
        let t = Fake(Box::new(move |tool, _| {
            assert_eq!(tool, "config_read");
            Ok(raw.clone())
        }));
        let out = decode(dispatch(&t, "status", br#"{"flags":{"json":"true"}}"#).expect("ok"));
        let text = format!("{} {}", out.output, out.json);
        for leak in ["LEAK", "pw-", "user:", "api_key", "secret"] {
            assert!(!text.contains(leak), "{leak} leaked: {text}");
        }
        assert_eq!(out.json["state"], "unknown");
        assert_eq!(out.json["detail"]["tunnel"], "unknown");
        assert_eq!(
            out.json["detail"]["endpoint"],
            "https://mgr.example:8443/api?x=1"
        );
        assert_eq!(out.json["detail"]["dns"], "1.1.1.1,9.9.9.9");

        let plain = decode(dispatch(&t, "status", b"").expect("ok"));
        assert!(plain.output.starts_with("State: unknown\n"));
        assert!(plain.output.contains("  node_id: n1\n"));
        assert_eq!(plain.json, Value::Null);
    }

    /// A config missing a required field, or with a wrong-typed field, fails loudly.
    #[test]
    fn status_rejects_incomplete_or_malformed_config() {
        for value in [
            json!({"node_id": "n"}),
            json!({"manager_url": "u"}),
            json!({"manager_url": "u", "node_id": "n", "mtu": "big"}),
            Value::Null,
        ] {
            let t = Fake(Box::new(move |_, _| Ok(json!({"value": value.clone()}))));
            let err = dispatch(&t, "status", b"").expect_err("bad config");
            assert!(matches!(err, CoreError::BadResult { .. }), "{err}");
            assert_eq!(err.abi_error(), AbiError::Failed);
        }
    }

    /// Native-only commands fail loudly with `Unsupported`, never a stub result.
    #[test]
    fn native_only_commands_are_unsupported() {
        let t = Fake(Box::new(|_, _| panic!("no tool call expected")));
        for id in NATIVE_ONLY_COMMANDS {
            let err = dispatch(&t, id, b"").expect_err("unsupported");
            assert!(matches!(err, CoreError::Unsupported(_)), "{id}");
            assert_eq!(err.abi_error(), AbiError::NotImplemented);
        }
        let err = dispatch(&t, "bogus", b"").expect_err("unknown");
        assert!(matches!(err, CoreError::UnknownCommand(_)));
        assert_eq!(err.abi_error(), AbiError::UnknownTool);
    }

    /// A host tool failure surfaces with its ABI code intact.
    #[test]
    fn tool_failure_keeps_abi_code() {
        let t = Fake(Box::new(|_, _| Err(AbiError::Forbidden)));
        let err = dispatch(&t, "status", b"").expect_err("forbidden");
        assert_eq!(err.abi_error(), AbiError::Forbidden);
    }

    /// The command tables are disjoint.
    #[test]
    fn tables_are_disjoint() {
        for id in WASM_COMMANDS {
            assert!(!NATIVE_ONLY_COMMANDS.contains(id));
        }
    }

    /// URL redaction handles userinfo, no-userinfo and non-URL values.
    #[test]
    fn redact_url_cases() {
        assert_eq!(redact_url("https://a:b@h/p"), "https://h/p");
        assert_eq!(redact_url("https://h:1/p@x"), "https://h:1/p@x");
        assert_eq!(redact_url("not a url"), "not a url");
        assert_eq!(redact_url("user:pw@host"), "host");
        assert_eq!(redact_url("user:pw@host:8080/p?q=1"), "host:8080/p?q=1");
        assert_eq!(redact_url("h/p@x"), "h/p@x");
    }

    /// The allowlist covers exactly the native `ModuleConfig` fields, so a
    /// field added natively must be consciously added (or excluded) here.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn config_view_matches_native_config_fields() {
        let native = serde_json::to_value(crate::config::ModuleConfig::default()).expect("ser");
        let view = serde_json::to_value(ConfigView {
            manager_url: Some(String::new()),
            node_id: Some(String::new()),
            interface_name: Some(String::new()),
            mtu: Some(0),
            dns: Some(vec![]),
            keepalive: Some(0),
            allowed_ips: Some(vec![]),
            embedded: Some(false),
        })
        .expect("ser");
        let keys = |v: &Value| {
            v.as_object()
                .expect("object")
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>()
        };
        assert_eq!(keys(&native), keys(&view));
    }
}
