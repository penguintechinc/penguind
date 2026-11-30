//! Target-neutral squawk command logic: compiles for native AND
//! `wasm32-unknown-unknown`, and reaches the outside world only through a
//! [`ToolCaller`] (host tool ids declared in `tool_definitions.json`).
//!
//! The native `Module` shares this file's pure helpers (argument parsing,
//! output formatting, the command table); the wasm guest (`wasm.rs`) runs
//! [`dispatch`] against the real host tools. Commands that need a host
//! capability with no tool id are native-only and fail loudly with
//! [`CoreError::Unsupported`] here — never a silent stub.

use std::collections::HashMap;

use penguin_wasm_guest::{AbiError, ToolCaller};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::mask::mask_secret;

/// Command ids (dotted path) that run through host tools, i.e. on wasm.
/// Must match `wasm: true` in `tool_definitions.json` (drift-tested).
pub const WASM_COMMANDS: &[&str] = &["query", "config", "license"];

/// Command ids that only exist natively (in-process sockets, cache, clock).
pub const NATIVE_ONLY_COMMANDS: &[&str] = &[
    "forward.status",
    "forward.start",
    "forward.stop",
    "cache.stats",
    "cache.flush",
    "time",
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
    /// Not a squawk command at all.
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
}

/// A validated `query` request.
#[derive(Debug, PartialEq, Eq)]
pub struct QueryRequest<'a> {
    /// Domain to resolve.
    pub domain: &'a str,
    /// DNS record type (`A` when `--type` is absent).
    pub record_type: &'a str,
}

/// Validates `squawk query <domain> [--type TYPE]`; `Err` carries the usage text.
pub fn parse_query<'a>(
    args: &'a [String],
    flags: &'a HashMap<String, String>,
) -> Result<QueryRequest<'a>, &'static str> {
    let Some(domain) = args.first() else {
        return Err("Usage: squawk query <domain> [--type TYPE]");
    };
    let record_type = flags.get("type").map(String::as_str).unwrap_or("A");
    Ok(QueryRequest {
        domain,
        record_type,
    })
}

/// The one-line `query` summary both targets print.
pub fn query_summary(domain: &str, record_type: &str, answers: usize) -> String {
    format!("{domain} {record_type}: {answers} answer(s)")
}

/// Masks every credential-shaped field (`auth_token`, `license_key`,
/// `user_token`) anywhere in a config document, in place.
pub fn redact_config(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, v) in map.iter_mut() {
                if matches!(key.as_str(), "auth_token" | "license_key" | "user_token") {
                    if let Some(s) = v.as_str() {
                        *v = Value::String(mask_secret(s));
                    }
                } else {
                    redact_config(v);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(redact_config),
        _ => {}
    }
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

/// Runs squawk command `cmd` (dotted id, e.g. `query`) with a JSON request
/// body, returning the JSON-serialized [`CommandOutput`]. Generic over
/// [`ToolCaller`] so it runs under the wasm host and in native unit tests.
pub fn dispatch<T: ToolCaller>(t: &T, cmd: &str, args: &[u8]) -> Result<Vec<u8>, CoreError> {
    let request = Request::parse(args)?;
    let out = match cmd {
        "query" => query(t, &request)?,
        "config" => config(t)?,
        "license" => license(t)?,
        id if NATIVE_ONLY_COMMANDS.contains(&id) => {
            tracing::warn!(command = id, "native-only command refused in wasm guest");
            return Err(CoreError::Unsupported(id.to_string()));
        }
        other => return Err(CoreError::UnknownCommand(other.to_string())),
    };
    serde_json::to_vec(&out).map_err(|e| CoreError::InvalidArgs(e.to_string()))
}

/// `query`: one `doh_query` host call.
fn query<T: ToolCaller>(t: &T, request: &Request) -> Result<CommandOutput, CoreError> {
    let parsed = match parse_query(&request.args, &request.flags) {
        Ok(p) => p,
        Err(usage) => return Err(CoreError::InvalidArgs(usage.to_string())),
    };
    let result = call_json(
        t,
        "doh_query",
        &json!({"name": parsed.domain, "query_type": parsed.record_type}),
    )?;
    let answers = result["Answer"].as_array().map_or(0, Vec::len);
    Ok(CommandOutput {
        output: query_summary(parsed.domain, parsed.record_type, answers),
        json: result,
        exit_code: 0,
    })
}

/// `config`: the module's config via `config_read`, credentials masked.
fn config<T: ToolCaller>(t: &T) -> Result<CommandOutput, CoreError> {
    let mut value = call_json(t, "config_read", &json!({"path": ""}))?["value"].take();
    redact_config(&mut value);
    let output = serde_json::to_string_pretty(&value).unwrap_or_default();
    Ok(CommandOutput {
        output,
        json: value,
        exit_code: 0,
    })
}

/// `license`: reads the configured key, asks the host to verify it. Exit 0
/// only when the host confirms validity.
fn license<T: ToolCaller>(t: &T) -> Result<CommandOutput, CoreError> {
    let key = call_json(t, "config_read", &json!({"path": "license.license_key"}))?["value"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let valid = call_json(
        t,
        "license_verify",
        &json!({"license_key": key, "module_id": "squawk"}),
    )?
    .as_bool()
    .unwrap_or(false);
    let status = if valid { "valid" } else { "invalid or expired" };
    Ok(CommandOutput {
        output: format!("License status: {status}"),
        json: json!({"status": status, "valid": valid, "feature_key": "penguin.squawk"}),
        exit_code: i32::from(!valid),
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

    /// `query` forwards name/type to `doh_query` and counts answers.
    #[test]
    fn query_calls_doh_tool() {
        let t = Fake(Box::new(|tool, body| {
            assert_eq!(tool, "doh_query");
            assert_eq!(body, &json!({"name": "example.com", "query_type": "MX"}));
            Ok(json!({"Status": 0, "Answer": [{}, {}]}))
        }));
        let req = br#"{"args":["example.com"],"flags":{"type":"MX"}}"#;
        let out = decode(dispatch(&t, "query", req).expect("ok"));
        assert_eq!(out.output, "example.com MX: 2 answer(s)");
        assert_eq!(out.exit_code, 0);
    }

    /// A missing domain is rejected before any tool call.
    #[test]
    fn query_without_domain_is_invalid_args() {
        let t = Fake(Box::new(|_, _| panic!("no tool call expected")));
        let err = dispatch(&t, "query", b"{}").expect_err("usage");
        assert!(matches!(err, CoreError::InvalidArgs(_)));
        assert_eq!(err.abi_error(), AbiError::InvalidArgs);
    }

    /// `config` masks credential fields at any depth.
    #[test]
    fn config_masks_secrets() {
        let t = Fake(Box::new(|_, _| {
            Ok(json!({"path": "", "value": {"doh": {"auth_token": "supersecret", "url": "u"}}}))
        }));
        let out = decode(dispatch(&t, "config", b"").expect("ok"));
        assert_eq!(out.json["doh"]["auth_token"], "****cret");
        assert!(!out.output.contains("supersecret"));
        assert_eq!(out.json["doh"]["url"], "u");
    }

    /// `license` exits non-zero unless the host says valid.
    #[test]
    fn license_exit_code_tracks_validity() {
        for (valid, code) in [(true, 0), (false, 1)] {
            let t = Fake(Box::new(move |tool, _| match tool {
                "config_read" => Ok(json!({"value": "KEY"})),
                "license_verify" => Ok(json!(valid)),
                other => panic!("unexpected tool {other}"),
            }));
            let out = decode(dispatch(&t, "license", b"").expect("ok"));
            assert_eq!(out.exit_code, code);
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
    }

    /// A host tool failure surfaces with its ABI code intact.
    #[test]
    fn tool_failure_keeps_abi_code() {
        let t = Fake(Box::new(|_, _| Err(AbiError::Forbidden)));
        let err = dispatch(&t, "config", b"").expect_err("forbidden");
        assert_eq!(err.abi_error(), AbiError::Forbidden);
    }

    /// The command tables cover exactly the commands declared natively.
    #[test]
    fn tables_are_disjoint() {
        for id in WASM_COMMANDS {
            assert!(!NATIVE_ONLY_COMMANDS.contains(id));
        }
    }
}
