//! Target-neutral waddlebot command logic: compiles for native AND
//! `wasm32-unknown-unknown`, and reaches the outside world only through a
//! [`ToolCaller`] (host tool ids declared in `tool_definitions.json`).
//!
//! Every waddlebot command talks to the hub with a Community Access Token
//! that lives in the daemon's secret store; no host tool attaches that
//! credential, and handing the token to a guest would defeat the store. So
//! the whole command tree is native-only: [`dispatch`] refuses each known
//! command with [`CoreError::Unsupported`] (fail loud, never a stub) and
//! rejects anything else as unknown. The native `Module` shares this file's
//! pure argument helpers.

use std::collections::HashMap;

use penguin_wasm_guest::{AbiError, ToolCaller};
use serde::Deserialize;
use serde_json::Value;

/// Command ids (dotted path) that run through host tools, i.e. on wasm.
/// Must match `wasm: true` in `tool_definitions.json` (drift-tested).
pub const WASM_COMMANDS: &[&str] = &[];

/// Command ids that only exist natively: each needs the hub credential held
/// in the secret store, for which there is no host tool.
pub const NATIVE_ONLY_COMMANDS: &[&str] = &[
    "status",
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
}

impl CoreError {
    /// Maps the error to the ABI code a wasm guest exits with.
    pub fn abi_error(&self) -> AbiError {
        match self {
            Self::InvalidArgs(_) => AbiError::InvalidArgs,
            Self::Unsupported(_) => AbiError::NotImplemented,
            Self::UnknownCommand(_) => AbiError::UnknownTool,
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

/// Runs waddlebot command `cmd` (dotted id, e.g. `token.create`) with a JSON
/// request body. Generic over [`ToolCaller`] so it runs under the wasm host
/// and in native unit tests; today no command has a host-tool path, so a
/// known command is refused (`Unsupported`) and anything else is unknown.
pub fn dispatch<T: ToolCaller>(_tools: &T, cmd: &str, args: &[u8]) -> Result<Vec<u8>, CoreError> {
    Request::parse(args)?;
    if NATIVE_ONLY_COMMANDS.contains(&cmd) {
        tracing::warn!(command = cmd, "native-only command refused in wasm guest");
        return Err(CoreError::Unsupported(cmd.to_string()));
    }
    Err(CoreError::UnknownCommand(cmd.to_string()))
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
