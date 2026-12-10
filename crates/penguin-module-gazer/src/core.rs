//! Target-neutral gazer command logic: compiles for native AND
//! `wasm32-unknown-unknown`, and reaches the outside world only through a
//! [`ToolCaller`] (host tool ids declared in `tool_definitions.json`).
//!
//! Every gazer command talks to the Waddles hub with a secret bearer token
//! (`cat`/`token` in the host secret store). The guest has no secret access
//! and the `http_request` host tool carries no stored credential, so every
//! command is native-only: on wasm each fails loudly with
//! [`CoreError::Unsupported`], never a silent stub. The pure flag helpers the
//! native handlers share also live here.

use std::collections::HashMap;

use penguin_wasm_guest::{AbiError, ToolCaller};
use serde_json::Value;

/// Command ids (dotted path) that run through host tools, i.e. on wasm.
/// Empty: no gazer command can run without the secret hub token.
/// Must match `wasm: true` in `tool_definitions.json` (drift-tested).
pub const WASM_COMMANDS: &[&str] = &[];

/// Command ids that only exist natively (authenticated hub HTTP calls).
pub const NATIVE_ONLY_COMMANDS: &[&str] = &[
    "status",
    "config.show",
    "config.create",
    "config.update",
    "config.delete",
    "config.rotate-key",
    "destination.list",
    "destination.add",
    "destination.update",
    "destination.remove",
    "destination.force-cut",
    "stream.status",
    "stream.start",
    "stream.stop",
    "stream.live",
    "room.list",
    "room.show",
    "room.create",
    "room.update",
    "room.delete",
    "room.lock",
    "room.unlock",
    "room.participants",
    "room.kick",
    "room.mute",
    "room.unmute",
    "room.mute-all",
    "hand.list",
    "hand.ack",
    "hand.lower",
    "hand.reset",
    "town-hall.show",
    "town-hall.ensure",
];

/// Why a core command failed.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// The invocation was not valid.
    #[error("invalid arguments: {0}")]
    InvalidArgs(String),
    /// A known command that needs a native-only capability (no host tool id).
    #[error("command '{0}' is native-only and unavailable in the wasm guest")]
    Unsupported(String),
    /// Not a gazer command at all.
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

/// Runs gazer command `cmd` (dotted id, e.g. `stream.status`). Generic over
/// [`ToolCaller`] to match the shared module pattern; no gazer command can
/// run through host tools, so a known id is `Unsupported` (fail loud) and
/// anything else is `UnknownCommand`. The request body is never inspected or
/// logged — it may carry a destination stream key.
pub fn dispatch<T: ToolCaller>(_t: &T, cmd: &str, _args: &[u8]) -> Result<Vec<u8>, CoreError> {
    if WASM_COMMANDS.contains(&cmd) {
        return Err(CoreError::InvalidArgs(format!(
            "command '{cmd}' is declared wasm-capable but has no handler"
        )));
    }
    if NATIVE_ONLY_COMMANDS.contains(&cmd) {
        tracing::warn!(command = cmd, "native-only command refused in wasm guest");
        return Err(CoreError::Unsupported(cmd.to_string()));
    }
    Err(CoreError::UnknownCommand(cmd.to_string()))
}

/// Parses an optional boolean flag, returning `None` when absent or unparsable.
/// Lets handlers distinguish unset from explicitly false.
pub fn flag_bool(flags: &HashMap<String, String>, name: &str) -> Option<bool> {
    flags.get(name).and_then(|v| match v.as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    })
}

/// Returns a flag's value only when it is present and non-empty (trimmed).
/// Treats an empty string the same as an omitted flag.
pub fn flag_non_empty(flags: &HashMap<String, String>, name: &str) -> Option<String> {
    flags
        .get(name)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Reports whether the caller asked for JSON output via `--json`.
/// Selects between structured and human-readable rendering.
pub fn wants_json(flags: &HashMap<String, String>) -> bool {
    flag_bool(flags, "json").unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A caller that fails the test if any host tool is invoked.
    struct NoCalls;

    impl ToolCaller for NoCalls {
        /// Any call is a test failure: gazer never reaches host tools.
        fn call(&self, tool: &str, _req: &[u8]) -> Result<Vec<u8>, AbiError> {
            panic!("unexpected host tool call: {tool}")
        }
    }

    /// Invocation parsing accepts command+args and rejects everything else.
    #[test]
    fn invocation_parsing() {
        let (c, a) = parse_invocation(br#"{"command":"status","args":{"x":1}}"#).expect("ok");
        assert_eq!(c, "status");
        assert_eq!(a, br#"{"x":1}"#);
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

    /// Every known command fails loudly as `Unsupported`, with no tool call.
    #[test]
    fn native_only_commands_are_unsupported() {
        for id in NATIVE_ONLY_COMMANDS {
            let err = dispatch(&NoCalls, id, b"{}").expect_err("unsupported");
            assert!(matches!(err, CoreError::Unsupported(_)), "{id}");
            assert_eq!(err.abi_error(), AbiError::NotImplemented);
        }
    }

    /// A non-command is `UnknownCommand`, distinct from native-only.
    #[test]
    fn unknown_command_is_distinct() {
        let err = dispatch(&NoCalls, "bogus", b"{}").expect_err("unknown");
        assert!(matches!(err, CoreError::UnknownCommand(_)));
        assert_eq!(err.abi_error(), AbiError::UnknownTool);
    }

    /// The command tables are disjoint and the ids are unique.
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

    /// Flag helpers: tri-state bool, trimmed non-empty, `--json`.
    #[test]
    fn flag_helpers() {
        let f: HashMap<String, String> =
            [("a", "yes"), ("b", "maybe"), ("c", "  "), ("json", "true")]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
        assert_eq!(flag_bool(&f, "a"), Some(true));
        assert_eq!(flag_bool(&f, "b"), None);
        assert_eq!(flag_non_empty(&f, "c"), None);
        assert_eq!(flag_non_empty(&f, "a").as_deref(), Some("yes"));
        assert!(wants_json(&f));
    }
}
