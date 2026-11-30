//! Target-neutral waddleai command logic: compiles for native AND
//! `wasm32-unknown-unknown`, and reaches the outside world only through a
//! [`ToolCaller`] (host tool ids declared in `tool_definitions.json`).
//!
//! The native `Module` shares this file's pure helpers (URL redaction, the
//! config allowlist); the wasm guest (`wasm.rs`) runs [`dispatch`] against
//! the real host tools. Commands that need a host capability with no tool
//! id (secret storage, hook-shim files, the denylist cache, hook evaluation)
//! are native-only and fail loudly with [`CoreError::Unsupported`] here —
//! never a silent stub.

use std::collections::BTreeSet;

use penguin_wasm_guest::{AbiError, ToolCaller};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Command ids (dotted path) that run through host tools, i.e. on wasm.
/// Must match `wasm: true` in `tool_definitions.json` (drift-tested).
pub const WASM_COMMANDS: &[&str] = &["status"];

/// Command ids that only exist natively (secrets, files, cache, clock).
pub const NATIVE_ONLY_COMMANDS: &[&str] = &[
    "key.set",
    "key.status",
    "hooks.list",
    "hooks.install",
    "hooks.uninstall",
    "denylist.sync",
    "denylist.status",
    "hook.pre-tool-use",
    "hook.post-tool-use",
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
    /// Not a waddleai command at all.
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

/// Replaces any `user[:password]@` userinfo in a URL with `****`, so a
/// credential embedded in a configured URL never reaches output or logs.
/// A URL without userinfo is returned unchanged.
pub fn redact_url(url: &str) -> String {
    let Some(scheme_end) = url.find("://").map(|i| i + 3) else {
        return url.to_string();
    };
    let rest = &url[scheme_end..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..authority_end].rfind('@') {
        Some(at) => format!("{}****@{}", &url[..scheme_end], &rest[at + 1..]),
        None => url.to_string(),
    }
}

/// Deserializes a URL field as `Option<String>` with userinfo redacted;
/// any non-string value is an error (a known field of the wrong type).
fn de_redacted_url<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.map(|u| redact_url(&u)))
}

/// Allowlisted view of the module config: ONLY these known fields exist, so
/// any other key (`db_password`, `{"api":{"secret":..}}`, ...) is dropped at
/// deserialization. Shared by the wasm guest and the native drift test so
/// the two cannot diverge. waddleai's config holds no credentials (the
/// virtual key lives in secret storage); `base_url` is still redacted.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct ConfigView {
    /// Server section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<ServerView>,
    /// Denylist cadence section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denylist: Option<DenylistView>,
    /// Hook auto-install section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hooks: Option<HooksView>,
}

/// `server` allowlist.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct ServerView {
    /// WaddleAI API base URL (userinfo redacted).
    #[serde(default, deserialize_with = "de_redacted_url")]
    pub base_url: Option<String>,
}

/// `denylist` allowlist.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct DenylistView {
    /// Denylist refresh interval, seconds.
    pub sync_interval_secs: Option<u64>,
    /// Staleness bound, seconds.
    pub max_age_secs: Option<u64>,
}

/// `hooks` allowlist.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct HooksView {
    /// Auto-install the Claude Code / Cortex shim.
    pub claude: Option<bool>,
    /// Auto-install the Antigravity / AGY CLI shim.
    pub gemini: Option<bool>,
    /// Auto-install the VS Code shim.
    pub vscode: Option<bool>,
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

    /// Every dotted leaf key the allowlist exposes (`server.base_url`, ...);
    /// the native drift test compares it with the native config struct.
    pub fn allowlisted_keys() -> BTreeSet<String> {
        let full = ConfigView {
            server: Some(ServerView {
                base_url: Some(String::new()),
            }),
            denylist: Some(DenylistView {
                sync_interval_secs: Some(0),
                max_age_secs: Some(0),
            }),
            hooks: Some(HooksView {
                claude: Some(false),
                gemini: Some(false),
                vscode: Some(false),
            }),
        };
        flatten_keys(&serde_json::to_value(full).expect("ConfigView serializes"))
    }
}

/// Flattens a JSON object into the set of its dotted leaf key paths.
pub fn flatten_keys(value: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    collect_keys(value, "", &mut out);
    out
}

/// Recursive helper for [`flatten_keys`].
fn collect_keys(value: &Value, prefix: &str, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) if !map.is_empty() => {
            for (k, v) in map {
                let id = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                collect_keys(v, &id, out);
            }
        }
        _ => {
            out.insert(prefix.to_string());
        }
    }
}

/// Dotted leaf keys of the native config struct's serialized default — the
/// drift test's other side. Native-only: the struct needs no wasm build.
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub fn native_config_keys() -> BTreeSet<String> {
    flatten_keys(
        &serde_json::to_value(crate::config::ModuleConfig::default())
            .expect("ModuleConfig serializes"),
    )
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

/// Runs waddleai command `cmd` (dotted id, e.g. `status`) with a JSON request
/// body, returning the JSON-serialized [`CommandOutput`]. Generic over
/// [`ToolCaller`] so it runs under the wasm host and in native unit tests.
pub fn dispatch<T: ToolCaller>(t: &T, cmd: &str, args: &[u8]) -> Result<Vec<u8>, CoreError> {
    // Validate the body shape up front even though `status` takes no args.
    if !args.is_empty() {
        serde_json::from_slice::<Value>(args).map_err(|e| CoreError::InvalidArgs(e.to_string()))?;
    }
    let out = match cmd {
        "status" => status(t)?,
        id if NATIVE_ONLY_COMMANDS.contains(&id) => {
            tracing::warn!(command = id, "native-only command refused in wasm guest");
            return Err(CoreError::Unsupported(id.to_string()));
        }
        other => return Err(CoreError::UnknownCommand(other.to_string())),
    };
    serde_json::to_vec(&out).map_err(|e| CoreError::InvalidArgs(e.to_string()))
}

/// `status` on wasm: the configuration-derived half of native `status`
/// (server, denylist cadence, hook auto-install) via `config_read`, through
/// the typed allowlist. Key presence, auth probe, installed shims and
/// denylist freshness need native-only capabilities and are absent — the
/// `scope` field says so rather than implying a full status.
fn status<T: ToolCaller>(t: &T) -> Result<CommandOutput, CoreError> {
    let raw = call_json(t, "config_read", &json!({"path": ""}))?;
    let view = ConfigView::from_value(&raw["value"])?;
    let value = json!({"scope": "config", "config": view});
    let output = serde_json::to_string_pretty(&value).map_err(|e| CoreError::BadResult {
        tool: "config_read",
        reason: e.to_string(),
    })?;
    Ok(CommandOutput {
        output,
        json: value,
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

    /// URL userinfo is redacted; plain URLs pass through untouched.
    #[test]
    fn redact_url_strips_userinfo() {
        assert_eq!(
            redact_url("https://u:pw@host.example/a@b"),
            "https://****@host.example/a@b"
        );
        assert_eq!(
            redact_url("https://host.example/a@b"),
            "https://host.example/a@b"
        );
        assert_eq!(redact_url("not a url"), "not a url");
    }

    /// `status` emits only allowlisted fields; secret-looking keys, nested
    /// extras and URL userinfo never appear.
    #[test]
    fn status_is_allowlisted_and_redacted() {
        let raw = json!({"path": "", "value": {
            "server": {"base_url": "https://u:hunter2-LEAK@w.example/api", "api_key": "k-LEAK"},
            "denylist": {"sync_interval_secs": 600},
            "hooks": {"claude": true},
            "db_password": "pw-LEAK",
            "api": {"secret": "nested-LEAK"}
        }});
        let t = Fake(Box::new(move |tool, body| {
            assert_eq!(tool, "config_read");
            assert_eq!(body, &json!({"path": ""}));
            Ok(raw.clone())
        }));
        let out = decode(dispatch(&t, "status", b"").expect("ok"));
        let text = format!("{} {}", out.output, out.json);
        for leak in ["LEAK", "hunter2", "db_password", "api_key", "secret"] {
            assert!(!text.contains(leak), "{leak} leaked: {text}");
        }
        assert_eq!(out.json["scope"], "config");
        assert_eq!(
            out.json["config"]["server"]["base_url"],
            "https://****@w.example/api"
        );
        assert_eq!(out.json["config"]["denylist"]["sync_interval_secs"], 600);
        assert_eq!(out.json["config"]["hooks"]["claude"], true);
        assert_eq!(out.exit_code, 0);
    }

    /// A known field of the wrong type is a loud error, not a default.
    #[test]
    fn status_wrong_type_is_bad_result() {
        let t = Fake(Box::new(|_, _| {
            Ok(json!({"value": {"hooks": {"claude": "yes"}}}))
        }));
        let err = dispatch(&t, "status", b"").expect_err("bad type");
        assert!(matches!(err, CoreError::BadResult { .. }));
        assert_eq!(err.abi_error(), AbiError::Failed);
    }

    /// Native-only commands fail loudly with `Unsupported`; unknown ones differ.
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
        let err = dispatch(&t, "status", b"{not json").expect_err("bad args");
        assert_eq!(err.abi_error(), AbiError::InvalidArgs);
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
}
