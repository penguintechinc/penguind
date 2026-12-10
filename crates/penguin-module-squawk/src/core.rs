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

/// Deserializes a credential field as `Option<String>`, masked: a string is
/// reduced to a non-reversible hint and any other non-null JSON type becomes
/// `"****"` — a credential never survives into a [`ConfigView`] in the clear.
fn de_masked<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(match Option::<Value>::deserialize(d)? {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(mask_secret(&s)),
        Some(_) => Some("****".to_string()),
    })
}

/// Allowlisted view of the module config: ONLY these known fields exist, so
/// any other key (`db_password`, `{"api":{"secret":..}}`, ...) is dropped at
/// deserialization. Shared by native `config` and the wasm guest so they
/// cannot drift; credentials are masked on the way in. Absent fields stay
/// absent (wasm shows the config as given; native passes the full struct).
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct ConfigView {
    /// DoH client section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doh: Option<DohView>,
    /// Forwarder section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarder: Option<ForwarderView>,
    /// System DNS section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_dns: Option<SystemDnsView>,
    /// Cache section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<CacheView>,
    /// NTP section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ntp: Option<NtpView>,
    /// License section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<LicenseView>,
}

/// `doh` allowlist (credential: `auth_token`).
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct DohView {
    /// DoH server URL.
    pub server_url: Option<String>,
    /// TLS verification toggle.
    pub verify_tls: Option<bool>,
    /// Masked auth token.
    #[serde(default, deserialize_with = "de_masked")]
    pub auth_token: Option<String>,
    /// mTLS client certificate path.
    pub client_cert: Option<String>,
    /// mTLS client key path.
    pub client_key: Option<String>,
    /// CA certificate path.
    pub ca_cert: Option<String>,
}

/// `forwarder` allowlist.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct ForwarderView {
    /// Forwarding enabled.
    pub enabled: Option<bool>,
    /// UDP listen address.
    pub udp_addr: Option<String>,
    /// TCP listen address.
    pub tcp_addr: Option<String>,
}

/// `system_dns` allowlist.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct SystemDnsView {
    /// Manage the system resolver.
    pub manage: Option<bool>,
}

/// `cache` allowlist.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct CacheView {
    /// Answer cache enabled.
    pub enabled: Option<bool>,
}

/// `ntp` allowlist.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct NtpView {
    /// NTP server list.
    pub server_urls: Option<Vec<String>>,
}

/// `license` allowlist (credentials: `license_key`, `user_token`).
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct LicenseView {
    /// License server URL.
    pub server_url: Option<String>,
    /// Masked license key.
    #[serde(default, deserialize_with = "de_masked")]
    pub license_key: Option<String>,
    /// Masked user token.
    #[serde(default, deserialize_with = "de_masked")]
    pub user_token: Option<String>,
    /// Contact the license server online.
    pub validate_online: Option<bool>,
    /// Offline cache lifetime, minutes.
    pub cache_time: Option<i64>,
}

impl ConfigView {
    /// Builds the allowlisted, masked view from a raw config document.
    /// Unknown keys are dropped; a known field of the wrong type is an error.
    pub fn from_value(raw: &Value) -> Result<Self, CoreError> {
        Self::deserialize(raw).map_err(|e| CoreError::BadResult {
            tool: "config_read",
            reason: e.to_string(),
        })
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
    let raw = call_json(t, "config_read", &json!({"path": ""}))?;
    let view = ConfigView::from_value(&raw["value"])?;
    let output = serde_json::to_string_pretty(&view).map_err(|e| CoreError::BadResult {
        tool: "config_read",
        reason: format!("serialize config: {e}"),
    })?;
    let json = serde_json::to_value(&view).map_err(|e| CoreError::BadResult {
        tool: "config_read",
        reason: format!("serialize config: {e}"),
    })?;
    Ok(CommandOutput {
        output,
        json,
        exit_code: 0,
    })
}

/// `license`: asks the host to verify this module's license. The host reads
/// the key from the module config itself, so the guest never handles it. Exit
/// 0 only when the host confirms validity.
fn license<T: ToolCaller>(t: &T) -> Result<CommandOutput, CoreError> {
    let verdict = call_json(t, "license_verify", &json!({}))?;
    let valid = verdict["valid"].as_bool().unwrap_or(false);
    let status = if valid { "valid" } else { "invalid or expired" };
    Ok(CommandOutput {
        output: format!("License status: {status}"),
        json: json!({
            "status": status,
            "valid": valid,
            "tier": verdict["tier"],
            "features": verdict["features"],
            "feature_key": "penguin.squawk",
        }),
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

    /// Invocation parsing accepts command+args and rejects everything else.
    #[test]
    fn invocation_parsing() {
        let (c, a) = parse_invocation(br#"{"command":"query","args":{"args":["x"]}}"#).expect("ok");
        assert_eq!(c, "query");
        assert_eq!(a, br#"{"args":["x"]}"#);
        assert_eq!(
            parse_invocation(br#"{"command":"config"}"#).expect("ok").1,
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

    /// `config` emits only the allowlisted fields: credentials masked, and
    /// extra secret-looking keys / nested / non-string tokens never appear.
    #[test]
    fn config_is_allowlisted_and_masked() {
        let raw = json!({"path": "", "value": {
            "doh": {"auth_token": "supersecret", "server_url": "u", "db_password": "pw-LEAK"},
            "api": {"secret": "nested-LEAK"},
            "db_password": "top-LEAK",
            "license": {"user_token": 123456789, "license_key": "KEY-LEAK-12345"},
            "cache": {"enabled": true}
        }});
        let t = Fake(Box::new(move |_, _| Ok(raw.clone())));
        let out = decode(dispatch(&t, "config", b"").expect("ok"));
        let text = format!("{} {}", out.output, out.json);
        for leak in ["supersecret", "LEAK", "123456789", "api", "db_password"] {
            assert!(!text.contains(leak), "{leak} leaked: {text}");
        }
        assert_eq!(out.json["doh"]["auth_token"], "****cret");
        assert_eq!(out.json["doh"]["server_url"], "u");
        assert_eq!(out.json["license"]["user_token"], "****");
        assert_eq!(out.json["cache"]["enabled"], true);
    }

    /// `license` exits non-zero unless the host says valid.
    #[test]
    fn license_exit_code_tracks_validity() {
        for (valid, code) in [(true, 0), (false, 1)] {
            let t = Fake(Box::new(move |tool, args| match tool {
                "license_verify" => {
                    assert_eq!(args, &json!({}), "no key or module id in request");
                    Ok(json!({"valid": valid, "tier": "pro", "features": ["f"]}))
                }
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
