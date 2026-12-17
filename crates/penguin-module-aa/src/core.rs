//! Target-neutral (`wasm32`-compatible) types, configuration, JSON Schema,
//! command specs, and pure helpers for `penguin-module-aa`.
//!
//! No secrets or tokens ever appear in [`AaConfig`] or its JSON Schema —
//! credentials are stored exclusively via `host.secrets()` (`penguin-secrets`).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Canonical module name registered in `penguin-registry` (`penguin aa ...`).
pub const MODULE_NAME: &str = "aa";

/// Module semantic version reported by `Module::info`.
pub const MODULE_VERSION: &str = "1.0.0";

/// Opt-in PostHog feature flag gating the AA desktop module (default OFF).
pub const AA_FEATURE_FLAG: &str = "penguind.aa";

/// Supported WaddleAI `AssistantService` gRPC contract version.
pub const SUPPORTED_API_VERSION: &str = "v1";

/// Default WaddleAI gRPC endpoint when not overridden in `modules.d/aa.yaml`.
pub const DEFAULT_SERVER_ENDPOINT: &str = "https://waddleai.penguintech.io:443";

/// Default localhost WSS bind address for the local AA edge server.
pub const DEFAULT_EDGE_BIND_ADDR: &str = "127.0.0.1:3848";

/// Default localhost WSS endpoint URL for local AA clients (MCP/LSP/hooks).
pub const DEFAULT_EDGE_ENDPOINT: &str = "wss://127.0.0.1:3848/v1/ws";

/// Maximum batched calls permitted in a single `aa_exec` MCP invocation.
pub const MAX_MCP_BATCH_CALLS: usize = 16;

/// Independent AA operating mode toggles (EA + TPM + DEV).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AaModes {
    /// Executive Assistant mode: cross-session memory, preferences, and notes.
    pub ea: bool,
    /// Technical Program Manager mode: worktree-shared Kanban tasks, rules, handoffs.
    pub tpm: bool,
    /// Developer mode: codebase/library graph recall and LSP diagnostics.
    pub dev: bool,
}

impl Default for AaModes {
    fn default() -> Self {
        Self {
            ea: true,
            tpm: true,
            dev: true,
        }
    }
}

/// Authentication mode for the local AA WSS edge server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AaAuthMode {
    /// Local mode: ephemeral in-memory ES256 (or HS256/EdDSA) session JWTs.
    #[default]
    Local,
    /// OIDC mode: validate bearer JWTs against configured issuer JWKS.
    Oidc,
}

impl AaAuthMode {
    /// Returns the lowercase wire label for this auth mode.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Oidc => "oidc",
        }
    }
}

/// Supported AI harness targets for the 5-harness hook adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HarnessKind {
    /// Anthropic Claude Code.
    Claude,
    /// OpenAI Codex CLI.
    Codex,
    /// OpenCode plugin & JSONC configuration.
    Opencode,
    /// Google Antigravity / Gemini CLI.
    Antigravity,
    /// Orca IDE plugin.
    Orca,
}

impl HarnessKind {
    /// All 5 supported harness targets in canonical order.
    pub const ALL: [Self; 5] = [
        Self::Claude,
        Self::Codex,
        Self::Opencode,
        Self::Antigravity,
        Self::Orca,
    ];

    /// Returns the canonical lowercase harness name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Opencode => "opencode",
            Self::Antigravity => "antigravity",
            Self::Orca => "orca",
        }
    }

    /// Returns the numeric proto `harness_kind` enum code.
    pub const fn as_i32(self) -> i32 {
        match self {
            Self::Claude => 1,
            Self::Codex => 2,
            Self::Opencode => 3,
            Self::Antigravity => 4,
            Self::Orca => 5,
        }
    }

    /// Parses a user-supplied harness alias into a [`HarnessKind`].
    pub fn parse(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
        match norm.as_str() {
            "claude" | "claude_code" | "claudecode" => Some(Self::Claude),
            "codex" | "openai_codex" | "codex_cli" => Some(Self::Codex),
            "opencode" | "open_code" => Some(Self::Opencode),
            "antigravity" | "agy" | "gemini" | "gemini_cli" | "geminicli" => {
                Some(Self::Antigravity)
            }
            "orca" | "orca_ide" => Some(Self::Orca),
            _ => None,
        }
    }
}

/// Declarative configuration loaded from `<config_dir>/modules.d/aa.yaml`.
///
/// Contains NO secrets or tokens — bearer tokens and edge keys live in
/// `host.secrets()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AaConfig {
    /// WaddleAI gRPC endpoint (`https://...` or `http://127.0.0.1:...`).
    pub server_endpoint: String,
    /// Localhost bind address (`IP:PORT`) for the WSS+TLS+JWT edge server.
    pub edge_bind_addr: String,
    /// Local `wss://` endpoint URL used by MCP/LSP/hook clients.
    pub edge_endpoint: String,
    /// Edge authentication mode (`local` or `oidc`).
    pub auth_mode: AaAuthMode,
    /// OIDC issuer URL (required when `auth_mode == oidc`).
    pub issuer_url: Option<String>,
    /// Expected JWT audience (required when `auth_mode == oidc`).
    pub audience: Option<String>,
    /// OIDC client ID (required when `auth_mode == oidc`).
    pub client_id: Option<String>,
    /// Active AA modes (`ea`, `tpm`, `dev`).
    pub modes: AaModes,
    /// Whether MCP advertises Code-Mode (`aa_discover` + `aa_exec`, default `true`).
    pub code_mode: bool,
    /// Allow non-loopback `edge_bind_addr` (default `false`).
    pub allow_non_loopback: bool,
    /// gRPC connect timeout in milliseconds.
    pub connect_timeout_ms: u64,
    /// gRPC/WSS request timeout in milliseconds.
    pub request_timeout_ms: u64,
    /// Optional workspace root override for hooks/LSP/graph scans.
    pub workspace_root: Option<String>,
}

impl Default for AaConfig {
    fn default() -> Self {
        Self {
            server_endpoint: DEFAULT_SERVER_ENDPOINT.to_string(),
            edge_bind_addr: DEFAULT_EDGE_BIND_ADDR.to_string(),
            edge_endpoint: DEFAULT_EDGE_ENDPOINT.to_string(),
            auth_mode: AaAuthMode::Local,
            issuer_url: None,
            audience: None,
            client_id: None,
            modes: AaModes::default(),
            code_mode: true,
            allow_non_loopback: false,
            connect_timeout_ms: 2_000,
            request_timeout_ms: 5_000,
            workspace_root: None,
        }
    }
}

impl AaConfig {
    /// Parses [`AaConfig`] from JSON bytes (target-neutral; used in WASM and tests).
    pub fn from_json_bytes(raw: &[u8]) -> Result<Self, String> {
        if raw.is_empty() {
            return Ok(Self::default());
        }
        let cfg: Self =
            serde_json::from_slice(raw).map_err(|err| format!("invalid aa config JSON: {err}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates semantic constraints not expressible in JSON Schema alone.
    pub fn validate(&self) -> Result<(), String> {
        if self.server_endpoint.trim().is_empty() {
            return Err("server_endpoint must not be empty".to_string());
        }
        if self.edge_bind_addr.trim().is_empty() {
            return Err("edge_bind_addr must not be empty".to_string());
        }
        if !self.edge_endpoint.trim().starts_with("wss://") {
            return Err("edge_endpoint must use the wss:// scheme".to_string());
        }
        if self.connect_timeout_ms == 0 || self.request_timeout_ms == 0 {
            return Err("connect_timeout_ms and request_timeout_ms must be > 0".to_string());
        }
        if self.auth_mode == AaAuthMode::Oidc {
            let missing_issuer = self
                .issuer_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none();
            let missing_aud = self
                .audience
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none();
            let missing_client = self
                .client_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none();
            if missing_issuer || missing_aud || missing_client {
                return Err(
                    "auth_mode=oidc requires non-empty issuer_url, audience, and client_id"
                        .to_string(),
                );
            }
        }
        Ok(())
    }
}

/// Target-neutral command summary (mirrors `penguin_sdk::CommandSpec` for WASM).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PureCommandSummary {
    /// Command token (e.g. `"status"`, `"recall"`).
    pub name: String,
    /// One-line help summary.
    pub short: String,
    /// Whether this command is surfaced in `penguin-tray`.
    pub tray: bool,
}

/// Returns the static top-level command catalog in target-neutral form.
pub fn pure_command_summaries() -> Vec<PureCommandSummary> {
    vec![
        PureCommandSummary {
            name: "status".to_string(),
            short: "Show AA edge, mode, auth, and WaddleAI gRPC status".to_string(),
            tray: true,
        },
        PureCommandSummary {
            name: "recall".to_string(),
            short: "Search cross-session memories and DEV library notes".to_string(),
            tray: false,
        },
        PureCommandSummary {
            name: "note".to_string(),
            short: "Create or list workspace and session notes".to_string(),
            tray: false,
        },
        PureCommandSummary {
            name: "task".to_string(),
            short: "Manage worktree-shared Kanban tasks".to_string(),
            tray: false,
        },
        PureCommandSummary {
            name: "handoff".to_string(),
            short: "Create, list, or claim cross-harness agent handoffs".to_string(),
            tray: false,
        },
        PureCommandSummary {
            name: "graph".to_string(),
            short: "Query or scan top-level codebase and library graph".to_string(),
            tray: false,
        },
        PureCommandSummary {
            name: "hooks".to_string(),
            short: "Install, uninstall, check, or dispatch 5-harness hooks".to_string(),
            tray: true,
        },
        PureCommandSummary {
            name: "mcp".to_string(),
            short: "Run Code-Mode MCP discovery, batch execution, or stdio server".to_string(),
            tray: false,
        },
        PureCommandSummary {
            name: "lsp".to_string(),
            short: "Evaluate documents or run stdio LSP server".to_string(),
            tray: false,
        },
        PureCommandSummary {
            name: "auth".to_string(),
            short: "Manage AA bearer token (stdin/file only) and local attenuated JWTs".to_string(),
            tray: false,
        },
    ]
}

/// Returns the JSON Schema bytes for `<config_dir>/modules.d/aa.yaml`.
///
/// Deliberately forbids any secret/token fields (`additionalProperties: false`).
pub fn config_schema_bytes() -> Vec<u8> {
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "penguin-module-aa configuration",
        "description": "Configuration for the optional Agentic Assistant desktop module (modules.d/aa.yaml). Never store secrets or tokens here.",
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "server_endpoint": {
                "type": "string",
                "minLength": 1,
                "description": "WaddleAI AssistantService gRPC endpoint URL"
            },
            "edge_bind_addr": {
                "type": "string",
                "minLength": 1,
                "description": "Localhost IP:PORT bind address for the WSS+TLS+JWT edge server"
            },
            "edge_endpoint": {
                "type": "string",
                "pattern": "^wss://",
                "description": "Local wss:// endpoint URL for MCP, LSP, and hook clients"
            },
            "auth_mode": {
                "type": "string",
                "enum": ["local", "oidc"],
                "description": "Edge JWT authentication mode"
            },
            "issuer_url": {
                "type": ["string", "null"],
                "description": "OIDC issuer URL when auth_mode is oidc"
            },
            "audience": {
                "type": ["string", "null"],
                "description": "Expected JWT audience when auth_mode is oidc"
            },
            "client_id": {
                "type": ["string", "null"],
                "description": "OIDC client ID when auth_mode is oidc"
            },
            "modes": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "ea": { "type": "boolean" },
                    "tpm": { "type": "boolean" },
                    "dev": { "type": "boolean" }
                }
            },
            "code_mode": {
                "type": "boolean",
                "description": "Advertise compact Code-Mode MCP tools (aa_discover + aa_exec)"
            },
            "allow_non_loopback": {
                "type": "boolean",
                "description": "Explicit opt-in to bind the WSS edge server on a non-loopback IP"
            },
            "connect_timeout_ms": {
                "type": "integer",
                "minimum": 1,
                "description": "gRPC connect timeout in milliseconds"
            },
            "request_timeout_ms": {
                "type": "integer",
                "minimum": 1,
                "description": "gRPC/WSS request timeout in milliseconds"
            },
            "workspace_root": {
                "type": ["string", "null"],
                "description": "Optional workspace root path override"
            }
        }
    });
    serde_json::to_vec_pretty(&schema).expect("static JSON schema serialization cannot fail")
}

/// Masks a secret/token for safe display in CLI status and logs (`tok_****1234`).
pub fn mask_secret(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "<unset>".to_string();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 8 {
        return "****".to_string();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}****{suffix}")
}

/// Compact Code-Mode discovery catalog returned by `aa_discover`.
pub fn discover_catalog(query: Option<&str>) -> Value {
    let entries = vec![
        json!({
            "resource": "graph",
            "verbs": ["list", "search", "scan"],
            "mode": "dev",
            "summary": "Top-level codebase structure, crates/packages, and library graph"
        }),
        json!({
            "resource": "memory",
            "verbs": ["search", "list", "create", "update", "delete"],
            "mode": "ea+dev",
            "summary": "Cross-session preferences, facts, and DEV preferred-library notes"
        }),
        json!({
            "resource": "task",
            "verbs": ["list", "create", "update", "complete", "delete"],
            "mode": "tpm",
            "summary": "Worktree-shared Kanban tasks"
        }),
        json!({
            "resource": "note",
            "verbs": ["create", "list"],
            "mode": "ea+tpm",
            "summary": "Structured workspace and session notes"
        }),
        json!({
            "resource": "handoff",
            "verbs": ["list", "handoff", "claim"],
            "mode": "ea+tpm",
            "summary": "Cross-harness agent handoff packages"
        }),
        json!({
            "resource": "rule",
            "verbs": ["list", "create"],
            "mode": "tpm",
            "summary": "Architectural rules and doc watches"
        }),
        json!({
            "resource": "activity",
            "verbs": ["list"],
            "mode": "tpm",
            "summary": "Live cross-pane activity radar"
        }),
        json!({
            "resource": "status",
            "verbs": ["get", "update"],
            "mode": "all",
            "summary": "Toggle ea/tpm/dev modes or inspect edge status"
        }),
    ];

    let needle = query.map(str::trim).unwrap_or("").to_ascii_lowercase();
    let filtered: Vec<Value> = if needle.is_empty() {
        entries
    } else {
        entries
            .into_iter()
            .filter(|entry| entry.to_string().to_ascii_lowercase().contains(&needle))
            .collect()
    };

    json!({
        "api_version": SUPPORTED_API_VERSION,
        "batch_tool": "aa_exec",
        "max_batch_calls": MAX_MCP_BATCH_CALLS,
        "actions": filtered,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_passes_validation_and_schema() {
        let cfg = AaConfig::default();
        assert!(cfg.validate().is_ok());

        let schema_val: Value =
            serde_json::from_slice(&config_schema_bytes()).expect("valid schema JSON");
        let validator = jsonschema::validator_for(&schema_val).expect("schema compiles");
        let instance = serde_json::to_value(&cfg).expect("serialize default config");
        assert!(validator.is_valid(&instance));
    }

    #[test]
    fn schema_rejects_unknown_secret_fields() {
        let schema_val: Value =
            serde_json::from_slice(&config_schema_bytes()).expect("valid schema JSON");
        let validator = jsonschema::validator_for(&schema_val).expect("schema compiles");
        let bad = json!({ "bearer_token": "should-be-rejected" });
        assert!(!validator.is_valid(&bad));
    }

    #[test]
    fn mask_secret_never_leaks_full_value() {
        assert_eq!(mask_secret(""), "<unset>");
        assert_eq!(mask_secret("short"), "****");
        let masked = mask_secret("eyJhbGciOiJFUzI1NiJ9.payload.sig1234");
        assert_eq!(masked, "eyJh****1234");
        assert!(!masked.contains("payload"));
    }

    #[test]
    fn harness_parse_accepts_all_five_and_aliases() {
        assert_eq!(HarnessKind::parse("claude"), Some(HarnessKind::Claude));
        assert_eq!(HarnessKind::parse("codex"), Some(HarnessKind::Codex));
        assert_eq!(HarnessKind::parse("opencode"), Some(HarnessKind::Opencode));
        assert_eq!(HarnessKind::parse("agy"), Some(HarnessKind::Antigravity));
        assert_eq!(HarnessKind::parse("orca"), Some(HarnessKind::Orca));
        assert_eq!(HarnessKind::parse("unknown"), None);
    }

    #[test]
    fn discover_catalog_filters_by_query() {
        let all = discover_catalog(None);
        assert_eq!(all["actions"].as_array().unwrap().len(), 8);

        let graph = discover_catalog(Some("graph"));
        let actions = graph["actions"].as_array().unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0]["resource"], "graph");
    }
}
