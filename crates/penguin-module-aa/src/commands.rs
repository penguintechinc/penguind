//! Dynamic `pdcli` + `penguin-tray` command tree and dispatch handlers for
//! `penguin-module-aa`.
//!
//! # Token & Secret Hygiene
//!
//! `auth set-token` declares `max_args: 0` so clap rejects any literal token
//! passed in argv (shell history / `ps`). Tokens enter solely via piped stdin
//! (`penguin_cli_core::dispatch::apply_stdin_fallback`, delivered in `args[0]`)
//! or `--token-file <path>` (read daemon-side).

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use penguin_sdk::{CommandResult, CommandSpec, FlagSpec, FlagType, ModuleError};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::core::{HarnessKind, discover_catalog, mask_secret};
use crate::edge::auth::{DEFAULT_TENANT_PUBLIC_ID, SCOPE_ASSISTANT_READ, SCOPE_RULES_ADMIN};
use crate::edge::dto::{
    CreateHandoffHttpRequest, EvaluateDocumentHttpRequest, HookHttpRequest, MintEdgeTokenRequest,
    UniversalActionHttpRequest,
};
use crate::grpc_client::BEARER_TOKEN_SECRET_KEY;
use crate::hooks::{InstallHarnessTarget, hooks_status, install_hooks, uninstall_hooks};
use crate::lsp::{GrpcLspBackend, LspDispatcher};
use crate::mcp::{AaExecBatchRequest, GrpcMcpBackend, McpDispatcher};
use crate::module::AaModule;

fn json_flag() -> FlagSpec {
    FlagSpec {
        name: "json".to_string(),
        shorthand: String::new(),
        usage: "Emit machine-readable JSON output".to_string(),
        default: "false".to_string(),
        flag_type: FlagType::Bool,
    }
}

fn string_flag(name: &str, usage: &str) -> FlagSpec {
    FlagSpec {
        name: name.to_string(),
        shorthand: String::new(),
        usage: usage.to_string(),
        default: String::new(),
        flag_type: FlagType::String,
    }
}

fn int_flag(name: &str, usage: &str, default: &str) -> FlagSpec {
    FlagSpec {
        name: name.to_string(),
        shorthand: String::new(),
        usage: usage.to_string(),
        default: default.to_string(),
        flag_type: FlagType::Int,
    }
}

/// Declares the complete `penguin aa ...` command tree for `pdcli` and `penguin-tray`.
pub fn command_tree() -> Vec<CommandSpec> {
    vec![
        CommandSpec {
            name: "status".to_string(),
            use_line: "status".to_string(),
            short: "Show AA edge, modes, auth, and WaddleAI gRPC status".to_string(),
            flags: vec![json_flag()],
            tray: true,
            ..Default::default()
        },
        CommandSpec {
            name: "recall".to_string(),
            use_line: "recall <query>".to_string(),
            short: "Search cross-session memories and DEV library notes".to_string(),
            flags: vec![
                json_flag(),
                int_flag("limit", "Maximum results to return", "10"),
                string_flag("domain", "Optional domain filter (ea, tpm, dev)"),
            ],
            min_args: 1,
            max_args: -1,
            ..Default::default()
        },
        CommandSpec {
            name: "note".to_string(),
            use_line: "note".to_string(),
            short: "Create or list structured workspace/session notes".to_string(),
            subcommands: vec![
                CommandSpec {
                    name: "create".to_string(),
                    use_line: "create <title>".to_string(),
                    short: "Create a new note".to_string(),
                    flags: vec![
                        json_flag(),
                        string_flag("body", "Note body text"),
                        string_flag("domain", "Note domain (ea, tpm, dev)"),
                    ],
                    min_args: 1,
                    max_args: -1,
                    ..Default::default()
                },
                CommandSpec {
                    name: "list".to_string(),
                    use_line: "list".to_string(),
                    short: "List recent notes".to_string(),
                    flags: vec![json_flag(), int_flag("limit", "Maximum notes", "20")],
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        CommandSpec {
            name: "task".to_string(),
            use_line: "task".to_string(),
            short: "Manage worktree-shared Kanban tasks".to_string(),
            subcommands: vec![
                CommandSpec {
                    name: "list".to_string(),
                    use_line: "list".to_string(),
                    short: "List Kanban tasks".to_string(),
                    flags: vec![
                        json_flag(),
                        string_flag("status", "Filter by task status"),
                        int_flag("limit", "Maximum tasks", "20"),
                    ],
                    ..Default::default()
                },
                CommandSpec {
                    name: "create".to_string(),
                    use_line: "create <title>".to_string(),
                    short: "Create a Kanban task".to_string(),
                    flags: vec![
                        json_flag(),
                        string_flag("body", "Task description"),
                        string_flag("priority", "Priority (low, medium, high, critical)"),
                    ],
                    min_args: 1,
                    max_args: -1,
                    ..Default::default()
                },
                CommandSpec {
                    name: "complete".to_string(),
                    use_line: "complete <task-id>".to_string(),
                    short: "Mark a Kanban task complete".to_string(),
                    flags: vec![json_flag()],
                    min_args: 1,
                    max_args: 1,
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        CommandSpec {
            name: "handoff".to_string(),
            use_line: "handoff".to_string(),
            short: "Create or list cross-harness agent handoffs".to_string(),
            subcommands: vec![
                CommandSpec {
                    name: "create".to_string(),
                    use_line: "create <title>".to_string(),
                    short: "Create a structured context handoff".to_string(),
                    flags: vec![
                        json_flag(),
                        string_flag("summary", "Handoff summary"),
                        string_flag("to-harness", "Target harness"),
                    ],
                    min_args: 1,
                    max_args: -1,
                    ..Default::default()
                },
                CommandSpec {
                    name: "list".to_string(),
                    use_line: "list".to_string(),
                    short: "List active handoffs".to_string(),
                    flags: vec![json_flag()],
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        CommandSpec {
            name: "graph".to_string(),
            use_line: "graph".to_string(),
            short: "Query or scan top-level codebase and library graph".to_string(),
            subcommands: vec![
                CommandSpec {
                    name: "search".to_string(),
                    use_line: "search <query>".to_string(),
                    short: "Search the codebase/library graph".to_string(),
                    flags: vec![json_flag(), int_flag("limit", "Maximum results", "15")],
                    min_args: 1,
                    max_args: -1,
                    ..Default::default()
                },
                CommandSpec {
                    name: "scan".to_string(),
                    use_line: "scan".to_string(),
                    short: "Trigger a codebase/library graph scan".to_string(),
                    flags: vec![json_flag()],
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        CommandSpec {
            name: "hooks".to_string(),
            use_line: "hooks".to_string(),
            short: "Install, uninstall, check, or dispatch 5-harness hooks".to_string(),
            subcommands: vec![
                CommandSpec {
                    name: "install".to_string(),
                    use_line: "install".to_string(),
                    short: "Install AA hooks across supported harnesses with backups".to_string(),
                    flags: vec![
                        json_flag(),
                        string_flag(
                            "harness",
                            "Target harness (all|claude|codex|opencode|antigravity|orca)",
                        ),
                        string_flag("target-home", "Override target home directory"),
                    ],
                    tray: true,
                    ..Default::default()
                },
                CommandSpec {
                    name: "uninstall".to_string(),
                    use_line: "uninstall".to_string(),
                    short: "Remove AA hooks without clobbering user settings".to_string(),
                    flags: vec![
                        json_flag(),
                        string_flag(
                            "harness",
                            "Target harness (all|claude|codex|opencode|antigravity|orca)",
                        ),
                        string_flag("target-home", "Override target home directory"),
                    ],
                    tray: true,
                    ..Default::default()
                },
                CommandSpec {
                    name: "status".to_string(),
                    use_line: "status".to_string(),
                    short: "Report hook install status across all 5 harnesses".to_string(),
                    flags: vec![
                        json_flag(),
                        string_flag("target-home", "Override target home directory"),
                    ],
                    ..Default::default()
                },
                CommandSpec {
                    name: "dispatch".to_string(),
                    use_line: "dispatch".to_string(),
                    short: "Dispatch a single harness hook JSON event from stdin".to_string(),
                    flags: vec![
                        json_flag(),
                        string_flag("harness", "Harness name"),
                        string_flag("event", "Hook event name"),
                    ],
                    min_args: 0,
                    max_args: 0,
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        CommandSpec {
            name: "mcp".to_string(),
            use_line: "mcp".to_string(),
            short: "Code-Mode MCP discovery and batch execution".to_string(),
            subcommands: vec![
                CommandSpec {
                    name: "discover".to_string(),
                    use_line: "discover [query]".to_string(),
                    short: "List Code-Mode MCP resources and verbs".to_string(),
                    flags: vec![json_flag()],
                    min_args: 0,
                    max_args: 1,
                    ..Default::default()
                },
                CommandSpec {
                    name: "exec".to_string(),
                    use_line: "exec".to_string(),
                    short: "Execute a JSON batch of 1..=16 aa_exec calls from stdin".to_string(),
                    flags: vec![json_flag()],
                    min_args: 0,
                    max_args: 0,
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        CommandSpec {
            name: "lsp".to_string(),
            use_line: "lsp".to_string(),
            short: "Evaluate documents or handle LSP JSON-RPC messages".to_string(),
            subcommands: vec![
                CommandSpec {
                    name: "eval".to_string(),
                    use_line: "eval <file-path>".to_string(),
                    short: "Evaluate a file for AA diagnostics and doc-watch alerts".to_string(),
                    flags: vec![json_flag(), string_flag("language", "Editor language ID")],
                    min_args: 1,
                    max_args: 1,
                    ..Default::default()
                },
                CommandSpec {
                    name: "message".to_string(),
                    use_line: "message".to_string(),
                    short: "Dispatch one LSP JSON-RPC message from stdin".to_string(),
                    flags: vec![json_flag()],
                    min_args: 0,
                    max_args: 0,
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        CommandSpec {
            name: "auth".to_string(),
            use_line: "auth".to_string(),
            short: "Manage AA bearer token (stdin/file only) and local edge JWTs".to_string(),
            subcommands: vec![
                CommandSpec {
                    name: "set-token".to_string(),
                    use_line: "set-token".to_string(),
                    short: "Store WaddleAI bearer JWT from stdin or --token-file (never argv)"
                        .to_string(),
                    flags: vec![
                        json_flag(),
                        string_flag("token-file", "Path to file containing the bearer token"),
                    ],
                    // Strictly zero positional args so tokens never enter shell history or ps.
                    min_args: 0,
                    max_args: 0,
                    ..Default::default()
                },
                CommandSpec {
                    name: "status".to_string(),
                    use_line: "status".to_string(),
                    short: "Show whether a bearer token is configured (masked hint only)"
                        .to_string(),
                    flags: vec![json_flag()],
                    ..Default::default()
                },
                CommandSpec {
                    name: "mint".to_string(),
                    use_line: "mint".to_string(),
                    short: "Mint a short-lived local-mode attenuated edge JWT".to_string(),
                    flags: vec![
                        json_flag(),
                        string_flag("subject", "Subject claim for the minted token"),
                        string_flag("scopes", "Space- or comma-separated scopes"),
                        int_flag("ttl", "Token TTL in seconds (60..=86400)", "3600"),
                    ],
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
    ]
}

/// Executes a dispatched `penguin aa ...` command.
pub async fn dispatch(
    module: &AaModule,
    path: &[String],
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let parts: Vec<&str> = path.iter().map(String::as_str).collect();
    match parts.as_slice() {
        ["status"] => cmd_status(module, flags).await,
        ["recall"] => cmd_recall(module, flags, args).await,
        ["note", "create"] => cmd_universal(module, "note", "create", flags, args).await,
        ["note", "list"] => cmd_universal(module, "note", "list", flags, args).await,
        ["task", "list"] => cmd_universal(module, "task", "list", flags, args).await,
        ["task", "create"] => cmd_universal(module, "task", "create", flags, args).await,
        ["task", "complete"] => cmd_task_complete(module, flags, args).await,
        ["handoff", "create"] => cmd_handoff_create(module, flags, args).await,
        ["handoff", "list"] => cmd_universal(module, "handoff", "list", flags, args).await,
        ["graph", "search"] => cmd_universal(module, "graph", "search", flags, args).await,
        ["graph", "scan"] => cmd_universal(module, "graph", "scan", flags, args).await,
        ["hooks", "install"] => cmd_hooks_install(module, flags),
        ["hooks", "uninstall"] => cmd_hooks_uninstall(module, flags),
        ["hooks", "status"] => cmd_hooks_status(module, flags),
        ["hooks", "dispatch"] => cmd_hooks_dispatch(module, flags, args).await,
        ["mcp", "discover"] => cmd_mcp_discover(module, args),
        ["mcp", "exec"] => cmd_mcp_exec(module, args).await,
        ["lsp", "eval"] => cmd_lsp_eval(module, flags, args).await,
        ["lsp", "message"] => cmd_lsp_message(module, args).await,
        ["auth", "set-token"] => cmd_auth_set_token(module, flags, args).await,
        ["auth", "status"] => cmd_auth_status(module).await,
        ["auth", "mint"] => cmd_auth_mint(module, flags),
        _ => Err(ModuleError::new(format!(
            "unknown aa command: {}",
            path.join(" ")
        ))),
    }
}

fn ok_json(human: String, payload: &Value) -> Result<CommandResult, ModuleError> {
    let json_bytes = serde_json::to_vec(payload)
        .map_err(|err| ModuleError::new(format!("JSON encode failed: {err}")))?;
    Ok(CommandResult {
        output: human,
        json: json_bytes,
        exit_code: 0,
    })
}

async fn cmd_status(
    module: &AaModule,
    _flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let running = module.is_running();
    let cfg = module.config();
    let token_hint = module.masked_bearer_token().await;
    let edge_url = module.active_edge_url();
    let modes = module.current_modes();

    let payload = json!({
        "module": crate::core::MODULE_NAME,
        "running": running,
        "server_endpoint": cfg.server_endpoint,
        "edge_endpoint": edge_url.as_deref().unwrap_or(&cfg.edge_endpoint),
        "auth_mode": cfg.auth_mode.as_str(),
        "bearer_token": token_hint,
        "modes": modes,
        "code_mode": cfg.code_mode,
    });
    let human = format!(
        "aa: running={running} edge={} auth={} token={token_hint} modes=ea:{},tpm:{},dev:{}",
        edge_url.as_deref().unwrap_or(&cfg.edge_endpoint),
        cfg.auth_mode.as_str(),
        modes.ea,
        modes.tpm,
        modes.dev
    );
    ok_json(human, &payload)
}

async fn cmd_recall(
    module: &AaModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let query = args.join(" ");
    if query.trim().is_empty() {
        return Err(ModuleError::new("recall requires a non-empty query"));
    }
    let limit = flags
        .get("limit")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(10);
    let req = UniversalActionHttpRequest {
        resource: "memory".to_string(),
        verb: "search".to_string(),
        query: Some(query),
        domain: flags.get("domain").cloned().filter(|s| !s.is_empty()),
        limit: Some(limit),
        ..Default::default()
    };
    run_universal_action(module, &req).await
}

async fn cmd_universal(
    module: &AaModule,
    resource: &str,
    verb: &str,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let joined = args.join(" ");
    let req = UniversalActionHttpRequest {
        resource: resource.to_string(),
        verb: verb.to_string(),
        query: (verb == "search" && !joined.is_empty()).then(|| joined.clone()),
        title: (verb == "create" && !joined.is_empty()).then(|| joined.clone()),
        body: flags.get("body").cloned().filter(|s| !s.is_empty()),
        domain: flags.get("domain").cloned().filter(|s| !s.is_empty()),
        status: flags.get("status").cloned().filter(|s| !s.is_empty()),
        priority: flags.get("priority").cloned().filter(|s| !s.is_empty()),
        limit: flags.get("limit").and_then(|s| s.parse::<u32>().ok()),
        ..Default::default()
    };
    run_universal_action(module, &req).await
}

async fn cmd_task_complete(
    module: &AaModule,
    _flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let Some(id) = args.first().filter(|s| !s.trim().is_empty()) else {
        return Err(ModuleError::new("task complete requires <task-id>"));
    };
    let req = UniversalActionHttpRequest {
        resource: "task".to_string(),
        verb: "complete".to_string(),
        target_id: Some(id.clone()),
        ..Default::default()
    };
    run_universal_action(module, &req).await
}

async fn run_universal_action(
    module: &AaModule,
    req: &UniversalActionHttpRequest,
) -> Result<CommandResult, ModuleError> {
    match module.grpc_client().universal_action(req).await {
        Ok(resp) => {
            let val = serde_json::to_value(&resp)
                .map_err(|err| ModuleError::new(format!("JSON encode failed: {err}")))?;
            ok_json(resp.summary, &val)
        }
        Err(err) if err.is_unavailable() => {
            let val = json!({
                "ok": false,
                "degraded": true,
                "resource": req.resource,
                "verb": req.verb,
                "error": err.to_string(),
            });
            Ok(CommandResult {
                output: format!("WaddleAI gRPC unavailable (offline): {err}"),
                json: serde_json::to_vec(&val).unwrap_or_default(),
                exit_code: 1,
            })
        }
        Err(err) => Err(ModuleError::new(err.to_string())),
    }
}

async fn cmd_handoff_create(
    module: &AaModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let title = args.join(" ");
    if title.trim().is_empty() {
        return Err(ModuleError::new("handoff create requires <title>"));
    }
    let req = CreateHandoffHttpRequest {
        title: title.clone(),
        summary: flags.get("summary").cloned().unwrap_or_default(),
        to_harness: flags.get("to-harness").cloned().filter(|s| !s.is_empty()),
        ..Default::default()
    };
    match module.grpc_client().create_handoff(&req).await {
        Ok(resp) => {
            let val = serde_json::to_value(&resp)
                .map_err(|err| ModuleError::new(format!("JSON encode failed: {err}")))?;
            ok_json(
                format!("handoff created: {} ({})", resp.title, resp.handoff_id),
                &val,
            )
        }
        Err(err) if err.is_unavailable() => {
            let val =
                json!({ "ok": false, "degraded": true, "title": title, "error": err.to_string() });
            Ok(CommandResult {
                output: format!("WaddleAI gRPC unavailable (offline): {err}"),
                json: serde_json::to_vec(&val).unwrap_or_default(),
                exit_code: 1,
            })
        }
        Err(err) => Err(ModuleError::new(err.to_string())),
    }
}

fn resolve_target_home(
    module: &AaModule,
    flags: &HashMap<String, String>,
) -> Result<PathBuf, ModuleError> {
    if let Some(raw) = flags.get("target-home").filter(|s| !s.trim().is_empty()) {
        return Ok(PathBuf::from(raw));
    }
    if let Some(override_dir) = module.hook_target_dir_override() {
        return Ok(override_dir.to_path_buf());
    }
    dirs::home_dir().ok_or_else(|| ModuleError::new("could not resolve user home directory"))
}

fn parse_harness_target(
    flags: &HashMap<String, String>,
) -> Result<InstallHarnessTarget, ModuleError> {
    let raw = flags.get("harness").map(String::as_str).unwrap_or("all");
    InstallHarnessTarget::parse(raw)
        .ok_or_else(|| ModuleError::new(format!("unknown harness target {raw:?}")))
}

fn cmd_hooks_install(
    module: &AaModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let home = resolve_target_home(module, flags)?;
    let target = parse_harness_target(flags)?;
    let report = install_hooks(&home, target).map_err(|e| ModuleError::new(e.to_string()))?;
    let val = serde_json::to_value(&report)
        .map_err(|err| ModuleError::new(format!("JSON encode failed: {err}")))?;
    ok_json(
        format!("installed hooks: {}", report.updated.join(", ")),
        &val,
    )
}

fn cmd_hooks_uninstall(
    module: &AaModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let home = resolve_target_home(module, flags)?;
    let target = parse_harness_target(flags)?;
    let report = uninstall_hooks(&home, target).map_err(|e| ModuleError::new(e.to_string()))?;
    let val = serde_json::to_value(&report)
        .map_err(|err| ModuleError::new(format!("JSON encode failed: {err}")))?;
    ok_json(
        format!("uninstalled hooks: {}", report.updated.join(", ")),
        &val,
    )
}

fn cmd_hooks_status(
    module: &AaModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let home = resolve_target_home(module, flags)?;
    let statuses = hooks_status(&home);
    let installed_count = statuses.iter().filter(|s| s.installed).count();
    let val = json!({ "harnesses": statuses, "installed_count": installed_count });
    ok_json(
        format!("hooks installed: {installed_count}/{}", statuses.len()),
        &val,
    )
}

async fn cmd_hooks_dispatch(
    module: &AaModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let harness_label = flags
        .get("harness")
        .and_then(|h| HarnessKind::parse(h))
        .unwrap_or(HarnessKind::Claude)
        .as_str()
        .to_string();
    let raw_payload = args.first().map(String::as_str).unwrap_or("{}");
    let mut req: HookHttpRequest = serde_json::from_str(raw_payload)
        .map_err(|err| ModuleError::new(format!("invalid hook JSON payload: {err}")))?;
    if req.harness.is_none() {
        req.harness = Some(harness_label.clone());
    }
    if req.hook_event.trim().is_empty()
        && let Some(ev) = flags.get("event")
    {
        req.hook_event = ev.clone();
    }
    let event_label = if req.hook_event.is_empty() {
        "unknown".to_string()
    } else {
        req.hook_event.clone()
    };

    match module.grpc_client().handle_hook(&req).await {
        Ok(resp) => {
            let outcome = if resp.allow { "allow" } else { "block" };
            module
                .metrics()
                .hook_dispatches_total
                .with_label_values(&[&harness_label, &event_label, outcome])
                .inc();
            let val = serde_json::to_value(&resp)
                .map_err(|err| ModuleError::new(format!("JSON encode failed: {err}")))?;
            Ok(CommandResult {
                output: resp
                    .block_reason
                    .unwrap_or_else(|| format!("hook {event_label}: {outcome}")),
                json: serde_json::to_vec(&val).unwrap_or_default(),
                exit_code: if resp.allow { 0 } else { 2 },
            })
        }
        Err(err) if err.is_unavailable() => {
            module
                .metrics()
                .hook_dispatches_total
                .with_label_values(&[&harness_label, &event_label, "degraded"])
                .inc();
            let val = json!({
                "allow": true,
                "degraded": true,
                "warning": format!("WaddleAI gRPC offline: {err}")
            });
            ok_json(
                format!("hook {event_label}: degraded allow (offline)"),
                &val,
            )
        }
        Err(err) => {
            module
                .metrics()
                .hook_dispatches_total
                .with_label_values(&[&harness_label, &event_label, "error"])
                .inc();
            Err(ModuleError::new(err.to_string()))
        }
    }
}

fn cmd_mcp_discover(module: &AaModule, args: &[String]) -> Result<CommandResult, ModuleError> {
    let query = args.first().map(String::as_str);
    let catalog = discover_catalog(query);
    module
        .metrics()
        .mcp_calls_total
        .with_label_values(&["aa_discover", "ok"])
        .inc();
    ok_json("Code-Mode MCP catalog".to_string(), &catalog)
}

async fn cmd_mcp_exec(module: &AaModule, args: &[String]) -> Result<CommandResult, ModuleError> {
    let raw = args
        .first()
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ModuleError::new("mcp exec expects a JSON batch on stdin"))?;
    let batch: AaExecBatchRequest = serde_json::from_str(raw)
        .map_err(|err| ModuleError::new(format!("invalid aa_exec batch JSON: {err}")))?;
    let backend = Arc::new(GrpcMcpBackend::new(module.grpc_client()));
    let dispatcher = McpDispatcher::new(
        backend,
        module.config().code_mode,
        Some(module.metrics().clone()),
    );
    let result = dispatcher
        .execute_batch(batch)
        .await
        .map_err(|err| ModuleError::new(err.to_string()))?;
    ok_json(format!("executed {} MCP calls", result["count"]), &result)
}

async fn cmd_lsp_eval(
    module: &AaModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let Some(file_path) = args.first().filter(|s| !s.trim().is_empty()) else {
        return Err(ModuleError::new("lsp eval requires <file-path>"));
    };
    let content = fs::read_to_string(file_path)
        .map_err(|err| ModuleError::new(format!("failed reading {file_path}: {err}")))?;
    let sha = hex::encode(Sha256::digest(content.as_bytes()));
    let req = EvaluateDocumentHttpRequest {
        api_version: crate::core::SUPPORTED_API_VERSION.to_string(),
        context: None,
        file_path: file_path.clone(),
        language_id: flags
            .get("language")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "plaintext".to_string()),
        content,
        content_sha256: sha,
        include_hover: false,
        cursor_line: 0,
        cursor_character: 0,
        include_code_actions: true,
        check_doc_watches: true,
    };
    match module.grpc_client().evaluate_document(&req).await {
        Ok(resp) => {
            let val = serde_json::to_value(&resp)
                .map_err(|err| ModuleError::new(format!("JSON encode failed: {err}")))?;
            ok_json(
                format!("{}: {} diagnostics", resp.file_path, resp.diagnostics.len()),
                &val,
            )
        }
        Err(err) if err.is_unavailable() => {
            let val = json!({
                "file_path": file_path,
                "diagnostics": [],
                "degraded": true,
                "error": err.to_string(),
            });
            ok_json(format!("{file_path}: degraded (WaddleAI offline)"), &val)
        }
        Err(err) => Err(ModuleError::new(err.to_string())),
    }
}

async fn cmd_lsp_message(module: &AaModule, args: &[String]) -> Result<CommandResult, ModuleError> {
    let raw = args
        .first()
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ModuleError::new("lsp message expects a JSON-RPC object on stdin"))?;
    let msg: Value = serde_json::from_str(raw)
        .map_err(|err| ModuleError::new(format!("invalid LSP JSON-RPC payload: {err}")))?;
    let workspace = module.config().workspace_root.clone().unwrap_or_default();
    let backend = Arc::new(GrpcLspBackend::new(module.grpc_client()));
    let mut dispatcher = LspDispatcher::new(workspace, backend);
    let replies = dispatcher.handle_message(&msg).await;
    let val = json!({ "messages": replies });
    ok_json(
        format!("dispatched LSP message ({} replies)", replies.len()),
        &val,
    )
}

async fn cmd_auth_set_token(
    module: &AaModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let token = if let Some(path) = flags.get("token-file").filter(|s| !s.trim().is_empty()) {
        fs::read_to_string(path)
            .map_err(|err| ModuleError::new(format!("failed reading token-file {path}: {err}")))?
    } else if let Some(stdin_val) = args.first() {
        stdin_val.clone()
    } else {
        return Err(ModuleError::new(
            "provide the bearer token via stdin (`printf '%s' \"$TOKEN\" | penguin aa auth set-token`) or --token-file <path>",
        ));
    };

    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err(ModuleError::new("bearer token must not be empty"));
    }

    module
        .host()
        .secrets()
        .set(BEARER_TOKEN_SECRET_KEY, trimmed.as_bytes())
        .await
        .map_err(|err| ModuleError::new(format!("failed storing bearer token: {err}")))?;

    let masked = mask_secret(trimmed);
    module
        .host()
        .logger()
        .info("updated AA bearer token", &[("token", &masked)]);

    let val = json!({ "ok": true, "token": masked });
    ok_json(format!("AA bearer token stored ({masked})"), &val)
}

async fn cmd_auth_status(module: &AaModule) -> Result<CommandResult, ModuleError> {
    let masked = module.masked_bearer_token().await;
    let configured = masked != "<unset>";
    let val = json!({ "configured": configured, "token": masked });
    ok_json(format!("bearer token: {masked}"), &val)
}

fn cmd_auth_mint(
    module: &AaModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let tenant = uuid::Uuid::parse_str(DEFAULT_TENANT_PUBLIC_ID)
        .expect("static default tenant UUID is valid");
    let auth = module.authenticator();
    let (admin_tok, _) = auth
        .mint_local_token(
            "local-operator",
            tenant,
            vec![],
            vec![
                SCOPE_ASSISTANT_READ.to_string(),
                crate::edge::SCOPE_ASSISTANT_WRITE.to_string(),
                SCOPE_RULES_ADMIN.to_string(),
            ],
            vec![],
            300,
        )
        .map_err(|err| ModuleError::new(err.to_string()))?;
    let caller = auth
        .authenticate_token(&admin_tok)
        .map_err(|err| ModuleError::new(err.to_string()))?;

    let scopes: Vec<String> = flags
        .get("scopes")
        .map(|raw| {
            raw.split(|c: char| c == ',' || c.is_whitespace())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| vec![SCOPE_ASSISTANT_READ.to_string()]);

    let ttl_secs = flags
        .get("ttl")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(3_600);

    let minted = auth
        .mint_attenuated_token(
            &caller,
            &MintEdgeTokenRequest {
                subject: flags.get("subject").cloned().filter(|s| !s.is_empty()),
                scopes,
                teams: vec![],
                ttl_secs: Some(ttl_secs),
            },
        )
        .map_err(|err| ModuleError::new(err.to_string()))?;

    let val = serde_json::to_value(&minted)
        .map_err(|err| ModuleError::new(format!("JSON encode failed: {err}")))?;
    ok_json(
        format!(
            "minted attenuated edge JWT for {} (scopes: {}, exp: {})",
            minted.subject,
            minted.scopes.join(" "),
            minted.expires_at_unix
        ),
        &val,
    )
}
