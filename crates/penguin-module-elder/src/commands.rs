//! CLI command tree and dispatch handlers for `pdcli elder ...`.
//!
//! Security invariants:
//! - Session tokens never appear in output, JSON, errors or logs; the only
//!   credential-adjacent value shown is the one-time IdP authorization URL
//!   `login` must hand to the user.
//! - The tenant is never a flag or request parameter: Elder derives it from
//!   the JWT.

use std::collections::HashMap;

use elder_client::models::{Issue, IssueQuery};
use elder_client::{ElderError, Principal};
use penguin_sdk::{CommandResult, CommandSpec, FlagSpec, FlagType, ModuleError};
use serde::Serialize;
use serde_json::json;

use crate::core::{flag_bool, flag_non_empty, wants_json};
use crate::login::{self, LoginParams};
use crate::module::ElderModule;

/// Largest page size Elder accepts (`validate_pagination_params`).
const MAX_PER_PAGE: u32 = 1000;

/// Builds a flag spec of the given type with an empty default (bool: false).
fn flag(name: &str, usage: &str, flag_type: FlagType) -> FlagSpec {
    let default = if flag_type == FlagType::Bool {
        "false"
    } else {
        ""
    };
    FlagSpec {
        name: name.to_string(),
        shorthand: String::new(),
        usage: usage.to_string(),
        flag_type,
        default: default.to_string(),
    }
}

/// The shared `--json` output flag.
fn json_flag() -> FlagSpec {
    flag("json", "Output machine-readable JSON", FlagType::Bool)
}

/// Builds a leaf command spec with positional-argument bounds.
fn leaf(
    name: &str,
    use_line: &str,
    short: &str,
    (min_args, max_args): (i32, i32),
    flags: Vec<FlagSpec>,
) -> CommandSpec {
    CommandSpec {
        name: name.to_string(),
        use_line: use_line.to_string(),
        short: short.to_string(),
        flags,
        min_args,
        max_args,
        ..Default::default()
    }
}

/// Declares the complete `pdcli elder` command tree.
pub fn command_tree() -> Vec<CommandSpec> {
    vec![
        leaf(
            "status",
            "status",
            "Show Elder reachability, session and login state",
            (0, 0),
            vec![json_flag()],
        ),
        leaf(
            "login",
            "login",
            "Start an OIDC browser login (prints the URL to open)",
            (0, 0),
            vec![
                flag(
                    "idp-id",
                    "OIDC IdP configuration id (default: config idp_id)",
                    FlagType::Int,
                ),
                json_flag(),
            ],
        ),
        leaf(
            "whoami",
            "whoami",
            "Show the signed-in Elder user",
            (0, 0),
            vec![json_flag()],
        ),
        leaf(
            "issues",
            "issues",
            "List issues assigned to you (or all, with --all)",
            (0, 0),
            vec![
                flag(
                    "status",
                    "Filter by status (open, in_progress, closed, ...)",
                    FlagType::String,
                ),
                flag(
                    "priority",
                    "Filter by priority (low, medium, high, critical)",
                    FlagType::String,
                ),
                flag(
                    "assignee-id",
                    "Filter by this assignee id instead of yourself",
                    FlagType::Int,
                ),
                flag("all", "Do not filter by assignee", FlagType::Bool),
                flag("page", "1-based page number", FlagType::Int),
                flag("per-page", "Page size (1-1000)", FlagType::Int),
                json_flag(),
            ],
        ),
        leaf(
            "issue",
            "issue <id>",
            "Show one issue",
            (1, 1),
            vec![json_flag()],
        ),
    ]
}

/// Routes a command path to its handler.
pub async fn dispatch(
    module: &ElderModule,
    path: &[String],
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let parts: Vec<&str> = path.iter().map(String::as_str).collect();
    match parts.as_slice() {
        ["status"] => cmd_status(module, flags).await,
        ["login"] => cmd_login(module, flags).await,
        ["whoami"] => cmd_whoami(module, flags).await,
        ["issues"] => cmd_issues(module, flags).await,
        ["issue"] => cmd_issue(module, flags, args).await,
        _ => Err(ModuleError::new(format!(
            "unknown elder command: {}",
            path.join(" ")
        ))),
    }
}

/// Parses an optional integer flag, erroring on malformed input.
fn flag_i64(flags: &HashMap<String, String>, name: &str) -> Result<Option<i64>, ModuleError> {
    match flag_non_empty(flags, name) {
        Some(raw) => raw
            .parse::<i64>()
            .map(Some)
            .map_err(|_| ModuleError::new(format!("--{name} must be an integer, got '{raw}'"))),
        None => Ok(None),
    }
}

/// Parses an optional `u32` flag within `min..=max`.
fn flag_u32(
    flags: &HashMap<String, String>,
    name: &str,
    (min, max): (u32, u32),
) -> Result<Option<u32>, ModuleError> {
    let Some(raw) = flag_non_empty(flags, name) else {
        return Ok(None);
    };
    match raw.parse::<u32>() {
        Ok(v) if (min..=max).contains(&v) => Ok(Some(v)),
        _ => Err(ModuleError::new(format!(
            "--{name} must be an integer between {min} and {max}, got '{raw}'"
        ))),
    }
}

/// Renders `value` as JSON (`--json`) or the given human text, exit code 0.
fn render<T: Serialize>(
    flags: &HashMap<String, String>,
    value: &T,
    human: String,
) -> Result<CommandResult, ModuleError> {
    let json = serde_json::to_vec(value)
        .map_err(|err| ModuleError::new(format!("serialize command JSON: {err}")))?;
    let output = if wants_json(flags) {
        serde_json::to_string_pretty(value)
            .map_err(|err| ModuleError::new(format!("format command JSON: {err}")))?
    } else {
        human
    };
    Ok(CommandResult {
        output,
        json,
        exit_code: 0,
    })
}

/// Maps a client error to a user-facing module error (never carries tokens).
fn api_error(err: ElderError) -> ModuleError {
    ModuleError::new(err.to_string())
}

/// `status`: live server probe plus the local session and login state.
async fn cmd_status(
    module: &ElderModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let server = module.call(module.client().status()).await;
    let session = module.client().session().await.map_err(api_error)?;
    let login_phase = module.login().phase();
    let session_json = match &session {
        Some(s) => json!({
            "logged_in": true,
            "principal": s.principal.map(Principal::as_str),
            "expires_at": s.expires_at,
            "access_expired": s.access_expired,
        }),
        None => json!({ "logged_in": false }),
    };
    let login_failure = match &login_phase {
        crate::login::LoginPhase::Failed(reason) => Some(reason.clone()),
        _ => None,
    };
    let (server_json, server_line, exit_code) = match &server {
        Ok(s) => (
            json!({"reachable": true, "status": s.status, "version": s.version, "environment": s.environment}),
            format!(
                "server: {} (v{}, {})",
                s.status,
                s.version,
                s.environment.as_deref().unwrap_or("-")
            ),
            0,
        ),
        Err(err) => (
            json!({"reachable": false, "error": err.to_string()}),
            format!("server: unreachable ({err})"),
            1,
        ),
    };
    let payload = json!({
        "config": module.config().view(),
        "server": server_json,
        "session": session_json,
        "login": {"phase": login_phase.label(), "failure": login_failure},
    });
    let mut lines = vec![
        format!("base_url: {}", module.config().view().base_url),
        server_line,
    ];
    lines.push(match &session {
        Some(s) if s.access_expired => {
            "session: logged in (access token expired; refreshes on next call)".to_string()
        }
        Some(s) => format!(
            "session: logged in ({})",
            s.principal.map_or("unknown principal", Principal::as_str)
        ),
        None => "session: not logged in".to_string(),
    });
    lines.push(match &login_failure {
        Some(reason) => format!("login: failed ({reason})"),
        None => format!("login: {}", login_phase.label()),
    });
    let mut result = render(flags, &payload, lines.join("\n"))?;
    result.exit_code = exit_code;
    Ok(result)
}

/// `login`: starts the loopback OIDC login and returns the URL to open.
async fn cmd_login(
    module: &ElderModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let idp_id = match flag_i64(flags, "idp-id")?.or(module.config().idp_id) {
        Some(id) if id >= 1 => id,
        Some(_) => return Err(ModuleError::new("--idp-id must be >= 1")),
        None => {
            return Err(ModuleError::new(
                "no OIDC IdP selected: pass --idp-id <id> or set `idp_id` in the elder config",
            ));
        }
    };
    let cfg = module.config();
    let started = login::begin(
        module.client().clone(),
        module.login().clone(),
        module.host().logger(),
        LoginParams {
            idp_id,
            port: cfg.login_port,
            timeout: std::time::Duration::from_secs(cfg.login_timeout_secs),
        },
    )
    .await?;
    let payload = json!({
        "authorization_url": started.authorization_url,
        "redirect_uri": started.redirect_uri,
        "expires_in_secs": started.expires_in_secs,
    });
    let human = format!(
        "Open this URL in a browser to sign in (valid for {}s):\n{}\n\n\
         The browser will return to {}; run `elder status` to confirm the login.",
        started.expires_in_secs, started.authorization_url, started.redirect_uri
    );
    render(flags, &payload, human)
}

/// `whoami`: the signed-in user's profile.
async fn cmd_whoami(
    module: &ElderModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let who = module
        .call(module.client().whoami())
        .await
        .map_err(api_error)?;
    let p = &who.profile;
    let human = format!(
        "id: {}\nprincipal: {}\nusername: {}\nemail: {}\nname: {}\ntenant: {}\nrole: {}",
        p.id,
        who.principal.as_str(),
        p.username.as_deref().unwrap_or("-"),
        p.email.as_deref().unwrap_or("-"),
        p.full_name.as_deref().unwrap_or("-"),
        p.tenant_id.map_or("-".to_string(), |t| t.to_string()),
        p.tenant_role
            .as_deref()
            .or(p.global_role.as_deref())
            .unwrap_or(if p.is_superuser == Some(true) {
                "superuser"
            } else {
                "-"
            }),
    );
    render(flags, &who, human)
}

/// One issue as a single human-readable line.
fn issue_line(issue: &Issue) -> String {
    let assignee = issue
        .assignee_id
        .map_or("unassigned".to_string(), |id| format!("assignee {id}"));
    format!(
        "#{} [{}/{}] {} ({assignee})",
        issue.id, issue.status, issue.priority, issue.title
    )
}

/// Resolves which assignee `issues` filters on: an explicit `--assignee-id`,
/// none with `--all`, otherwise the signed-in user. Portal (OIDC) users have
/// no `identities` row and Elder's `assignee_id` is an `identities.id`, so
/// "me" is not expressible for them: refuse rather than filter by a
/// portal-table id that could match someone else's issues.
async fn resolve_assignee(
    module: &ElderModule,
    flags: &HashMap<String, String>,
) -> Result<Option<i64>, ModuleError> {
    if let Some(id) = flag_i64(flags, "assignee-id")? {
        if id < 1 {
            return Err(ModuleError::new("--assignee-id must be >= 1"));
        }
        return Ok(Some(id));
    }
    if flag_bool(flags, "all").unwrap_or(false) {
        return Ok(None);
    }
    let who = module
        .call(module.client().whoami())
        .await
        .map_err(api_error)?;
    match who.principal {
        Principal::Identity => Ok(Some(who.profile.id)),
        Principal::Portal => Err(ModuleError::new(
            "OIDC (portal) sessions have no Elder identity id, so \"my issues\" cannot be \
             resolved; pass --assignee-id <identity id> or --all",
        )),
    }
}

/// `issues`: paginated list filtered by assignee/status/priority.
async fn cmd_issues(
    module: &ElderModule,
    flags: &HashMap<String, String>,
) -> Result<CommandResult, ModuleError> {
    let query = IssueQuery {
        assignee_id: resolve_assignee(module, flags).await?,
        status: flag_non_empty(flags, "status"),
        priority: flag_non_empty(flags, "priority"),
        page: flag_u32(flags, "page", (1, u32::MAX))?,
        per_page: flag_u32(flags, "per-page", (1, MAX_PER_PAGE))?,
    };
    let page = module
        .call(module.client().list_issues(&query))
        .await
        .map_err(api_error)?;
    let mut lines: Vec<String> = page.items.iter().map(issue_line).collect();
    if lines.is_empty() {
        lines.push("no issues".to_string());
    }
    lines.push(format!(
        "page {}/{} ({} total, {} per page)",
        page.page,
        page.pages.max(1),
        page.total,
        page.per_page
    ));
    render(flags, &page, lines.join("\n"))
}

/// `issue <id>`: one issue in full.
async fn cmd_issue(
    module: &ElderModule,
    flags: &HashMap<String, String>,
    args: &[String],
) -> Result<CommandResult, ModuleError> {
    let raw = args
        .first()
        .ok_or_else(|| ModuleError::new("issue requires an <id> argument"))?;
    let id: i64 = raw
        .parse()
        .map_err(|_| ModuleError::new(format!("issue id must be an integer, got '{raw}'")))?;
    let issue = module
        .call(module.client().get_issue(id))
        .await
        .map_err(api_error)?;
    let human = format!(
        "{}\nstatus: {}\npriority: {}\ntype: {}\nassignee: {}\nreporter: {}\ncreated: {}\nupdated: {}\n\n{}",
        issue_line(&issue),
        issue.status,
        issue.priority,
        issue.issue_type.as_deref().unwrap_or("-"),
        issue.assignee_id.map_or("-".to_string(), |a| a.to_string()),
        issue.reporter_id.map_or("-".to_string(), |r| r.to_string()),
        issue.created_at.as_deref().unwrap_or("-"),
        issue.updated_at.as_deref().unwrap_or("-"),
        issue.description.as_deref().unwrap_or("(no description)"),
    );
    render(flags, &issue, human)
}
