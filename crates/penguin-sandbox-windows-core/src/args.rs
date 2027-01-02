//! Rewriting of Windows Orca IDE CLI flags and environment variables into WSL DrvFS paths.
//!
//! Mirrors `gvisor-sandbox` wrapper path scoping while enforcing the Windows
//! sensitive-directory denylist (blocking `%USERPROFILE%\.ssh`, DPAPI hives,
//! bare `%APPDATA%\Orca\chat-scratch`, and similar paths).

use crate::resolver::{MountMode, MountSpec};
use crate::winpath::{
    WinPath, check_wsl_or_drvfs_mount_path, is_bare_orca_guarded_win_path,
    is_sensitive_windows_path, normalize_posix_guest_path, parse_wsl_unc_path,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Environment variables forwarded from Windows Orca IDE into the sandbox.
pub const ORCA_FORWARD_ENV_VARS: &[&str] = &[
    "ORCA_CLI_COMMAND",
    "ORCA_CLI_BIN_DIR",
    "ORCA_APP_VERSION",
    "ORCA_WORKTREE_ID",
    "ORCA_WORKSPACE_ID",
    "ORCA_WORKSPACE_ROOT",
    "ORCA_PROJECT_GROUP_ID",
    "ORCA_WORKTREE_PATH",
    "ORCA_ROOT_PATH",
    "ORCA_REPO_PATH",
    "ORCA_CHAT_SCRATCH_DIR",
    "ORCA_CHAT_VISUALS_DIR",
    "ORCA_CLAUDE_HOOK_PLUGIN_DIR",
    "ORCA_CLAUDE_AGENT_VIEW_PLUGIN_DIR",
    "ORCA_TAB_ID",
    "ORCA_PANE_KEY",
    "ORCA_AGENT_PANE",
    "ORCA_IMAGE_PROTOCOL",
    "TERM_PROGRAM",
];

/// Orca path environment variables mounted read-write when safe.
pub const ORCA_RW_PATH_ENV_VARS: &[&str] = &[
    "ORCA_WORKSPACE_ROOT",
    "ORCA_WORKTREE_PATH",
    "ORCA_ROOT_PATH",
    "ORCA_REPO_PATH",
    "ORCA_CHAT_SCRATCH_DIR",
    "ORCA_CHAT_VISUALS_DIR",
];

/// Orca plugin environment variables mounted read-only when safe.
pub const ORCA_RO_PATH_ENV_VARS: &[&str] = &[
    "ORCA_CLAUDE_HOOK_PLUGIN_DIR",
    "ORCA_CLAUDE_AGENT_VIEW_PLUGIN_DIR",
];

/// Non-secret Orca bot session environment variables forwarded only when bot mode is active.
pub const ORCA_BOT_FORWARD_ENV_VARS: &[&str] = &[
    "ORCA_AGENT_SESSION_ID",
    "ORCA_STRUCTURED_SESSION",
    "ORCA_SHARED_TOOL_PROCESS_PROVIDER",
    "ORCA_ACP_DIRECT_MCP_AGENT",
    "ORCA_RUNTIME_SOURCE_ID",
    "ORCA_RUNTIME_SOURCE_INCARNATION",
    "ORCA_RUNTIME_SOURCE_PROFILE_PATH",
    "ORCA_CLAUDE_INJECTED_CONFIG_DIR",
    "ORCA_CLAUDE_CONFIG_DIR",
    "ORCA_CODEX_HOME",
    "ORCA_OPENCODE_CONFIG_DIR",
    "CLAUDE_CODE_PLUGIN_DIRS",
];

/// Bot-scoped Orca config directories mounted read-only when bot mode is active.
pub const ORCA_BOT_RO_DIR_ENV_VARS: &[&str] = &[
    "ORCA_CLAUDE_INJECTED_CONFIG_DIR",
    "ORCA_CLAUDE_CONFIG_DIR",
    "ORCA_CODEX_HOME",
    "ORCA_OPENCODE_CONFIG_DIR",
];

/// Result of translating agent CLI arguments and Orca environment variables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewrittenLaunchInputs {
    /// Rewritten CLI argument vector passed to the guest command.
    pub args: Vec<String>,
    /// Deduplicated DrvFS bind mounts to attach to `gshell run`.
    pub mounts: Vec<MountSpec>,
    /// Non-secret environment variables forwarded into the guest.
    pub env: BTreeMap<String, String>,
    /// Paths blocked by the Windows denylist or bare-root guard.
    pub blocked_paths: Vec<String>,
    /// Whether this launch is an Orca bot session (enables `--orca-bot` on `gshell run`).
    #[serde(default)]
    pub orca_bot: bool,
}

/// Optional host-path context passed into [`rewrite_orca_and_agent_args`].
#[derive(Debug, Clone)]
pub struct RewriteContext<'a> {
    /// WSL DrvFS mount root (normally `"/mnt"`).
    pub wsl_mount_root: &'a str,
    /// Optional local FS root mapping Windows drives during Linux tests.
    pub win_fs_root: Option<&'a Path>,
    /// Windows `%USERPROFILE%`.
    pub user_profile: Option<&'a WinPath>,
    /// Windows `%APPDATA%`.
    pub appdata: Option<&'a WinPath>,
    /// Windows `%LOCALAPPDATA%`.
    pub local_appdata: Option<&'a WinPath>,
    /// Target WSL distribution name used to reject cross-distro UNC paths.
    pub target_distro: Option<&'a str>,
    /// Whether Windows-to-DrvFS argument rewriting is enabled.
    pub rewrite_enabled: bool,
}

fn resolve_mount_target_dir(
    win_path: &WinPath,
    expects_file: bool,
    wsl_mount_root: &str,
    win_fs_root: Option<&Path>,
) -> WinPath {
    let probe_path = if let Some(root) = win_fs_root {
        let mut pb = root.join(win_path.drive().to_string());
        for seg in win_path.segments() {
            pb.push(seg);
        }
        Some(pb)
    } else if cfg!(windows) {
        Some(std::path::PathBuf::from(win_path.to_windows_string()))
    } else {
        win_path
            .to_wsl_drvfs(wsl_mount_root)
            .ok()
            .map(std::path::PathBuf::from)
    };

    if let Some(pb) = probe_path
        && pb.exists()
    {
        if pb.is_file() && !pb.is_dir() {
            return win_path.parent().unwrap_or_else(|| win_path.clone());
        }
        return win_path.clone();
    }

    if expects_file {
        win_path.parent().unwrap_or_else(|| win_path.clone())
    } else {
        win_path.clone()
    }
}

fn try_translate_and_mount_path(
    raw: &str,
    mode: MountMode,
    expects_file: bool,
    ctx: &RewriteContext<'_>,
    mounts: &mut Vec<MountSpec>,
    blocked: &mut Vec<String>,
) -> Option<String> {
    // 1. WSL UNC path (\\wsl.localhost\<Distro>\... or \\wsl$\<Distro>\...).
    if let Ok(Some(unc)) = parse_wsl_unc_path(raw) {
        if let Some(expected) = ctx.target_distro
            && !unc.distro.eq_ignore_ascii_case(expected)
        {
            tracing::warn!(
                path = %raw,
                unc_distro = %unc.distro,
                target_distro = %expected,
                "blocked WSL UNC path from mismatched distro"
            );
            blocked.push(format!("{raw} (wsl_distro_mismatch)"));
            return None;
        }
        if let Some(reason) = check_wsl_or_drvfs_mount_path(
            &unc.posix_path,
            ctx.wsl_mount_root,
            ctx.user_profile,
            ctx.appdata,
            ctx.local_appdata,
        ) {
            tracing::warn!(path = %unc.posix_path, reason, "blocked sensitive WSL UNC mount path");
            blocked.push(format!("{} ({reason})", unc.posix_path));
            return None;
        }
        if !mounts
            .iter()
            .any(|m| m.source_wsl == unc.posix_path && m.guest_path == unc.posix_path)
        {
            mounts.push(MountSpec {
                source_wsl: unc.posix_path.clone(),
                guest_path: unc.posix_path.clone(),
                mode,
            });
        }
        return Some(unc.posix_path);
    }

    // 2. Absolute POSIX path (/...) including /mnt/<drive>/... DrvFS paths.
    if raw.trim().starts_with('/') {
        let norm = normalize_posix_guest_path(raw).ok()?;
        if let Some(reason) = check_wsl_or_drvfs_mount_path(
            &norm,
            ctx.wsl_mount_root,
            ctx.user_profile,
            ctx.appdata,
            ctx.local_appdata,
        ) {
            tracing::warn!(path = %norm, reason, "blocked sensitive POSIX/DrvFS mount path");
            blocked.push(format!("{norm} ({reason})"));
            return None;
        }
        if !mounts
            .iter()
            .any(|m| m.source_wsl == norm && m.guest_path == norm)
        {
            mounts.push(MountSpec {
                source_wsl: norm.clone(),
                guest_path: norm.clone(),
                mode,
            });
        }
        return Some(norm);
    }

    // 3. Windows drive path (C:\...).
    let parsed = WinPath::parse(raw).ok()?;
    let target_dir =
        resolve_mount_target_dir(&parsed, expects_file, ctx.wsl_mount_root, ctx.win_fs_root);

    if let Some(reason) = is_sensitive_windows_path(
        &target_dir,
        ctx.user_profile,
        ctx.appdata,
        ctx.local_appdata,
    ) {
        tracing::warn!(path = %target_dir, reason, "blocked sensitive Windows mount path");
        blocked.push(format!("{target_dir} ({reason})"));
        return None;
    }
    if is_bare_orca_guarded_win_path(&target_dir, ctx.appdata) {
        tracing::warn!(path = %target_dir, "blocked bare Orca root mount path");
        blocked.push(format!("{target_dir} (bare_orca_root_denied)"));
        return None;
    }

    let mount_wsl = target_dir.to_wsl_drvfs(ctx.wsl_mount_root).ok()?;
    if !mounts
        .iter()
        .any(|m| m.source_wsl == mount_wsl && m.guest_path == mount_wsl)
    {
        mounts.push(MountSpec {
            source_wsl: mount_wsl.clone(),
            guest_path: mount_wsl,
            mode,
        });
    }
    parsed.to_wsl_drvfs(ctx.wsl_mount_root).ok()
}

/// Rewrites Windows Orca CLI flags and env vars into WSL DrvFS paths and mounts.
pub fn rewrite_orca_and_agent_args(
    args: &[String],
    host_env: &BTreeMap<String, String>,
    ctx: &RewriteContext<'_>,
) -> RewrittenLaunchInputs {
    let mut out_args = Vec::with_capacity(args.len());
    let mut mounts = Vec::new();
    let mut env = BTreeMap::new();
    let mut blocked_paths = Vec::new();

    for key in ORCA_FORWARD_ENV_VARS {
        if let Some(val) = host_env.get(*key).filter(|v| !v.is_empty()) {
            if ctx.rewrite_enabled
                && (ORCA_RW_PATH_ENV_VARS.contains(key) || ORCA_RO_PATH_ENV_VARS.contains(key))
            {
                let mode = if ORCA_RO_PATH_ENV_VARS.contains(key) {
                    MountMode::ReadOnly
                } else {
                    MountMode::ReadWrite
                };
                if let Some(wsl_val) = try_translate_and_mount_path(
                    val,
                    mode,
                    false,
                    ctx,
                    &mut mounts,
                    &mut blocked_paths,
                ) {
                    env.insert((*key).to_string(), wsl_val);
                    continue;
                }
            } else if ctx.rewrite_enabled
                && (*key == "ORCA_WORKSPACE_ID" || *key == "ORCA_WORKTREE_ID")
                && let Some((prefix, rest)) = val.split_once("::")
                && let Some(wsl_path) = try_translate_and_mount_path(
                    rest,
                    MountMode::ReadWrite,
                    false,
                    ctx,
                    &mut mounts,
                    &mut blocked_paths,
                )
            {
                env.insert((*key).to_string(), format!("{prefix}::{wsl_path}"));
                continue;
            }
            env.insert((*key).to_string(), val.clone());
        }
    }

    let orca_bot = host_env
        .get("ORCA_BOT_TOOLS_TOKEN")
        .is_some_and(|v| !v.trim().is_empty());
    if orca_bot {
        for key in ORCA_BOT_FORWARD_ENV_VARS {
            if let Some(val) = host_env.get(*key).filter(|v| !v.is_empty()) {
                if ctx.rewrite_enabled && ORCA_BOT_RO_DIR_ENV_VARS.contains(key) {
                    if let Some(wsl_val) = try_translate_and_mount_path(
                        val,
                        MountMode::ReadOnly,
                        false,
                        ctx,
                        &mut mounts,
                        &mut blocked_paths,
                    ) {
                        env.insert((*key).to_string(), wsl_val);
                        continue;
                    }
                } else if ctx.rewrite_enabled && *key == "CLAUDE_CODE_PLUGIN_DIRS" {
                    let sep = if val.contains(';') { ';' } else { ':' };
                    let mut mapped = Vec::new();
                    for part in val.split(sep).filter(|p| !p.trim().is_empty()) {
                        if let Some(wsl_val) = try_translate_and_mount_path(
                            part,
                            MountMode::ReadOnly,
                            false,
                            ctx,
                            &mut mounts,
                            &mut blocked_paths,
                        ) {
                            mapped.push(wsl_val);
                        }
                    }
                    if !mapped.is_empty() {
                        env.insert((*key).to_string(), mapped.join(":"));
                    }
                    continue;
                }
                env.insert((*key).to_string(), val.clone());
            }
        }
    }

    if !ctx.rewrite_enabled {
        return RewrittenLaunchInputs {
            args: args.to_vec(),
            mounts,
            env,
            blocked_paths,
            orca_bot,
        };
    }

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            out_args.extend_from_slice(&args[i..]);
            break;
        }
        if let Some((flag, val)) = split_dir_flag_eq(arg) {
            let mode = dir_flag_mode(flag);
            let expects_file = flag_expects_file(flag);
            match try_translate_and_mount_path(
                val,
                mode,
                expects_file,
                ctx,
                &mut mounts,
                &mut blocked_paths,
            ) {
                Some(wsl_val) => out_args.push(format!("{flag}={wsl_val}")),
                None => out_args.push(arg.clone()),
            }
            i += 1;
            continue;
        }
        if let Some(mode) = dir_flag_standalone(arg) {
            let expects_file = flag_expects_file(arg);
            if let Some(val) = args.get(i + 1) {
                match try_translate_and_mount_path(
                    val,
                    mode,
                    expects_file,
                    ctx,
                    &mut mounts,
                    &mut blocked_paths,
                ) {
                    Some(wsl_val) => {
                        out_args.push(arg.clone());
                        out_args.push(wsl_val);
                    }
                    None => {
                        out_args.push(arg.clone());
                        out_args.push(val.clone());
                    }
                }
                i += 2;
                continue;
            }
        }
        out_args.push(arg.clone());
        i += 1;
    }

    RewrittenLaunchInputs {
        args: out_args,
        mounts,
        env,
        blocked_paths,
        orca_bot,
    }
}

fn flag_expects_file(flag: &str) -> bool {
    matches!(
        flag,
        "--log-file"
            | "--mcp-config"
            | "--settings"
            | "--system-prompt-file"
            | "--append-system-prompt-file"
    )
}

fn dir_flag_mode(flag: &str) -> MountMode {
    if matches!(
        flag,
        "--plugin-dir"
            | "--mcp-config"
            | "--settings"
            | "--system-prompt-file"
            | "--append-system-prompt-file"
    ) {
        MountMode::ReadOnly
    } else {
        MountMode::ReadWrite
    }
}

fn dir_flag_standalone(flag: &str) -> Option<MountMode> {
    match flag {
        "--add-dir" | "-add-dir" | "--gemini-dir" | "--app-data-dir" | "--log-file" => {
            Some(MountMode::ReadWrite)
        }
        "--plugin-dir"
        | "--mcp-config"
        | "--settings"
        | "--system-prompt-file"
        | "--append-system-prompt-file" => Some(MountMode::ReadOnly),
        _ => None,
    }
}

fn split_dir_flag_eq(arg: &str) -> Option<(&str, &str)> {
    let (flag, val) = arg.split_once('=')?;
    dir_flag_standalone(flag)?;
    Some((flag, val))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_orca_flags_env_vars_and_blocks_sensitive_paths() {
        let profile = WinPath::parse(r"C:\Users\Alice").expect("profile");
        let appdata = WinPath::parse(r"C:\Users\Alice\AppData\Roaming").expect("appdata");
        let local = WinPath::parse(r"C:\Users\Alice\AppData\Local").expect("local");
        let ctx = RewriteContext {
            wsl_mount_root: "/mnt",
            win_fs_root: None,
            user_profile: Some(&profile),
            appdata: Some(&appdata),
            local_appdata: Some(&local),
            target_distro: Some("Ubuntu"),
            rewrite_enabled: true,
        };

        let args = vec![
            "--add-dir".to_string(),
            r"C:\Users\Alice\AppData\Roaming\Orca\chat-scratch\abc123".to_string(),
            "--plugin-dir=C:\\Users\\Alice\\AppData\\Roaming\\Orca\\plugins\\plug1".to_string(),
            "--add-dir".to_string(),
            r"C:\Users\Alice\.ssh".to_string(),
            "--add-dir".to_string(),
            r"C:\Users\Alice\AppData".to_string(),
            "--add-dir".to_string(),
            "/mnt/c/Users/Alice/.ssh".to_string(),
            "--add-dir".to_string(),
            "/mnt/c".to_string(),
            "--add-dir".to_string(),
            r"C:\Users\Alice\AppData\Roaming\Orca\chat-scratch".to_string(),
            "--add-dir".to_string(),
            r"C:\Users\Alice\code\my.app".to_string(),
            "--log-file".to_string(),
            r"C:\Users\Alice\code\logs\agent.log".to_string(),
            "--".to_string(),
            "--add-dir".to_string(),
            r"C:\Users\Alice\ignored".to_string(),
        ];

        let mut env = BTreeMap::new();
        env.insert(
            "ORCA_WORKSPACE_ID".to_string(),
            r"ws-1::C:\Users\Alice\code\proj".to_string(),
        );
        env.insert(
            "ORCA_CHAT_VISUALS_DIR".to_string(),
            r"C:\Users\Alice\AppData\Roaming\Orca\chat-visuals\v1".to_string(),
        );
        env.insert("TERM_PROGRAM".to_string(), "Orca".to_string());

        let out = rewrite_orca_and_agent_args(&args, &env, &ctx);
        assert!(
            out.args.contains(
                &"/mnt/c/Users/Alice/AppData/Roaming/Orca/chat-scratch/abc123".to_string()
            )
        );
        assert!(out.args.contains(
            &"--plugin-dir=/mnt/c/Users/Alice/AppData/Roaming/Orca/plugins/plug1".to_string()
        ));
        assert!(
            out.args
                .contains(&"/mnt/c/Users/Alice/code/my.app".to_string())
        );
        assert!(
            out.mounts
                .iter()
                .any(|m| m.source_wsl == "/mnt/c/Users/Alice/code/my.app"
                    && m.mode == MountMode::ReadWrite)
        );
        assert!(
            !out.mounts
                .iter()
                .any(|m| m.source_wsl == "/mnt/c/Users/Alice/code")
        );
        assert!(
            out.mounts
                .iter()
                .any(|m| m.source_wsl == "/mnt/c/Users/Alice/code/logs"
                    && m.mode == MountMode::ReadWrite)
        );
        assert!(out.mounts.iter().any(|m| m.source_wsl
            == "/mnt/c/Users/Alice/AppData/Roaming/Orca/plugins/plug1"
            && m.mode == MountMode::ReadOnly));
        assert!(out.mounts.iter().any(|m| m.source_wsl
            == "/mnt/c/Users/Alice/AppData/Roaming/Orca/chat-visuals/v1"
            && m.mode == MountMode::ReadWrite));
        assert!(
            out.mounts
                .iter()
                .any(|m| m.source_wsl == "/mnt/c/Users/Alice/code/proj"
                    && m.mode == MountMode::ReadWrite)
        );
        assert!(!out.mounts.iter().any(|m| m.source_wsl.contains(".ssh")));
        assert!(!out.mounts.iter().any(|m| m.source_wsl == "/mnt/c"));
        assert!(
            !out.mounts
                .iter()
                .any(|m| m.source_wsl.ends_with("/AppData"))
        );
        assert!(
            !out.mounts
                .iter()
                .any(|m| m.source_wsl.ends_with("/chat-scratch"))
        );
        assert_eq!(out.blocked_paths.len(), 5);
        assert_eq!(
            out.env["ORCA_WORKSPACE_ID"],
            "ws-1::/mnt/c/Users/Alice/code/proj"
        );
        assert_eq!(out.env["TERM_PROGRAM"], "Orca");
    }

    #[test]
    fn rewrites_wsl_unc_and_blocks_sensitive_posix_paths() {
        let ctx = RewriteContext {
            wsl_mount_root: "/mnt",
            win_fs_root: None,
            user_profile: None,
            appdata: None,
            local_appdata: None,
            target_distro: Some("Ubuntu"),
            rewrite_enabled: true,
        };
        let args = vec![
            "--add-dir".to_string(),
            r"\\wsl.localhost\Ubuntu\home\alice\proj".to_string(),
            "--add-dir".to_string(),
            r"\\wsl.localhost\Debian\home\alice\other".to_string(),
            "--add-dir".to_string(),
            "/home/alice/.ssh".to_string(),
        ];
        let mut env = BTreeMap::new();
        env.insert(
            "ORCA_WORKSPACE_ROOT".to_string(),
            r"\\wsl$\Ubuntu\home\alice\workspace".to_string(),
        );
        let out = rewrite_orca_and_agent_args(&args, &env, &ctx);
        assert!(out.args.contains(&"/home/alice/proj".to_string()));
        assert!(
            out.mounts
                .iter()
                .any(|m| m.source_wsl == "/home/alice/proj" && m.mode == MountMode::ReadWrite)
        );
        assert!(
            out.mounts
                .iter()
                .any(|m| m.source_wsl == "/home/alice/workspace" && m.mode == MountMode::ReadWrite)
        );
        assert!(!out.mounts.iter().any(|m| m.source_wsl.contains("other")));
        assert!(!out.mounts.iter().any(|m| m.source_wsl.contains(".ssh")));
        assert_eq!(out.blocked_paths.len(), 2);
        assert!(!out.orca_bot);
    }

    #[test]
    fn gates_bot_env_vars_and_rewrites_mcp_and_prompt_flags_readonly() {
        let profile = WinPath::parse(r"C:\Users\Alice").expect("profile");
        let appdata = WinPath::parse(r"C:\Users\Alice\AppData\Roaming").expect("appdata");
        let local = WinPath::parse(r"C:\Users\Alice\AppData\Local").expect("local");
        let ctx = RewriteContext {
            wsl_mount_root: "/mnt",
            win_fs_root: None,
            user_profile: Some(&profile),
            appdata: Some(&appdata),
            local_appdata: Some(&local),
            target_distro: Some("Ubuntu"),
            rewrite_enabled: true,
        };
        let args = vec![
            "--mcp-config".to_string(),
            r"C:\Users\Alice\AppData\Roaming\Orca\bot-cfg\mcp.json".to_string(),
            "--settings=C:\\Users\\Alice\\AppData\\Roaming\\Orca\\bot-cfg\\settings.json"
                .to_string(),
            "--system-prompt-file".to_string(),
            r"C:\Users\Alice\.ssh\secret.txt".to_string(),
        ];

        // Standard session: bot vars ignored, tokens never forwarded.
        let mut std_env = BTreeMap::new();
        std_env.insert("ORCA_AGENT_SESSION_ID".to_string(), "sess-std".to_string());
        std_env.insert(
            "ORCA_CLAUDE_INJECTED_CONFIG_DIR".to_string(),
            r"C:\Users\Alice\AppData\Roaming\Orca\injected".to_string(),
        );
        let std_out = rewrite_orca_and_agent_args(&args, &std_env, &ctx);
        assert!(!std_out.orca_bot);
        assert!(!std_out.env.contains_key("ORCA_AGENT_SESSION_ID"));
        assert!(!std_out.env.contains_key("ORCA_CLAUDE_INJECTED_CONFIG_DIR"));
        assert!(std_out.mounts.iter().any(|m| {
            m.source_wsl == "/mnt/c/Users/Alice/AppData/Roaming/Orca/bot-cfg"
                && m.mode == MountMode::ReadOnly
        }));
        assert!(!std_out.mounts.iter().any(|m| m.source_wsl.contains(".ssh")));
        assert_eq!(std_out.blocked_paths.len(), 1);

        // Bot session: orca_bot=true, non-secret bot env & ro dirs forwarded, tokens NEVER in guest env.
        let mut bot_env = std_env;
        bot_env.insert("ORCA_BOT_TOOLS_TOKEN".to_string(), "bot-tok-1".to_string());
        bot_env.insert("ORCA_MCP_TOKEN".to_string(), "mcp-tok-1".to_string());
        let bot_out = rewrite_orca_and_agent_args(&args, &bot_env, &ctx);
        assert!(bot_out.orca_bot);
        assert_eq!(bot_out.env["ORCA_AGENT_SESSION_ID"], "sess-std");
        assert_eq!(
            bot_out.env["ORCA_CLAUDE_INJECTED_CONFIG_DIR"],
            "/mnt/c/Users/Alice/AppData/Roaming/Orca/injected"
        );
        assert!(!bot_out.env.contains_key("ORCA_BOT_TOOLS_TOKEN"));
        assert!(!bot_out.env.contains_key("ORCA_MCP_TOKEN"));
        assert!(bot_out.mounts.iter().any(|m| {
            m.source_wsl == "/mnt/c/Users/Alice/AppData/Roaming/Orca/injected"
                && m.mode == MountMode::ReadOnly
        }));
    }
}
