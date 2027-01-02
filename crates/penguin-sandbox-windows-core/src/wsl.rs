//! WSL2/WSL3 discovery, UTF-16LE output decoding, and `wsl.exe` command builder.
//!
//! Ensures `wsl.exe` receives `WSL_UTF8=1`, rejects WSL1 distros loudly,
//! forwards `PENGUIN_AI_SANDBOX_SOCK` via `WSLENV` when set on the host, and
//! never puts secret values on `argv` or inside `WSLENV`.

use crate::resolver::MountSpec;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Host environment variable pointing at `penguind`'s `ai-sandbox` socket.
pub const PENGUIN_AI_SANDBOX_SOCK_ENV: &str = "PENGUIN_AI_SANDBOX_SOCK";

/// `WSLENV` entry forwarding `PENGUIN_AI_SANDBOX_SOCK` from Windows into WSL verbatim.
pub const PENGUIN_AI_SANDBOX_SOCK_WSLENV: &str = "PENGUIN_AI_SANDBOX_SOCK/u";

/// Preferred systemd user unit hosting `penguind`.
pub const DEFAULT_SERVICE_UNIT: &str = "penguind-user.service";

/// Legacy systemd user unit hosting standalone `gshelld` (fallback when primary is not loaded).
pub const LEGACY_SERVICE_UNIT: &str = "penguintech-gshelld.service";

/// Supported WSL backend generation.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WslVersion {
    Wsl2 = 2,
    Wsl3 = 3,
}

/// Calling host runtime environment (`WindowsHost` via `wsl.exe` or `InsideWsl` directly).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostRuntime {
    WindowsHost = 1,
    InsideWsl = 2,
}

/// Detects whether `gwshell` is running on Windows or directly inside WSL2/WSL3.
pub fn detect_host_runtime(
    wsl_distro_env: Option<&str>,
    wsl_interop_env: Option<&str>,
    is_windows_os: bool,
) -> HostRuntime {
    if is_windows_os {
        return HostRuntime::WindowsHost;
    }
    if wsl_distro_env.map(str::trim).is_some_and(|s| !s.is_empty())
        || wsl_interop_env
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
    {
        return HostRuntime::InsideWsl;
    }
    HostRuntime::InsideWsl
}

/// Parsed row from `wsl.exe --list --verbose`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslDistroInfo {
    /// Distribution name (for example `"Ubuntu"`).
    pub name: String,
    /// Distribution state (`"Running"`, `"Stopped"`, ...).
    pub state: String,
    /// Reported WSL version integer (`1`, `2`, `3`).
    pub version: u8,
    /// Whether this distro is marked as the default (`*`).
    pub is_default: bool,
}

impl WslDistroInfo {
    /// Returns `Some(WslVersion)` when this distro runs WSL2 or WSL3.
    pub fn supported_version(&self) -> Option<WslVersion> {
        match self.version {
            2 => Some(WslVersion::Wsl2),
            3 => Some(WslVersion::Wsl3),
            _ => None,
        }
    }
}

/// Decodes stdout/stderr emitted by `wsl.exe` (UTF-8 or UTF-16LE with/without BOM).
pub fn decode_wsl_output(raw: &[u8]) -> String {
    if raw.starts_with(&[0xff, 0xfe]) {
        return decode_utf16_le(&raw[2..]);
    }
    let nul_count = raw.iter().filter(|b| **b == 0).count();
    if raw.len() >= 2 && nul_count > 0 && raw.len().is_multiple_of(2) {
        return decode_utf16_le(raw);
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn decode_utf16_le(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        units.push(u16::from_le_bytes([pair[0], pair[1]]));
    }
    String::from_utf16_lossy(&units)
}

/// Parses `wsl.exe --list --verbose` output into structured distro records.
pub fn parse_wsl_list_verbose(text: &str) -> Vec<WslDistroInfo> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let trimmed = raw_line.trim().trim_start_matches('\u{feff}');
        if trimmed.is_empty() {
            continue;
        }
        let (is_default, rest) = if let Some(after) = trimmed.strip_prefix('*') {
            (true, after.trim())
        } else {
            (false, trimmed)
        };
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        if cols[0].eq_ignore_ascii_case("NAME") && cols[1].eq_ignore_ascii_case("STATE") {
            continue;
        }
        let Ok(version) = cols[cols.len() - 1].parse::<u8>() else {
            continue;
        };
        let state = cols[cols.len() - 2].to_string();
        let name = cols[..cols.len() - 2].join(" ");
        out.push(WslDistroInfo {
            name,
            state,
            version,
            is_default,
        });
    }
    out
}

/// Selects a WSL2/WSL3 distro, failing loudly on missing or WSL1-only targets.
pub fn select_wsl_distro(
    distros: &[WslDistroInfo],
    requested: Option<&str>,
) -> Result<WslDistroInfo, String> {
    if let Some(name) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        let found = distros
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| format!("WSL distribution '{name}' not found"))?;
        if found.supported_version().is_none() {
            return Err(format!(
                "WSL distribution '{}' uses WSL version {} (requires WSL2 or WSL3; upgrade with: wsl --set-version {} 2)",
                found.name, found.version, found.name
            ));
        }
        return Ok(found.clone());
    }

    if let Some(def) = distros.iter().find(|d| d.is_default) {
        if def.supported_version().is_some() {
            return Ok(def.clone());
        }
        return Err(format!(
            "default WSL distribution '{}' uses WSL version {} (requires WSL2 or WSL3; upgrade with: wsl --set-version {} 2)",
            def.name, def.version, def.name
        ));
    }

    distros
        .iter()
        .find(|d| d.supported_version().is_some())
        .cloned()
        .ok_or_else(|| {
            "no WSL2 or WSL3 distribution found (install with: wsl --install -d Ubuntu)".to_string()
        })
}

/// Parameters required to construct a `wsl.exe` invocation.
#[derive(Debug, Clone)]
pub struct WslLaunchPlan {
    /// Target WSL2/WSL3 distribution name.
    pub distro: String,
    /// Translated working directory inside WSL (`/mnt/<drive>/...`).
    pub wsl_workdir: String,
    /// Path to `gwshell-wsl-entry` inside WSL.
    pub wsl_entry: String,
    /// Optional agent name (`claude`, `codex`, `agy`, `opencode`, `hermes`).
    pub agent: Option<String>,
    /// Optional reusable persistent session key forwarded to `gshell run --persist`.
    pub persist: Option<String>,
    /// Optional parent git repo mount mode (`rw`, `ro`, or `none`) forwarded to `gshell run --git-parent-repo`.
    pub git_parent_repo: Option<String>,
    /// Enable the host-side Orca bot bridge (`gshell run --orca-bot`, bot sessions only).
    pub orca_bot: bool,
    /// Bind mounts forwarded to `gshell run --mount`.
    pub mounts: Vec<MountSpec>,
    /// Non-secret env vars passed via `gshell run --env`.
    pub guest_env: BTreeMap<String, String>,
    /// Optional single-use token staged via `--stage-secrets` for `--consume-secrets`.
    pub secret_token: Option<String>,
    /// Command and arguments executed inside gVisor.
    pub guest_cmd: Vec<String>,
}

/// Constructed `wsl.exe` process invocation with clean argv and env.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslInvocation {
    /// Arguments passed to `wsl.exe` (never containing secret values).
    pub args: Vec<String>,
    /// Host environment variables set on the `wsl.exe` child process.
    pub host_env: BTreeMap<String, String>,
}

/// Builds `wsl.exe` arguments for out-of-band tmpfs secret staging (`--exec`).
pub fn build_wsl_stage_secrets_args(distro: &str, wsl_entry: &str) -> Vec<String> {
    vec![
        "--distribution".to_string(),
        distro.to_string(),
        "--exec".to_string(),
        wsl_entry.to_string(),
        "--stage-secrets".to_string(),
    ]
}

/// Builds `wsl.exe` arguments to delete a staged secret token on spawn failure (`--exec`).
pub fn build_wsl_cleanup_secrets_args(distro: &str, wsl_entry: &str, token: &str) -> Vec<String> {
    vec![
        "--distribution".to_string(),
        distro.to_string(),
        "--exec".to_string(),
        wsl_entry.to_string(),
        "--cleanup-secrets".to_string(),
        token.to_string(),
    ]
}

/// Builds `wsl.exe` arguments forwarding a `gshell <plugin|mcp|harness|ps|stop|clean|daemon|session>` subcommand via `--exec`.
pub fn build_wsl_gshell_subcommand_args(
    distro: &str,
    wsl_entry: &str,
    subcmd: &str,
    host_arch: &str,
    win_userprofile_wsl: Option<&str>,
    win_appdata_wsl: Option<&str>,
    forwarded_args: &[String],
) -> Vec<String> {
    let mut args = vec![
        "--distribution".to_string(),
        distro.to_string(),
        "--exec".to_string(),
        wsl_entry.to_string(),
    ];
    args.extend(build_direct_gshell_subcommand_args(
        subcmd,
        host_arch,
        win_userprofile_wsl,
        win_appdata_wsl,
        forwarded_args,
    ));
    args
}

/// Builds direct `gwshell-wsl-entry --gshell-subcommand ...` arguments when inside WSL.
pub fn build_direct_gshell_subcommand_args(
    subcmd: &str,
    host_arch: &str,
    win_userprofile_wsl: Option<&str>,
    win_appdata_wsl: Option<&str>,
    forwarded_args: &[String],
) -> Vec<String> {
    let mut args = vec![
        "--gshell-subcommand".to_string(),
        subcmd.to_string(),
        "--host-arch".to_string(),
        host_arch.to_string(),
    ];
    if let Some(wp) = win_userprofile_wsl.filter(|s| !s.is_empty()) {
        args.push("--win-userprofile-wsl".to_string());
        args.push(wp.to_string());
    }
    if let Some(wa) = win_appdata_wsl.filter(|s| !s.is_empty()) {
        args.push("--win-appdata-wsl".to_string());
        args.push(wa.to_string());
    }
    args.push("--".to_string());
    args.extend(forwarded_args.iter().cloned());
    args
}

/// Builds `wsl.exe` arguments managing the WSL service unit via `gwshell-wsl-entry --service`.
pub fn build_wsl_service_args(distro: &str, wsl_entry: &str, verb: &str) -> Vec<String> {
    let mut args = vec![
        "--distribution".to_string(),
        distro.to_string(),
        "--exec".to_string(),
        wsl_entry.to_string(),
    ];
    args.extend(build_direct_service_args(verb));
    args
}

/// Builds direct `gwshell-wsl-entry --service <verb>` arguments when inside WSL.
pub fn build_direct_service_args(verb: &str) -> Vec<String> {
    vec!["--service".to_string(), verb.to_string()]
}

/// Returns `true` when `systemctl --user show -p LoadState,...` reports `LoadState=loaded`.
pub fn is_systemd_unit_loaded(show_output: &str) -> bool {
    show_output
        .lines()
        .any(|line| line.trim() == "LoadState=loaded")
}

/// Chooses `penguind-user.service` when loaded, falling back to `penguintech-gshelld.service`.
pub fn select_systemd_service_unit(
    primary_show_output: &str,
    legacy_show_output: Option<&str>,
) -> &'static str {
    if is_systemd_unit_loaded(primary_show_output) {
        return DEFAULT_SERVICE_UNIT;
    }
    if legacy_show_output.is_some_and(is_systemd_unit_loaded) {
        return LEGACY_SERVICE_UNIT;
    }
    DEFAULT_SERVICE_UNIT
}

/// Builds `systemctl` arguments for `service <show|start|stop|restart>` on `unit`.
pub fn build_systemctl_service_args(verb: &str, unit: &str) -> Result<Vec<String>, String> {
    let norm = verb.trim().to_ascii_lowercase();
    match norm.as_str() {
        "show" => Ok(vec![
            "--user".to_string(),
            "show".to_string(),
            "-p".to_string(),
            "LoadState,ActiveState,MainPID".to_string(),
            unit.to_string(),
        ]),
        "start" | "stop" | "restart" => Ok(vec!["--user".to_string(), norm, unit.to_string()]),
        other => Err(format!(
            "invalid service verb '{other}' (expected show, start, stop, or restart)"
        )),
    }
}

/// Builds `wsl.exe --distribution <distro> --exec systemctl ...` arguments for `unit`.
pub fn build_wsl_systemctl_service_args(
    distro: &str,
    verb: &str,
    unit: &str,
) -> Result<Vec<String>, String> {
    let mut args = vec![
        "--distribution".to_string(),
        distro.to_string(),
        "--exec".to_string(),
        "systemctl".to_string(),
    ];
    args.extend(build_systemctl_service_args(verb, unit)?);
    Ok(args)
}

/// Merges `entry` (for example `PENGUIN_AI_SANDBOX_SOCK/u`) into a colon-separated `WSLENV` string.
///
/// Leaves `existing` untouched if a variable with the same name (ignoring `/flags`) is already listed.
pub fn merge_wslenv_entry(existing: Option<&str>, entry: &str) -> String {
    let entry_var = entry.split('/').next().unwrap_or(entry);
    let mut parts: Vec<&str> = existing
        .unwrap_or("")
        .split(':')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let already_present = parts.iter().any(|existing_item| {
        let name = existing_item.split('/').next().unwrap_or(existing_item);
        name.eq_ignore_ascii_case(entry_var)
    });
    if !already_present {
        parts.push(entry);
    }
    parts.join(":")
}

/// Forwards `PENGUIN_AI_SANDBOX_SOCK` into `host_env` (and `WSLENV` on Windows hosts) when set.
///
/// Rejects values containing NUL, CR, or LF control characters rather than silently forwarding them.
pub fn apply_sandbox_sock_env(
    host_env: &mut BTreeMap<String, String>,
    sandbox_sock: Option<&str>,
    existing_wslenv: Option<&str>,
    inside_wsl: bool,
) -> Result<(), String> {
    let Some(val) = sandbox_sock.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    if val.contains('\0') || val.contains('\r') || val.contains('\n') {
        return Err(format!(
            "{PENGUIN_AI_SANDBOX_SOCK_ENV} contains forbidden control character"
        ));
    }
    host_env.insert(PENGUIN_AI_SANDBOX_SOCK_ENV.to_string(), val.to_string());
    if !inside_wsl {
        let merged = merge_wslenv_entry(existing_wslenv, PENGUIN_AI_SANDBOX_SOCK_WSLENV);
        host_env.insert("WSLENV".to_string(), merged);
    }
    Ok(())
}

/// Builds the `wsl.exe` command invocation using `--exec` so WSL never runs a shell.
pub fn build_wsl_command(plan: &WslLaunchPlan) -> WslInvocation {
    build_wsl_command_with_sandbox_sock(plan, None, None)
        .expect("empty sandbox_sock cannot fail validation")
}

/// Builds the `wsl.exe` command invocation and forwards `PENGUIN_AI_SANDBOX_SOCK` via `WSLENV` when set.
pub fn build_wsl_command_with_sandbox_sock(
    plan: &WslLaunchPlan,
    sandbox_sock: Option<&str>,
    existing_wslenv: Option<&str>,
) -> Result<WslInvocation, String> {
    let mut args = vec![
        "--distribution".to_string(),
        plan.distro.clone(),
        "--cd".to_string(),
        plan.wsl_workdir.clone(),
        "--exec".to_string(),
        plan.wsl_entry.clone(),
    ];
    if let Some(ref token) = plan.secret_token {
        args.push("--consume-secrets".to_string());
        args.push(token.clone());
    }
    if let Some(ref agent) = plan.agent {
        args.push("--agent".to_string());
        args.push(agent.clone());
    }
    if let Some(ref persist) = plan.persist {
        args.push("--persist".to_string());
        args.push(persist.clone());
    }
    if let Some(ref mode) = plan.git_parent_repo {
        args.push("--git-parent-repo".to_string());
        args.push(mode.clone());
    }
    if plan.orca_bot {
        args.push("--orca-bot".to_string());
    }
    for mount in &plan.mounts {
        args.push("--mount".to_string());
        args.push(mount.to_cli_spec());
    }
    for (k, v) in &plan.guest_env {
        args.push("--env".to_string());
        args.push(format!("{k}={v}"));
    }
    args.push("--".to_string());
    args.extend(plan.guest_cmd.iter().cloned());

    let mut host_env = BTreeMap::new();
    host_env.insert("WSL_UTF8".to_string(), "1".to_string());
    apply_sandbox_sock_env(&mut host_env, sandbox_sock, existing_wslenv, false)?;
    Ok(WslInvocation { args, host_env })
}

/// Builds a direct `gwshell-wsl-entry` invocation when already executing inside WSL2/WSL3.
pub fn build_direct_wsl_entry_command(plan: &WslLaunchPlan) -> WslInvocation {
    build_direct_wsl_entry_command_with_sandbox_sock(plan, None)
        .expect("empty sandbox_sock cannot fail validation")
}

/// Builds a direct `gwshell-wsl-entry` invocation and forwards `PENGUIN_AI_SANDBOX_SOCK` when set.
pub fn build_direct_wsl_entry_command_with_sandbox_sock(
    plan: &WslLaunchPlan,
    sandbox_sock: Option<&str>,
) -> Result<WslInvocation, String> {
    let mut args = Vec::new();
    if let Some(ref token) = plan.secret_token {
        args.push("--consume-secrets".to_string());
        args.push(token.clone());
    }
    if let Some(ref agent) = plan.agent {
        args.push("--agent".to_string());
        args.push(agent.clone());
    }
    if let Some(ref persist) = plan.persist {
        args.push("--persist".to_string());
        args.push(persist.clone());
    }
    if let Some(ref mode) = plan.git_parent_repo {
        args.push("--git-parent-repo".to_string());
        args.push(mode.clone());
    }
    if plan.orca_bot {
        args.push("--orca-bot".to_string());
    }
    for mount in &plan.mounts {
        args.push("--mount".to_string());
        args.push(mount.to_cli_spec());
    }
    for (k, v) in &plan.guest_env {
        args.push("--env".to_string());
        args.push(format!("{k}={v}"));
    }
    args.push("--".to_string());
    args.extend(plan.guest_cmd.iter().cloned());

    let mut host_env = BTreeMap::new();
    apply_sandbox_sock_env(&mut host_env, sandbox_sock, None, true)?;
    Ok(WslInvocation { args, host_env })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::MountMode;

    #[test]
    fn decodes_utf16le_and_parses_wsl2_wsl3_and_rejects_wsl1() {
        let text = "  NAME            STATE           VERSION\r\n* Ubuntu          Running         2\r\n  Arch-WSL3       Stopped         3\r\n  Legacy          Stopped         1\r\n";
        let mut utf16 = vec![0xffu8, 0xfeu8];
        for unit in text.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        let decoded = decode_wsl_output(&utf16);
        let parsed = parse_wsl_list_verbose(&decoded);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].name, "Ubuntu");
        assert!(parsed[0].is_default);
        assert_eq!(parsed[0].supported_version(), Some(WslVersion::Wsl2));
        assert_eq!(parsed[1].supported_version(), Some(WslVersion::Wsl3));
        assert_eq!(parsed[2].supported_version(), None);

        assert_eq!(
            select_wsl_distro(&parsed, None).expect("default").name,
            "Ubuntu"
        );
        assert_eq!(
            select_wsl_distro(&parsed, Some("Arch-WSL3"))
                .expect("wsl3")
                .name,
            "Arch-WSL3"
        );
        assert!(select_wsl_distro(&parsed, Some("Legacy")).is_err());
        assert!(select_wsl_distro(&parsed, Some("Missing")).is_err());
    }

    #[test]
    fn builds_wsl_command_without_secrets_in_argv() {
        let mut env = BTreeMap::new();
        env.insert("WINEPREFIX".to_string(), "/tmp/gwshell-wine".to_string());
        let inv = build_wsl_command(&WslLaunchPlan {
            distro: "Ubuntu".to_string(),
            wsl_workdir: "/mnt/c/Users/Alice/proj".to_string(),
            wsl_entry: "gwshell-wsl-entry".to_string(),
            agent: Some("claude".to_string()),
            persist: Some("hermes-win".to_string()),
            git_parent_repo: Some("ro".to_string()),
            orca_bot: true,
            mounts: vec![MountSpec {
                source_wsl: "/mnt/c/Users/Alice/proj".to_string(),
                guest_path: "/mnt/c/Users/Alice/proj".to_string(),
                mode: MountMode::ReadWrite,
            }],
            guest_env: env,
            secret_token: Some("0123456789abcdef0123456789abcdef".to_string()),
            guest_cmd: vec!["node".to_string(), "/mnt/c/cli.js".to_string()],
        });
        assert_eq!(inv.host_env.get("WSL_UTF8").map(String::as_str), Some("1"));
        assert!(!inv.host_env.contains_key("WSLENV"));
        assert!(inv.args.contains(&"--exec".to_string()));
        assert!(inv.args.contains(&"--consume-secrets".to_string()));
        assert!(inv.args.contains(&"--persist".to_string()));
        assert!(inv.args.contains(&"hermes-win".to_string()));
        assert!(inv.args.contains(&"--git-parent-repo".to_string()));
        assert!(inv.args.contains(&"ro".to_string()));
        assert!(inv.args.contains(&"--orca-bot".to_string()));
        assert!(inv.args.contains(&"--distribution".to_string()));
        assert!(inv.args.contains(&"Ubuntu".to_string()));
        let exec_idx = inv
            .args
            .iter()
            .position(|a| a == "--exec")
            .expect("--exec idx");
        assert_eq!(inv.args[exec_idx + 1], "gwshell-wsl-entry");

        let stage =
            build_wsl_stage_secrets_args("Ubuntu", "/home/alice/.local/bin/gwshell-wsl-entry");
        assert_eq!(
            stage,
            vec![
                "--distribution",
                "Ubuntu",
                "--exec",
                "/home/alice/.local/bin/gwshell-wsl-entry",
                "--stage-secrets"
            ]
        );
        let cleanup = build_wsl_cleanup_secrets_args(
            "Ubuntu",
            "/home/alice/.local/bin/gwshell-wsl-entry",
            "0123456789abcdef0123456789abcdef",
        );
        assert!(cleanup.contains(&"--cleanup-secrets".to_string()));

        assert_eq!(
            detect_host_runtime(Some("Ubuntu"), None, false),
            HostRuntime::InsideWsl
        );
        assert_eq!(
            detect_host_runtime(None, None, true),
            HostRuntime::WindowsHost
        );

        let direct = build_direct_wsl_entry_command(&WslLaunchPlan {
            distro: "Ubuntu".to_string(),
            wsl_workdir: "/home/alice/proj".to_string(),
            wsl_entry: "gwshell-wsl-entry".to_string(),
            agent: None,
            persist: None,
            git_parent_repo: None,
            orca_bot: false,
            mounts: Vec::new(),
            guest_env: BTreeMap::new(),
            secret_token: None,
            guest_cmd: vec!["/usr/local/bin/tool".to_string()],
        });
        assert!(!direct.args.contains(&"--distribution".to_string()));
        assert!(!direct.args.contains(&"--consume-secrets".to_string()));
        assert_eq!(direct.args, vec!["--", "/usr/local/bin/tool"]);

        let sub = build_wsl_gshell_subcommand_args(
            "Ubuntu",
            "/home/alice/.local/bin/gwshell-wsl-entry",
            "plugin",
            "arm64",
            Some("/mnt/c/Users/Alice"),
            Some("/mnt/c/Users/Alice/AppData/Roaming"),
            &["list".to_string(), "--json".to_string()],
        );
        assert!(sub.contains(&"--gshell-subcommand".to_string()));
        assert!(sub.contains(&"--host-arch".to_string()));
        assert!(sub.contains(&"arm64".to_string()));
        assert!(sub.contains(&"--win-userprofile-wsl".to_string()));
        assert!(sub.ends_with(&["--".to_string(), "list".to_string(), "--json".to_string()]));

        let svc =
            build_wsl_service_args("Ubuntu", "/home/alice/.local/bin/gwshell-wsl-entry", "show");
        assert_eq!(
            svc,
            vec![
                "--distribution",
                "Ubuntu",
                "--exec",
                "/home/alice/.local/bin/gwshell-wsl-entry",
                "--service",
                "show"
            ]
        );
        assert_eq!(
            build_direct_service_args("restart"),
            vec!["--service", "restart"]
        );
    }

    #[test]
    fn forwards_penguin_ai_sandbox_sock_via_wslenv_without_duplicating() {
        let base_plan = WslLaunchPlan {
            distro: "Ubuntu".to_string(),
            wsl_workdir: "/mnt/c/proj".to_string(),
            wsl_entry: "gwshell-wsl-entry".to_string(),
            agent: None,
            persist: None,
            git_parent_repo: None,
            orca_bot: false,
            mounts: Vec::new(),
            guest_env: BTreeMap::new(),
            secret_token: None,
            guest_cmd: vec!["claude".to_string()],
        };

        // Unset or whitespace-only leaves WSLENV absent.
        let unset =
            build_wsl_command_with_sandbox_sock(&base_plan, Some("   "), None).expect("unset sock");
        assert!(!unset.host_env.contains_key("WSLENV"));
        assert!(!unset.host_env.contains_key(PENGUIN_AI_SANDBOX_SOCK_ENV));

        // Windows host forwards variable and appends PENGUIN_AI_SANDBOX_SOCK/u to WSLENV.
        let win = build_wsl_command_with_sandbox_sock(
            &base_plan,
            Some("/run/user/1000/penguind/ai-sandbox.sock"),
            Some("TERM_PROGRAM/u:FOO/p"),
        )
        .expect("win sock");
        assert_eq!(
            win.host_env
                .get(PENGUIN_AI_SANDBOX_SOCK_ENV)
                .map(String::as_str),
            Some("/run/user/1000/penguind/ai-sandbox.sock")
        );
        assert_eq!(
            win.host_env.get("WSLENV").map(String::as_str),
            Some("TERM_PROGRAM/u:FOO/p:PENGUIN_AI_SANDBOX_SOCK/u")
        );

        // Existing WSLENV entry (case-insensitive name match) is not duplicated.
        assert_eq!(
            merge_wslenv_entry(
                Some("TERM_PROGRAM:penguin_ai_sandbox_sock/p"),
                PENGUIN_AI_SANDBOX_SOCK_WSLENV
            ),
            "TERM_PROGRAM:penguin_ai_sandbox_sock/p"
        );
        assert_eq!(
            merge_wslenv_entry(None, PENGUIN_AI_SANDBOX_SOCK_WSLENV),
            "PENGUIN_AI_SANDBOX_SOCK/u"
        );

        // Inside WSL passes PENGUIN_AI_SANDBOX_SOCK directly without setting WSLENV.
        let direct = build_direct_wsl_entry_command_with_sandbox_sock(
            &base_plan,
            Some("/run/user/1000/penguind/ai-sandbox.sock"),
        )
        .expect("direct sock");
        assert_eq!(
            direct
                .host_env
                .get(PENGUIN_AI_SANDBOX_SOCK_ENV)
                .map(String::as_str),
            Some("/run/user/1000/penguind/ai-sandbox.sock")
        );
        assert!(!direct.host_env.contains_key("WSLENV"));

        // Control characters fail loudly.
        assert!(
            build_wsl_command_with_sandbox_sock(&base_plan, Some("/tmp/bad\nsock"), None).is_err()
        );
    }

    #[test]
    fn service_unit_selection_prefers_penguind_and_falls_back_to_legacy() {
        let loaded_active = "LoadState=loaded\nActiveState=active\nMainPID=4242\n";
        let not_found = "LoadState=not-found\nActiveState=inactive\nMainPID=0\n";
        let masked = "LoadState=masked\nActiveState=inactive\nMainPID=0\n";

        assert!(is_systemd_unit_loaded(loaded_active));
        assert!(!is_systemd_unit_loaded(not_found));
        assert!(!is_systemd_unit_loaded(masked));

        assert_eq!(
            select_systemd_service_unit(loaded_active, Some(loaded_active)),
            DEFAULT_SERVICE_UNIT
        );
        assert_eq!(
            select_systemd_service_unit(not_found, Some(loaded_active)),
            LEGACY_SERVICE_UNIT
        );
        assert_eq!(
            select_systemd_service_unit(not_found, Some(not_found)),
            DEFAULT_SERVICE_UNIT
        );
        assert_eq!(
            select_systemd_service_unit(not_found, None),
            DEFAULT_SERVICE_UNIT
        );

        assert_eq!(
            build_systemctl_service_args("show", DEFAULT_SERVICE_UNIT).expect("show args"),
            vec![
                "--user",
                "show",
                "-p",
                "LoadState,ActiveState,MainPID",
                "penguind-user.service"
            ]
        );
        assert_eq!(
            build_wsl_systemctl_service_args("Ubuntu", "restart", LEGACY_SERVICE_UNIT)
                .expect("wsl restart args"),
            vec![
                "--distribution",
                "Ubuntu",
                "--exec",
                "systemctl",
                "--user",
                "restart",
                "penguintech-gshelld.service"
            ]
        );
        assert!(build_systemctl_service_args("enable", DEFAULT_SERVICE_UNIT).is_err());
    }
}
