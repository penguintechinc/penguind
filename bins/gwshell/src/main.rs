//! CLI launcher for `gvisor-windows-sandbox` (`gwshell`).
//!
//! Runs both Windows 11 natively-installed apps (`C:\...`, `.cmd`, `.exe`) and
//! WSL2/WSL3-installed Linux apps inside gVisor (`runsc` + `gshelld`), forwarding
//! Windows Credential Manager secrets strictly over stdin.

use penguin_sandbox_windows_core::args::{RewriteContext, rewrite_orca_and_agent_args};
use penguin_sandbox_windows_core::crypto::SecretValue;
use penguin_sandbox_windows_core::flags::FeatureFlags;
use penguin_sandbox_windows_core::orca::{SUPPORTED_AGENTS, render_windows_cmd_shim};
use penguin_sandbox_windows_core::resolver::{
    Arm64X64Runner, HostArch, MountMode, MountSpec, ResolveRequest, TargetEnv,
    canonical_agent_name, detect_windows_host_arch, is_valid_harness_slug, resolve_windows_app,
};
use penguin_sandbox_windows_core::telemetry::TelemetryHandle;
use penguin_sandbox_windows_core::wincred::{
    agent_secret_keys, encode_secrets_stdin, is_valid_env_key,
};
use penguin_sandbox_windows_core::winpath::{
    WinPath, check_wsl_or_drvfs_mount_path, is_sensitive_windows_path, parse_wsl_unc_path,
};
use penguin_sandbox_windows_core::wsl::{
    DEFAULT_SERVICE_UNIT, HostRuntime, LEGACY_SERVICE_UNIT, PENGUIN_AI_SANDBOX_SOCK_ENV,
    WslLaunchPlan, apply_sandbox_sock_env, build_direct_gshell_subcommand_args,
    build_direct_wsl_entry_command_with_sandbox_sock, build_systemctl_service_args,
    build_wsl_cleanup_secrets_args, build_wsl_command_with_sandbox_sock,
    build_wsl_gshell_subcommand_args, build_wsl_stage_secrets_args,
    build_wsl_systemctl_service_args, decode_wsl_output, detect_host_runtime,
    is_systemd_unit_loaded, parse_wsl_list_verbose, select_wsl_distro,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::time::Instant;

fn stdout_line(text: &str) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{text}");
    let _ = out.flush();
}

fn env_win_path(key: &str) -> Option<WinPath> {
    env::var(key).ok().and_then(|v| WinPath::parse(&v).ok())
}

fn parse_mount_spec(raw: &str) -> Result<MountSpec, String> {
    // Support `<src>:<dst>:<ro|rw>` with Unix or already-translated DrvFS paths.
    let mut parts = raw.rsplitn(3, ':');
    let mode_raw = parts
        .next()
        .ok_or_else(|| format!("invalid --mount spec (expected src:dst:ro|rw): {raw}"))?;
    let guest_path = parts
        .next()
        .ok_or_else(|| format!("invalid --mount spec (missing guest path): {raw}"))?;
    let source_wsl = parts
        .next()
        .ok_or_else(|| format!("invalid --mount spec (missing source path): {raw}"))?;
    let mode = match mode_raw {
        "ro" => MountMode::ReadOnly,
        "rw" => MountMode::ReadWrite,
        other => {
            return Err(format!(
                "invalid --mount mode '{other}' in '{raw}' (expected ro or rw)"
            ));
        }
    };
    Ok(MountSpec {
        source_wsl: source_wsl.to_string(),
        guest_path: guest_path.to_string(),
        mode,
    })
}

fn parse_host_runtime_flag(raw: &str) -> Result<HostRuntime, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(detect_host_runtime(
            env::var("WSL_DISTRO_NAME").ok().as_deref(),
            env::var("WSL_INTEROP").ok().as_deref(),
            cfg!(windows),
        )),
        "windows" | "win" | "win11" => Ok(HostRuntime::WindowsHost),
        "wsl" | "wsl2" | "wsl3" | "linux" => Ok(HostRuntime::InsideWsl),
        other => Err(format!(
            "invalid --host-runtime '{other}' (expected auto, windows, or wsl)"
        )),
    }
}

fn parse_host_arch_flag(raw: &str) -> Result<HostArch, String> {
    if raw.trim().eq_ignore_ascii_case("auto") {
        return detect_windows_host_arch(
            env::var("PROCESSOR_ARCHITECTURE").ok().as_deref(),
            env::var("PROCESSOR_ARCHITEW6432").ok().as_deref(),
            env::consts::ARCH,
        );
    }
    HostArch::parse(raw)
}

fn parse_arm64_runner_flag(raw: &str) -> Result<Arm64X64Runner, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "box64" => Ok(Arm64X64Runner::Box64),
        "wine-wow64" | "wow64" | "wine64" => Ok(Arm64X64Runner::WineWoW64),
        other => Err(format!(
            "invalid --arm64-x64-runner '{other}' (expected box64 or wine-wow64)"
        )),
    }
}

#[derive(Debug, Default)]
struct CommonOptions {
    distro: Option<String>,
    wsl_entry: String,
    agent: Option<String>,
    persist: Option<String>,
    git_parent_repo: Option<String>,
    target_env: TargetEnv,
    host_runtime: Option<HostRuntime>,
    host_arch: Option<HostArch>,
    arm64_x64_runner: Arm64X64Runner,
    win_root: Option<PathBuf>,
    workdir: Option<String>,
    extra_args: Vec<String>,
    mounts: Vec<MountSpec>,
    guest_env: BTreeMap<String, String>,
    experimental_wine: bool,
    dry_run: bool,
    json_out: bool,
    command: Vec<String>,
}

fn is_valid_persist_name(raw: &str) -> bool {
    let norm = raw.trim().to_ascii_lowercase();
    let bytes = norm.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if norm.contains("..") || norm.contains('/') || norm.contains('\\') {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-')
        })
}

fn parse_git_parent_repo_flag(raw: &str) -> Result<String, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "rw" | "read_write" | "read-write" => Ok("rw".to_string()),
        "ro" | "read_only" | "read-only" => Ok("ro".to_string()),
        "none" | "not-mounted" | "not_mounted" | "off" | "disabled" => Ok("none".to_string()),
        other => Err(format!(
            "invalid --git-parent-repo '{other}' (expected rw, ro, or none)"
        )),
    }
}

fn parse_common_options(args: &[String]) -> Result<CommonOptions, String> {
    let env_exp_wine = env::var("GWSHELL_EXPERIMENTAL_WINE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut opts = CommonOptions {
        wsl_entry: env::var("GWSHELL_WSL_ENTRY")
            .unwrap_or_else(|_| "gwshell-wsl-entry".to_string()),
        experimental_wine: env_exp_wine,
        ..CommonOptions::default()
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                opts.command.extend_from_slice(&args[i + 1..]);
                break;
            }
            "--distro" => {
                i += 1;
                opts.distro = Some(args.get(i).ok_or("--distro requires a name")?.clone());
            }
            "--wsl-entry" => {
                i += 1;
                opts.wsl_entry = args.get(i).ok_or("--wsl-entry requires a path")?.clone();
            }
            "--agent" => {
                i += 1;
                opts.agent = Some(args.get(i).ok_or("--agent requires a value")?.clone());
            }
            "--persist" => {
                i += 1;
                let raw = args.get(i).ok_or("--persist requires a session name")?;
                let norm = raw.trim().to_ascii_lowercase();
                if !is_valid_persist_name(&norm) {
                    return Err(format!(
                        "invalid --persist session name '{raw}' (must match [a-z0-9][a-z0-9._-]{{0,63}} without '..')"
                    ));
                }
                opts.persist = Some(norm);
            }
            "--git-parent-repo" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("--git-parent-repo requires a mode (rw, ro, or none)")?;
                opts.git_parent_repo = Some(parse_git_parent_repo_flag(raw)?);
            }
            "--target-env" => {
                i += 1;
                let v = args.get(i).ok_or("--target-env requires a value")?;
                opts.target_env = TargetEnv::parse(v)?;
            }
            "--host-runtime" => {
                i += 1;
                let v = args.get(i).ok_or("--host-runtime requires a value")?;
                opts.host_runtime = Some(parse_host_runtime_flag(v)?);
            }
            "--host-arch" => {
                i += 1;
                let v = args.get(i).ok_or("--host-arch requires a value")?;
                opts.host_arch = Some(parse_host_arch_flag(v)?);
            }
            "--arm64-x64-runner" => {
                i += 1;
                let v = args.get(i).ok_or("--arm64-x64-runner requires a value")?;
                opts.arm64_x64_runner = parse_arm64_runner_flag(v)?;
            }
            "--win-root" => {
                i += 1;
                let v = args.get(i).ok_or("--win-root requires a directory")?;
                opts.win_root = Some(PathBuf::from(v));
            }
            "--workdir" => {
                i += 1;
                opts.workdir = Some(args.get(i).ok_or("--workdir requires a path")?.clone());
            }
            "--add-dir" | "-add-dir" | "--plugin-dir" => {
                let flag = args[i].clone();
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| format!("{flag} requires a path"))?;
                opts.extra_args.push(flag);
                opts.extra_args.push(val.clone());
            }
            "--mount" => {
                i += 1;
                let v = args.get(i).ok_or("--mount requires src:dst:ro|rw")?;
                opts.mounts.push(parse_mount_spec(v)?);
            }
            "--env" => {
                i += 1;
                let v = args.get(i).ok_or("--env requires KEY=VALUE")?;
                let (k, val) = v
                    .split_once('=')
                    .ok_or_else(|| format!("invalid --env entry (expected KEY=VALUE): {v}"))?;
                if !is_valid_env_key(k) {
                    return Err(format!("invalid --env key: {k}"));
                }
                opts.guest_env.insert(k.to_string(), val.to_string());
            }
            "--env-from" => {
                i += 1;
                let k = args.get(i).ok_or("--env-from requires a key")?;
                if !is_valid_env_key(k) {
                    return Err(format!("invalid --env-from key: {k}"));
                }
                if let Ok(val) = env::var(k) {
                    opts.guest_env.insert(k.clone(), val);
                }
            }
            "--experimental-wine" => opts.experimental_wine = true,
            "--dry-run" => opts.dry_run = true,
            "--json" => opts.json_out = true,
            other => {
                return Err(format!("unknown flag '{other}'"));
            }
        }
        i += 1;
    }
    if opts.git_parent_repo.is_none()
        && let Some(raw) = env::var("GSHELL_GIT_PARENT_REPO")
            .ok()
            .filter(|v| !v.trim().is_empty())
    {
        opts.git_parent_repo = Some(
            parse_git_parent_repo_flag(&raw)
                .map_err(|e| format!("invalid GSHELL_GIT_PARENT_REPO '{raw}': {e}"))?,
        );
    }
    Ok(opts)
}

fn translate_workdir(
    raw: Option<&str>,
    wsl_mount_root: &str,
    user_profile: Option<&WinPath>,
    appdata: Option<&WinPath>,
    local_appdata: Option<&WinPath>,
    target_distro: Option<&str>,
) -> Result<String, String> {
    let fallback_owned;
    let src = match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => s,
        None => {
            fallback_owned = env::current_dir()
                .map_err(|e| format!("failed reading current directory: {e}"))?
                .to_string_lossy()
                .into_owned();
            &fallback_owned
        }
    };

    if let Some(unc) = parse_wsl_unc_path(src)? {
        if let Some(expected) = target_distro
            && !unc.distro.eq_ignore_ascii_case(expected)
        {
            return Err(format!(
                "WSL workdir distro '{}' does not match target WSL distro '{expected}'",
                unc.distro
            ));
        }
        if let Some(reason) = check_wsl_or_drvfs_mount_path(
            &unc.posix_path,
            wsl_mount_root,
            user_profile,
            appdata,
            local_appdata,
        ) {
            return Err(format!(
                "refusing to use sensitive WSL workdir {}: {reason}",
                unc.posix_path
            ));
        }
        return Ok(unc.posix_path);
    }
    if src.starts_with('/') {
        if let Some(reason) =
            check_wsl_or_drvfs_mount_path(src, wsl_mount_root, user_profile, appdata, local_appdata)
        {
            return Err(format!("refusing to use sensitive workdir {src}: {reason}"));
        }
        return penguin_sandbox_windows_core::winpath::normalize_posix_guest_path(src);
    }
    let win = WinPath::parse(src)?;
    if let Some(reason) = is_sensitive_windows_path(&win, user_profile, appdata, local_appdata) {
        return Err(format!("refusing to use sensitive workdir {win}: {reason}"));
    }
    win.to_wsl_drvfs(wsl_mount_root)
}

fn split_run_command(
    agent_opt: Option<&str>,
    command_vec: &[String],
) -> Result<(String, Vec<String>), String> {
    if let Some(agent) = agent_opt {
        if command_vec.is_empty() {
            return Ok((agent.to_string(), Vec::new()));
        }
        let first = &command_vec[0];
        if !first.starts_with('-')
            && canonical_agent_name(first) == canonical_agent_name(agent)
            && canonical_agent_name(agent).is_some()
        {
            return Ok((first.clone(), command_vec[1..].to_vec()));
        }
        return Ok((agent.to_string(), command_vec.to_vec()));
    }
    if let Some(first) = command_vec.first() {
        return Ok((first.clone(), command_vec[1..].to_vec()));
    }
    Err("run requires either --agent <name> or `-- <command> [args...]`".to_string())
}

fn build_resolve_request(
    opts: &CommonOptions,
    command: &str,
    flags: &FeatureFlags,
    host_arch: HostArch,
    target_distro: Option<String>,
) -> ResolveRequest {
    let wsl_mount_root = env::var("GWSHELL_WSL_MOUNT_ROOT").unwrap_or_else(|_| "/mnt".to_string());
    let path_entries: Vec<String> = env::var("GWSHELL_WIN_PATH")
        .or_else(|_| {
            if cfg!(windows) {
                env::var("PATH")
            } else {
                Err(env::VarError::NotPresent)
            }
        })
        .unwrap_or_default()
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    ResolveRequest {
        command: command.to_string(),
        agent_hint: opts.agent.clone(),
        host_arch,
        wsl_mount_root,
        win_fs_root: opts.win_root.clone(),
        user_profile: env_win_path("USERPROFILE"),
        appdata: env_win_path("APPDATA"),
        local_appdata: env_win_path("LOCALAPPDATA"),
        program_files: env_win_path("ProgramFiles"),
        program_files_x86: env_win_path("ProgramFiles(x86)"),
        path_entries,
        wine_enabled: flags.wine_pe_runner_enabled(),
        experimental_wine: opts.experimental_wine,
        target_distro,
        arm64_x64_runner: opts.arm64_x64_runner,
        target_env: opts.target_env,
    }
}

fn resolve_default_wincred_helper() -> Option<String> {
    if let Ok(explicit) = env::var("GWSHELL_WINCRED_CMD") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if cfg!(windows)
        && let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let candidate = dir.join("gwshell-wincred.ps1");
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    None
}

fn collect_secrets(
    agent: Option<&str>,
    flags: &FeatureFlags,
) -> Result<BTreeMap<String, SecretValue>, String> {
    let mut secrets = BTreeMap::new();
    if !flags.wincred_stdin_enabled() {
        return Ok(secrets);
    }
    let keys = agent_secret_keys(agent);
    let allow_env = env::var("GWSHELL_ALLOW_ENV_SECRETS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if allow_env {
        for key in keys {
            if let Ok(val) = env::var(key)
                && !val.is_empty()
            {
                secrets.insert((*key).to_string(), SecretValue::new(val));
            }
        }
    }
    if secrets.is_empty()
        && let Some(helper) = resolve_default_wincred_helper()
    {
        let fetched = fetch_secrets_from_helper(&helper, keys)?;
        secrets.extend(fetched);
    }
    Ok(secrets)
}

fn fetch_secrets_from_helper(
    helper: &str,
    keys: &[&str],
) -> Result<BTreeMap<String, SecretValue>, String> {
    let mut cmd = if helper.to_ascii_lowercase().ends_with(".ps1") {
        let ps_bin =
            env::var("GWSHELL_POWERSHELL_BIN").unwrap_or_else(|_| "powershell.exe".to_string());
        let mut c = Command::new(ps_bin);
        c.args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            helper,
        ]);
        c
    } else {
        Command::new(helper)
    };
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning wincred helper '{helper}': {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let input = format!("{}\n", keys.join("\n"));
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| format!("failed writing keys to wincred helper '{helper}': {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting on wincred helper: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "wincred helper '{helper}' exited with {}: {}",
            out.status,
            stderr.trim()
        ));
    }
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("invalid wincred helper JSON: {e}"))?;
    let mut map = BTreeMap::new();
    if let Some(obj) = parsed.get("secrets").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if is_valid_env_key(k)
                && let Some(s) = v.as_str().filter(|s| !s.is_empty())
            {
                map.insert(k.clone(), SecretValue::new(s));
            }
        }
    }
    Ok(map)
}

fn is_valid_stage_token(tok: &str) -> bool {
    tok.len() == 32
        && tok
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn stage_secrets_in_wsl(
    host_runtime: HostRuntime,
    wsl_bin: &str,
    distro: &str,
    wsl_entry: &str,
    secrets: &BTreeMap<String, SecretValue>,
) -> Result<String, String> {
    let frame = encode_secrets_stdin(secrets)?;
    let mut cmd = match host_runtime {
        HostRuntime::WindowsHost => {
            let mut c = Command::new(wsl_bin);
            c.env("WSL_UTF8", "1")
                .args(build_wsl_stage_secrets_args(distro, wsl_entry));
            c
        }
        HostRuntime::InsideWsl => {
            let mut c = Command::new(wsl_entry);
            c.arg("--stage-secrets");
            c
        }
    };
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning secret staging command: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(frame.as_bytes())
            .map_err(|e| format!("failed writing secrets envelope to staging command: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting on secret staging command: {e}"))?;
    if !out.status.success() {
        let stderr = decode_wsl_output(&out.stderr);
        return Err(format!(
            "secret staging failed ({}): {}",
            out.status,
            stderr.trim()
        ));
    }
    let token = decode_wsl_output(&out.stdout).trim().to_string();
    if !is_valid_stage_token(&token) {
        return Err(format!(
            "secret staging returned invalid token format (len={})",
            token.len()
        ));
    }
    Ok(token)
}

fn cleanup_staged_secrets(
    host_runtime: HostRuntime,
    wsl_bin: &str,
    distro: &str,
    wsl_entry: &str,
    token: &str,
) {
    let status = match host_runtime {
        HostRuntime::WindowsHost => Command::new(wsl_bin)
            .env("WSL_UTF8", "1")
            .args(build_wsl_cleanup_secrets_args(distro, wsl_entry, token))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
        HostRuntime::InsideWsl => Command::new(wsl_entry)
            .args(["--cleanup-secrets", token])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
    };
    if let Err(err) = status {
        tracing::warn!(error = %err, "failed cleaning up staged secret token");
    }
}

fn query_wsl_distros(
    wsl_bin: &str,
) -> Result<Vec<penguin_sandbox_windows_core::wsl::WslDistroInfo>, String> {
    let out = Command::new(wsl_bin)
        .env("WSL_UTF8", "1")
        .args(["--list", "--verbose"])
        .output()
        .map_err(|e| format!("failed invoking '{wsl_bin} --list --verbose': {e}"))?;
    if !out.status.success() {
        let stderr = decode_wsl_output(&out.stderr);
        return Err(format!(
            "'{wsl_bin} --list --verbose' failed ({}): {}",
            out.status,
            stderr.trim()
        ));
    }
    Ok(parse_wsl_list_verbose(&decode_wsl_output(&out.stdout)))
}

fn cmd_resolve(
    args: &[String],
    telemetry: &TelemetryHandle,
    flags: &FeatureFlags,
) -> Result<i32, String> {
    let span = tracing::info_span!("gwshell.resolve");
    let _enter = span.enter();
    let opts = parse_common_options(args)?;
    let cmd = opts
        .command
        .first()
        .ok_or("resolve requires `-- <command> [args...]`")?;
    let host_arch = match opts.host_arch {
        Some(a) => a,
        None => parse_host_arch_flag("auto")?,
    };
    let req = build_resolve_request(&opts, cmd, flags, host_arch, opts.distro.clone());
    let resolved = resolve_windows_app(&req)?;
    telemetry.set_mounts_configured(resolved.mounts.len() as u64);
    if opts.json_out {
        let text = serde_json::to_string_pretty(&resolved)
            .map_err(|e| format!("failed serializing resolution: {e}"))?;
        stdout_line(&text);
    } else {
        stdout_line(&format!(
            "kind={:?} host_arch={} pe_arch={} agent={} cmd={}",
            resolved.kind,
            host_arch.as_str(),
            resolved.pe_arch.map(|p| p.as_str()).unwrap_or("none"),
            resolved.agent.as_deref().unwrap_or("none"),
            resolved.guest_cmd.join(" ")
        ));
    }
    Ok(0)
}

fn cmd_run(
    args: &[String],
    telemetry: &TelemetryHandle,
    flags: &FeatureFlags,
) -> Result<i32, String> {
    let started = Instant::now();
    let span = tracing::info_span!("gwshell.run");
    let _enter = span.enter();

    let opts = parse_common_options(args)?;
    let (raw_cmd, cmd_tail) = split_run_command(opts.agent.as_deref(), &opts.command)?;

    let host_runtime = match opts.host_runtime {
        Some(r) => r,
        None => parse_host_runtime_flag("auto")?,
    };
    let host_arch = match opts.host_arch {
        Some(a) => a,
        None => parse_host_arch_flag("auto")?,
    };
    let wsl_mount_root = env::var("GWSHELL_WSL_MOUNT_ROOT").unwrap_or_else(|_| "/mnt".to_string());
    let wsl_bin = env::var("GWSHELL_WSL_BIN").unwrap_or_else(|_| "wsl.exe".to_string());

    let inferred_distro = opts.distro.clone().or_else(|| {
        opts.workdir
            .as_deref()
            .and_then(|w| parse_wsl_unc_path(w).ok().flatten())
            .map(|u| u.distro)
            .or_else(|| {
                parse_wsl_unc_path(&raw_cmd)
                    .ok()
                    .flatten()
                    .map(|u| u.distro)
            })
    });
    let distro = match host_runtime {
        HostRuntime::WindowsHost => {
            if opts.dry_run {
                inferred_distro.unwrap_or_else(|| "Ubuntu".to_string())
            } else {
                let list = query_wsl_distros(&wsl_bin)?;
                select_wsl_distro(&list, inferred_distro.as_deref())?.name
            }
        }
        HostRuntime::InsideWsl => inferred_distro
            .or_else(|| env::var("WSL_DISTRO_NAME").ok())
            .unwrap_or_else(|| "wsl".to_string()),
    };
    let target_distro = Some(distro.as_str());

    let req = build_resolve_request(&opts, &raw_cmd, flags, host_arch, Some(distro.clone()));
    let resolved = resolve_windows_app(&req)?;

    let wsl_workdir = translate_workdir(
        opts.workdir.as_deref(),
        &wsl_mount_root,
        req.user_profile.as_ref(),
        req.appdata.as_ref(),
        req.local_appdata.as_ref(),
        target_distro,
    )?;

    let host_env_map: BTreeMap<String, String> = env::vars().collect();
    let mut all_cli_args = opts.extra_args.clone();
    all_cli_args.extend(cmd_tail);
    let rewrite_ctx = RewriteContext {
        wsl_mount_root: &wsl_mount_root,
        win_fs_root: req.win_fs_root.as_deref(),
        user_profile: req.user_profile.as_ref(),
        appdata: req.appdata.as_ref(),
        local_appdata: req.local_appdata.as_ref(),
        target_distro,
        rewrite_enabled: flags.path_rewrite_enabled(),
    };
    let rewritten = rewrite_orca_and_agent_args(&all_cli_args, &host_env_map, &rewrite_ctx);
    for _ in &rewritten.blocked_paths {
        telemetry.record_denylist_block();
    }

    for m in &opts.mounts {
        if let Some(reason) = check_wsl_or_drvfs_mount_path(
            &m.source_wsl,
            &wsl_mount_root,
            req.user_profile.as_ref(),
            req.appdata.as_ref(),
            req.local_appdata.as_ref(),
        ) {
            return Err(format!(
                "refusing explicit --mount source {}: {reason}",
                m.source_wsl
            ));
        }
    }

    let mut mounts = resolved.mounts;
    for m in rewritten.mounts.into_iter().chain(opts.mounts) {
        if !mounts
            .iter()
            .any(|e| e.source_wsl == m.source_wsl && e.guest_path == m.guest_path)
        {
            mounts.push(m);
        }
    }
    let mut guest_env = resolved.guest_env;
    guest_env.extend(rewritten.env);
    guest_env.extend(opts.guest_env);

    let mut guest_cmd = resolved.guest_cmd;
    guest_cmd.extend(rewritten.args);

    let mut secrets = collect_secrets(resolved.agent.as_deref(), flags)?;
    if rewritten.orca_bot {
        for key in [
            "ORCA_BOT_TOOLS_TOKEN",
            "ORCA_MCP_TOKEN",
            "ORCA_AGENT_SESSION_TOOL_TOKEN",
        ] {
            if let Some(val) = host_env_map.get(key).filter(|v| !v.trim().is_empty()) {
                secrets.insert(key.to_string(), SecretValue::new(val.clone()));
            }
        }
    }
    let has_secrets = !secrets.is_empty();

    let staged_token = if has_secrets {
        if opts.dry_run {
            Some("<staged-on-run>".to_string())
        } else {
            Some(stage_secrets_in_wsl(
                host_runtime,
                &wsl_bin,
                &distro,
                &opts.wsl_entry,
                &secrets,
            )?)
        }
    } else {
        None
    };

    let plan = WslLaunchPlan {
        distro: distro.clone(),
        wsl_workdir,
        wsl_entry: opts.wsl_entry.clone(),
        agent: resolved.agent.clone(),
        persist: opts.persist.clone(),
        git_parent_repo: opts.git_parent_repo.clone(),
        orca_bot: rewritten.orca_bot,
        mounts: mounts.clone(),
        guest_env,
        secret_token: staged_token.clone(),
        guest_cmd,
    };

    let sandbox_sock = host_env_map
        .get(PENGUIN_AI_SANDBOX_SOCK_ENV)
        .map(String::as_str);
    let existing_wslenv = host_env_map.get("WSLENV").map(String::as_str);
    let (program, invocation) = match host_runtime {
        HostRuntime::WindowsHost => (
            wsl_bin.clone(),
            build_wsl_command_with_sandbox_sock(&plan, sandbox_sock, existing_wslenv)?,
        ),
        HostRuntime::InsideWsl => (
            opts.wsl_entry.clone(),
            build_direct_wsl_entry_command_with_sandbox_sock(&plan, sandbox_sock)?,
        ),
    };

    telemetry.record_launch();
    telemetry.set_mounts_configured(mounts.len() as u64);
    telemetry.record_launch_duration_ms(started.elapsed().as_secs_f64() * 1000.0);
    tracing::info!(
        kind = ?resolved.kind,
        host_runtime = ?host_runtime,
        host_arch = host_arch.as_str(),
        mounts = mounts.len(),
        secrets_count = secrets.len(),
        blocked_paths = rewritten.blocked_paths.len(),
        "prepared gwshell launch"
    );

    if opts.dry_run {
        let masked_keys: Vec<&String> = secrets.keys().collect();
        let doc = json!({
            "program": program,
            "invocation": invocation,
            "host_runtime": host_runtime,
            "host_arch": host_arch.as_str(),
            "kind": resolved.kind,
            "pe_arch": resolved.pe_arch.map(|p| p.as_str()),
            "secret_keys_forwarded": masked_keys,
            "blocked_paths": rewritten.blocked_paths,
        });
        stdout_line(&serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?);
        return Ok(0);
    }

    let mut cmd = Command::new(&program);
    cmd.args(&invocation.args);
    for (k, v) in &invocation.host_env {
        cmd.env(k, v);
    }
    if host_runtime == HostRuntime::InsideWsl {
        cmd.current_dir(&plan.wsl_workdir);
    }
    // Keep stdin inherited so interactive TUIs see a real TTY/ConPTY.
    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            if let Some(ref tok) = staged_token {
                cleanup_staged_secrets(host_runtime, &wsl_bin, &distro, &opts.wsl_entry, tok);
            }
            return Err(format!("failed spawning '{program}': {e}"));
        }
    };

    let status = child
        .wait()
        .map_err(|e| format!("failed waiting on '{program}': {e}"))?;
    Ok(status.code().unwrap_or(1))
}

fn cmd_doctor(args: &[String], telemetry: &TelemetryHandle) -> Result<i32, String> {
    let opts = parse_common_options(args)?;
    let host_runtime = match opts.host_runtime {
        Some(r) => r,
        None => parse_host_runtime_flag("auto")?,
    };
    let host_arch = match opts.host_arch {
        Some(a) => a,
        None => parse_host_arch_flag("auto")?,
    };
    let wsl_bin = env::var("GWSHELL_WSL_BIN").unwrap_or_else(|_| "wsl.exe".to_string());
    let distros = if host_runtime == HostRuntime::WindowsHost {
        query_wsl_distros(&wsl_bin).unwrap_or_default()
    } else {
        Vec::new()
    };
    let selected = if host_runtime == HostRuntime::WindowsHost && !distros.is_empty() {
        select_wsl_distro(&distros, opts.distro.as_deref()).ok()
    } else {
        None
    };

    let mut extra_env = BTreeMap::new();
    let sandbox_sock = env::var(PENGUIN_AI_SANDBOX_SOCK_ENV).ok();
    let existing_wslenv = env::var("WSLENV").ok();
    apply_sandbox_sock_env(
        &mut extra_env,
        sandbox_sock.as_deref(),
        existing_wslenv.as_deref(),
        host_runtime == HostRuntime::InsideWsl,
    )?;

    let entry_status = match host_runtime {
        HostRuntime::InsideWsl => {
            let mut cmd = Command::new(&opts.wsl_entry);
            cmd.arg("--doctor");
            for (k, v) in &extra_env {
                cmd.env(k, v);
            }
            cmd.output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| serde_json::from_slice::<serde_json::Value>(&o.stdout).ok())
        }
        HostRuntime::WindowsHost => selected.as_ref().and_then(|d| {
            let mut cmd = Command::new(&wsl_bin);
            cmd.env("WSL_UTF8", "1").args([
                "--distribution",
                &d.name,
                "--exec",
                &opts.wsl_entry,
                "--doctor",
            ]);
            for (k, v) in &extra_env {
                cmd.env(k, v);
            }
            cmd.output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| {
                    serde_json::from_str::<serde_json::Value>(&decode_wsl_output(&o.stdout)).ok()
                })
        }),
    };

    telemetry.record_launch();
    tracing::info!(
        host_runtime = ?host_runtime,
        host_arch = host_arch.as_str(),
        distros_found = distros.len(),
        "completed gwshell doctor check"
    );

    let report = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "host_runtime": host_runtime,
        "host_arch": host_arch.as_str(),
        "wsl_distros": distros,
        "selected_distro": selected,
        "wsl_entry_doctor": entry_status,
    });
    if opts.json_out {
        stdout_line(&serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?);
    } else {
        stdout_line(&format!(
            "gwshell doctor: runtime={host_runtime:?} arch={} distros={} entry_ok={}",
            host_arch.as_str(),
            distros.len(),
            entry_status.is_some()
        ));
    }
    Ok(0)
}

fn host_arch_plugin_tag(arch: HostArch) -> &'static str {
    match arch {
        HostArch::X86_64 => "amd64",
        HostArch::Arm64 => "arm64",
    }
}

fn translate_windows_plugin_arg(
    raw: &str,
    wsl_mount_root: &str,
    user_profile: Option<&WinPath>,
    appdata: Option<&WinPath>,
    local_appdata: Option<&WinPath>,
) -> Result<String, String> {
    if let Ok(win) = WinPath::parse(raw) {
        if let Some(reason) = is_sensitive_windows_path(&win, user_profile, appdata, local_appdata)
        {
            return Err(format!(
                "refusing sensitive Windows plugin path {win}: {reason}"
            ));
        }
        return win.to_wsl_drvfs(wsl_mount_root);
    }
    Ok(raw.to_string())
}

fn cmd_passthrough_gshell(
    subcmd: &str,
    args: &[String],
    telemetry: &TelemetryHandle,
) -> Result<i32, String> {
    let mut distro: Option<String> = None;
    let mut wsl_entry =
        env::var("GWSHELL_WSL_ENTRY").unwrap_or_else(|_| "gwshell-wsl-entry".to_string());
    let mut host_runtime: Option<HostRuntime> = None;
    let mut host_arch: Option<HostArch> = None;
    let mut shim_dir: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut forwarded = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--distro" => {
                i += 1;
                distro = Some(args.get(i).ok_or("--distro requires a name")?.clone());
            }
            "--wsl-entry" => {
                i += 1;
                wsl_entry = args.get(i).ok_or("--wsl-entry requires a path")?.clone();
            }
            "--host-runtime" => {
                i += 1;
                host_runtime = Some(parse_host_runtime_flag(
                    args.get(i).ok_or("--host-runtime requires a value")?,
                )?);
            }
            "--host-arch" => {
                i += 1;
                host_arch = Some(parse_host_arch_flag(
                    args.get(i).ok_or("--host-arch requires a value")?,
                )?);
            }
            "--shim-dir" => {
                i += 1;
                shim_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--shim-dir requires a path")?,
                ));
            }
            "--dry-run" => {
                dry_run = true;
            }
            other => {
                forwarded.push(other.to_string());
            }
        }
        i += 1;
    }

    let rt = match host_runtime {
        Some(r) => r,
        None => parse_host_runtime_flag("auto")?,
    };
    let arch = match host_arch {
        Some(a) => a,
        None => parse_host_arch_flag("auto")?,
    };
    let arch_tag = host_arch_plugin_tag(arch);
    let wsl_mount_root = env::var("GWSHELL_WSL_MOUNT_ROOT").unwrap_or_else(|_| "/mnt".to_string());
    let user_profile = env_win_path("USERPROFILE");
    let appdata = env_win_path("APPDATA");
    let local_appdata = env_win_path("LOCALAPPDATA");

    let mut translated_args = Vec::with_capacity(forwarded.len());
    for a in &forwarded {
        translated_args.push(translate_windows_plugin_arg(
            a,
            &wsl_mount_root,
            user_profile.as_ref(),
            appdata.as_ref(),
            local_appdata.as_ref(),
        )?);
    }

    let win_profile_wsl = user_profile
        .as_ref()
        .and_then(|p| p.to_wsl_drvfs(&wsl_mount_root).ok());
    let win_appdata_wsl = appdata
        .as_ref()
        .and_then(|p| p.to_wsl_drvfs(&wsl_mount_root).ok());
    let wsl_bin = env::var("GWSHELL_WSL_BIN").unwrap_or_else(|_| "wsl.exe".to_string());

    let selected_distro = match rt {
        HostRuntime::WindowsHost => {
            if dry_run {
                distro.clone().unwrap_or_else(|| "Ubuntu".to_string())
            } else {
                let list = query_wsl_distros(&wsl_bin)?;
                select_wsl_distro(&list, distro.as_deref())?.name
            }
        }
        HostRuntime::InsideWsl => distro
            .clone()
            .or_else(|| env::var("WSL_DISTRO_NAME").ok())
            .unwrap_or_else(|| "wsl".to_string()),
    };

    let (program, full_args) = match rt {
        HostRuntime::WindowsHost => (
            wsl_bin.clone(),
            build_wsl_gshell_subcommand_args(
                &selected_distro,
                &wsl_entry,
                subcmd,
                arch_tag,
                win_profile_wsl.as_deref(),
                win_appdata_wsl.as_deref(),
                &translated_args,
            ),
        ),
        HostRuntime::InsideWsl => (
            wsl_entry.clone(),
            build_direct_gshell_subcommand_args(
                subcmd,
                arch_tag,
                win_profile_wsl.as_deref(),
                win_appdata_wsl.as_deref(),
                &translated_args,
            ),
        ),
    };

    let mut host_env = BTreeMap::new();
    if rt == HostRuntime::WindowsHost {
        host_env.insert("WSL_UTF8".to_string(), "1".to_string());
    }
    let sandbox_sock = env::var(PENGUIN_AI_SANDBOX_SOCK_ENV).ok();
    let existing_wslenv = env::var("WSLENV").ok();
    apply_sandbox_sock_env(
        &mut host_env,
        sandbox_sock.as_deref(),
        existing_wslenv.as_deref(),
        rt == HostRuntime::InsideWsl,
    )?;

    telemetry.record_launch();
    if dry_run {
        let doc = json!({
            "program": program,
            "args": full_args,
            "host_env": host_env,
            "subcommand": subcmd,
            "host_runtime": rt,
            "host_arch": arch_tag,
            "win_userprofile_wsl": win_profile_wsl,
            "win_appdata_wsl": win_appdata_wsl,
        });
        stdout_line(&serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?);
        return Ok(0);
    }

    let mut cmd = Command::new(&program);
    cmd.args(&full_args);
    for (k, v) in &host_env {
        cmd.env(k, v);
    }
    let status = cmd
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|e| format!("failed executing '{program}': {e}"))?;
    let code = status.code().unwrap_or(1);

    let is_mutating_plugin = subcmd == "plugin"
        && matches!(
            forwarded.first().map(String::as_str),
            Some("install") | Some("uninstall") | Some("enable") | Some("disable")
        );
    if code == 0 && is_mutating_plugin {
        let target_shim_dir = shim_dir.or_else(|| {
            if cfg!(windows) {
                env::var_os("LOCALAPPDATA")
                    .map(|d| PathBuf::from(d).join("gwshell").join("bin"))
                    .filter(|p| p.is_dir())
            } else {
                None
            }
        });
        if let Some(sd) = target_shim_dir {
            let exe_str = env::current_exe()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "gwshell.exe".to_string());
            let mut shim_args = vec![
                "--dir".to_string(),
                sd.to_string_lossy().into_owned(),
                "--gwshell-exe".to_string(),
                exe_str,
                "--wsl-entry".to_string(),
                wsl_entry.clone(),
            ];
            if let Some(d) = distro {
                shim_args.push("--distro".to_string());
                shim_args.push(d);
            }
            let _ = cmd_install_shims(&shim_args);
        }
    }
    Ok(code)
}

fn cmd_install_shims(args: &[String]) -> Result<i32, String> {
    let mut dir: Option<PathBuf> = None;
    let mut gwshell_exe = env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "gwshell.exe".to_string());
    let mut distro: Option<String> = None;
    let mut wsl_entry: Option<String> = None;
    let mut extra_harnesses: Vec<String> = Vec::new();
    let mut posix = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = Some(PathBuf::from(args.get(i).ok_or("--dir requires a path")?));
            }
            "--gwshell-exe" => {
                i += 1;
                gwshell_exe = args.get(i).ok_or("--gwshell-exe requires a path")?.clone();
            }
            "--distro" => {
                i += 1;
                distro = Some(args.get(i).ok_or("--distro requires a name")?.clone());
            }
            "--wsl-entry" => {
                i += 1;
                wsl_entry = Some(args.get(i).ok_or("--wsl-entry requires a path")?.clone());
            }
            "--harnesses" => {
                i += 1;
                let csv = args.get(i).ok_or("--harnesses requires a csv list")?;
                for item in csv.split(',') {
                    let slug = item.trim().to_ascii_lowercase();
                    if !slug.is_empty() {
                        if !is_valid_harness_slug(&slug) {
                            return Err(format!("invalid harness name '{slug}' in --harnesses"));
                        }
                        if !extra_harnesses.contains(&slug) {
                            extra_harnesses.push(slug);
                        }
                    }
                }
            }
            "--posix" => posix = true,
            other => return Err(format!("unknown install-shims flag '{other}'")),
        }
        i += 1;
    }
    let out_dir = dir.ok_or("install-shims requires --dir <path>")?;
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("failed creating shim dir {}: {e}", out_dir.display()))?;
    let mut all_agents: Vec<String> = SUPPORTED_AGENTS.iter().map(|s| (*s).to_string()).collect();
    for h in extra_harnesses {
        if !all_agents.contains(&h) {
            all_agents.push(h);
        }
    }
    for agent in &all_agents {
        let content =
            render_windows_cmd_shim(&gwshell_exe, agent, distro.as_deref(), wsl_entry.as_deref());
        fs::write(out_dir.join(format!("gwshell-wrap-{agent}.cmd")), &content)
            .map_err(|e| format!("failed writing wrapper shim for {agent}: {e}"))?;
        fs::write(out_dir.join(format!("g{agent}.cmd")), &content)
            .map_err(|e| format!("failed writing short shim for {agent}: {e}"))?;
        if posix {
            let dflag = distro
                .as_deref()
                .map(|d| format!(" --distro '{d}'"))
                .unwrap_or_default();
            let entry_flag = wsl_entry
                .as_deref()
                .map(|e| format!(" --wsl-entry '{e}'"))
                .unwrap_or_default();
            let sh_body = format!(
                "#!/usr/bin/env bash\nset -euo pipefail\nexec '{gwshell_exe}' run --agent {agent}{dflag}{entry_flag} -- \"$@\"\n"
            );
            let p = out_dir.join(format!("gwshell-wrap-{agent}"));
            fs::write(&p, sh_body)
                .map_err(|e| format!("failed writing POSIX shim {}: {e}", p.display()))?;
        }
    }
    stdout_line(&format!(
        "Installed {} agent shims in {}",
        all_agents.len() * 2,
        out_dir.display()
    ));
    Ok(0)
}

fn parse_service_verb(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "show" => Ok("show"),
        "start" => Ok("start"),
        "stop" => Ok("stop"),
        "restart" => Ok("restart"),
        other => Err(format!(
            "invalid service verb '{other}' (expected show, start, stop, or restart)"
        )),
    }
}

#[derive(Debug, Clone)]
struct ServiceCmdResult {
    status_code: i32,
    stdout: String,
    stderr: String,
}

/// Runs `service <show|start|stop|restart>`, preferring `penguind-user.service`
/// and falling back to `penguintech-gshelld.service` when `LoadState=loaded` is absent.
fn execute_service_verb<F>(verb: &str, mut run_systemctl: F) -> Result<(i32, String), String>
where
    F: FnMut(&str, &str) -> Result<ServiceCmdResult, String>,
{
    let primary_show = run_systemctl("show", DEFAULT_SERVICE_UNIT);
    let primary_loaded = primary_show
        .as_ref()
        .is_ok_and(|res| res.status_code == 0 && is_systemd_unit_loaded(&res.stdout));

    let (selected_unit, chosen_show) = if primary_loaded {
        (DEFAULT_SERVICE_UNIT, primary_show)
    } else {
        let legacy_show = run_systemctl("show", LEGACY_SERVICE_UNIT);
        let legacy_loaded = legacy_show
            .as_ref()
            .is_ok_and(|res| res.status_code == 0 && is_systemd_unit_loaded(&res.stdout));
        if legacy_loaded {
            (LEGACY_SERVICE_UNIT, legacy_show)
        } else if primary_show.is_ok() {
            (DEFAULT_SERVICE_UNIT, primary_show)
        } else if legacy_show.is_ok() {
            (LEGACY_SERVICE_UNIT, legacy_show)
        } else {
            return Err(format!(
                "failed querying {DEFAULT_SERVICE_UNIT} ({}) and {LEGACY_SERVICE_UNIT} ({})",
                primary_show.err().unwrap_or_default(),
                legacy_show.err().unwrap_or_default()
            ));
        }
    };

    if verb == "show" {
        let res = chosen_show?;
        if !res.stderr.is_empty() {
            let mut err = io::stderr().lock();
            let _ = err.write_all(res.stderr.as_bytes());
        }
        return Ok((res.status_code, res.stdout));
    }

    let action = run_systemctl(verb, selected_unit)?;
    if !action.stderr.is_empty() {
        let mut err = io::stderr().lock();
        let _ = err.write_all(action.stderr.as_bytes());
    }
    Ok((action.status_code, action.stdout))
}

fn cmd_wsl_service(args: &[String], telemetry: &TelemetryHandle) -> Result<i32, String> {
    let mut distro: Option<String> = None;
    let mut host_runtime: Option<HostRuntime> = None;
    let mut dry_run = false;
    let mut verb: Option<&'static str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--distro" => {
                i += 1;
                distro = Some(args.get(i).ok_or("--distro requires a name")?.clone());
            }
            "--wsl-entry" => {
                i += 1;
                let _ = args.get(i).ok_or("--wsl-entry requires a path")?;
            }
            "--host-runtime" => {
                i += 1;
                host_runtime = Some(parse_host_runtime_flag(
                    args.get(i).ok_or("--host-runtime requires a value")?,
                )?);
            }
            "--dry-run" => {
                dry_run = true;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown argument for `gwshell service`: {other}"));
            }
            other => {
                if verb.is_some() {
                    return Err("`gwshell service` accepts exactly one verb".to_string());
                }
                verb = Some(parse_service_verb(other)?);
            }
        }
        i += 1;
    }
    let verb = verb.ok_or("Usage: gwshell service <show|start|stop|restart> [options]")?;

    let rt = match host_runtime {
        Some(r) => r,
        None => parse_host_runtime_flag("auto")?,
    };
    let wsl_bin = env::var("GWSHELL_WSL_BIN").unwrap_or_else(|_| "wsl.exe".to_string());
    let selected_distro = match rt {
        HostRuntime::WindowsHost => {
            if dry_run {
                distro.clone().unwrap_or_else(|| "Ubuntu".to_string())
            } else {
                let list = query_wsl_distros(&wsl_bin)?;
                select_wsl_distro(&list, distro.as_deref())?.name
            }
        }
        HostRuntime::InsideWsl => distro
            .clone()
            .or_else(|| env::var("WSL_DISTRO_NAME").ok())
            .unwrap_or_else(|| "wsl".to_string()),
    };

    let mut host_env = BTreeMap::new();
    if rt == HostRuntime::WindowsHost {
        host_env.insert("WSL_UTF8".to_string(), "1".to_string());
    }
    let sandbox_sock = env::var(PENGUIN_AI_SANDBOX_SOCK_ENV).ok();
    let existing_wslenv = env::var("WSLENV").ok();
    apply_sandbox_sock_env(
        &mut host_env,
        sandbox_sock.as_deref(),
        existing_wslenv.as_deref(),
        rt == HostRuntime::InsideWsl,
    )?;

    let (program, preview_args) = match rt {
        HostRuntime::WindowsHost => (
            wsl_bin.clone(),
            build_wsl_systemctl_service_args(&selected_distro, verb, DEFAULT_SERVICE_UNIT)?,
        ),
        HostRuntime::InsideWsl => (
            "systemctl".to_string(),
            build_systemctl_service_args(verb, DEFAULT_SERVICE_UNIT)?,
        ),
    };

    telemetry.record_launch();
    if dry_run {
        let doc = json!({
            "program": program,
            "args": preview_args,
            "host_env": host_env,
            "service_verb": verb,
            "preferred_unit": DEFAULT_SERVICE_UNIT,
            "fallback_unit": LEGACY_SERVICE_UNIT,
            "host_runtime": rt,
        });
        stdout_line(&serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?);
        return Ok(0);
    }

    let (code, stdout_text) = execute_service_verb(verb, |step_verb, unit| {
        let step_args = match rt {
            HostRuntime::WindowsHost => {
                build_wsl_systemctl_service_args(&selected_distro, step_verb, unit)?
            }
            HostRuntime::InsideWsl => build_systemctl_service_args(step_verb, unit)?,
        };
        let mut cmd = Command::new(&program);
        cmd.args(&step_args);
        for (k, v) in &host_env {
            cmd.env(k, v);
        }
        let output = cmd
            .output()
            .map_err(|e| format!("failed spawning {program} for `service {step_verb}`: {e}"))?;
        let stdout = if rt == HostRuntime::WindowsHost {
            decode_wsl_output(&output.stdout)
        } else {
            String::from_utf8_lossy(&output.stdout).into_owned()
        };
        let stderr = if rt == HostRuntime::WindowsHost {
            decode_wsl_output(&output.stderr)
        } else {
            String::from_utf8_lossy(&output.stderr).into_owned()
        };
        Ok(ServiceCmdResult {
            status_code: output.status.code().unwrap_or(1),
            stdout,
            stderr,
        })
    })?;

    if !stdout_text.is_empty() {
        let mut out = io::stdout().lock();
        let _ = out.write_all(stdout_text.as_bytes());
        let _ = out.flush();
    }
    Ok(code)
}

fn print_usage() {
    stdout_line(
        "Usage: gwshell <run|resolve|doctor|install-shims|plugin|mcp|harness|kube|ps|stop|clean|cleanup|prune|daemon|session|upgrade|service> [--git-parent-repo <rw|ro|none>] [options] [-- <command> [args...]]",
    );
}

fn main() -> ExitCode {
    let telemetry = TelemetryHandle::init("gwshell");
    let flags = FeatureFlags::load();
    let raw: Vec<String> = env::args().skip(1).collect();
    let Some(sub) = raw.first().map(String::as_str) else {
        print_usage();
        telemetry.flush_otlp();
        return ExitCode::from(2);
    };
    let rest = &raw[1..];
    let result = match sub {
        "run" => cmd_run(rest, &telemetry, &flags),
        "resolve" => cmd_resolve(rest, &telemetry, &flags),
        "doctor" => cmd_doctor(rest, &telemetry),
        "install-shims" => cmd_install_shims(rest),
        "plugin" | "mcp" | "harness" | "kube" | "ps" | "stop" | "clean" | "daemon" | "session"
        | "upgrade" => cmd_passthrough_gshell(sub, rest, &telemetry),
        "cleanup" | "prune" => cmd_passthrough_gshell("clean", rest, &telemetry),
        "service" => cmd_wsl_service(rest, &telemetry),
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(0)
        }
        other => Err(format!("unknown subcommand '{other}'")),
    };
    telemetry.flush_otlp();
    match result {
        Ok(code) => ExitCode::from((code & 0xff) as u8),
        Err(err) => {
            tracing::error!(error = %err, "gwshell command failed");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mount_specs_and_runtime_flags() {
        let m = parse_mount_spec("/mnt/c/proj:/mnt/c/proj:rw").expect("parse mount");
        assert_eq!(m.source_wsl, "/mnt/c/proj");
        assert_eq!(m.guest_path, "/mnt/c/proj");
        assert_eq!(m.mode, MountMode::ReadWrite);
        assert!(parse_mount_spec("/mnt/c/proj:bad").is_err());

        assert_eq!(
            parse_host_runtime_flag("wsl3").expect("wsl3"),
            HostRuntime::InsideWsl
        );
        assert_eq!(
            parse_host_runtime_flag("windows").expect("win"),
            HostRuntime::WindowsHost
        );
        assert_eq!(
            parse_host_arch_flag("arm64").expect("arm64"),
            HostArch::Arm64
        );
        assert_eq!(
            parse_host_arch_flag("amd64").expect("amd64"),
            HostArch::X86_64
        );
    }

    #[test]
    fn split_run_command_preserves_wrapper_flags_and_prompts() {
        let (cmd, tail) =
            split_run_command(Some("claude"), &["fix the bug".to_string()]).expect("prompt");
        assert_eq!(cmd, "claude");
        assert_eq!(tail, vec!["fix the bug"]);

        let (cmd2, tail2) =
            split_run_command(Some("claude"), &["--model".to_string(), "opus".to_string()])
                .expect("flag");
        assert_eq!(cmd2, "claude");
        assert_eq!(tail2, vec!["--model", "opus"]);

        let (cmd3, tail3) = split_run_command(
            Some("claude"),
            &[
                "claude".to_string(),
                "--model".to_string(),
                "opus".to_string(),
            ],
        )
        .expect("explicit matching agent");
        assert_eq!(cmd3, "claude");
        assert_eq!(tail3, vec!["--model", "opus"]);

        let (cmd4, tail4) =
            split_run_command(None, &["mytool".to_string(), "arg1".to_string()]).expect("no agent");
        assert_eq!(cmd4, "mytool");
        assert_eq!(tail4, vec!["arg1"]);
        assert!(split_run_command(None, &[]).is_err());
    }

    #[test]
    fn install_shims_writes_cmd_wrappers_for_all_agents() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = env::temp_dir().join(format!("gwshell-shims-{}-{nanos}", std::process::id()));
        let code = cmd_install_shims(&[
            "--dir".to_string(),
            dir.to_string_lossy().into_owned(),
            "--gwshell-exe".to_string(),
            r"C:\Tools\gwshell.exe".to_string(),
            "--wsl-entry".to_string(),
            "/home/alice/.local/bin/gwshell-wsl-entry".to_string(),
            "--distro".to_string(),
            "Ubuntu".to_string(),
        ])
        .expect("install shims");
        assert_eq!(code, 0);
        assert!(dir.join("gwshell-wrap-claude.cmd").is_file());
        assert!(dir.join("gagy.cmd").is_file());
        let body = fs::read_to_string(dir.join("gwshell-wrap-claude.cmd")).expect("read shim");
        assert!(body.contains("GWSHELL_WSL_ENTRY=/home/alice/.local/bin/gwshell-wsl-entry"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn service_verb_validation() {
        assert_eq!(parse_service_verb("show").expect("show"), "show");
        assert_eq!(parse_service_verb("START").expect("start"), "start");
        assert_eq!(parse_service_verb("stop").expect("stop"), "stop");
        assert_eq!(parse_service_verb("restart").expect("restart"), "restart");
        assert!(parse_service_verb("enable").is_err());
        assert!(parse_service_verb("").is_err());
    }

    #[test]
    fn service_prefers_penguind_unit_and_falls_back_to_legacy_unit() {
        // Primary loaded: skips legacy unit completely for show and restart.
        let mut calls = Vec::new();
        let (code, out) = execute_service_verb("restart", |verb, unit| {
            calls.push((verb.to_string(), unit.to_string()));
            Ok(ServiceCmdResult {
                status_code: 0,
                stdout: "LoadState=loaded\nActiveState=active\nMainPID=123\n".to_string(),
                stderr: String::new(),
            })
        })
        .expect("primary restart");
        assert_eq!(code, 0);
        assert_eq!(
            calls,
            vec![
                ("show".to_string(), DEFAULT_SERVICE_UNIT.to_string()),
                ("restart".to_string(), DEFAULT_SERVICE_UNIT.to_string()),
            ]
        );
        assert!(out.contains("MainPID=123"));

        // Primary not-found, legacy loaded: falls back for show and start/stop/restart.
        for verb in ["show", "start", "stop", "restart"] {
            let mut fb_calls = Vec::new();
            let (fb_code, fb_out) = execute_service_verb(verb, |v, unit| {
                fb_calls.push((v.to_string(), unit.to_string()));
                let stdout = if v == "show" && unit == DEFAULT_SERVICE_UNIT {
                    "LoadState=not-found\nActiveState=inactive\nMainPID=0\n"
                } else if v == "show" && unit == LEGACY_SERVICE_UNIT {
                    "LoadState=loaded\nActiveState=active\nMainPID=999\n"
                } else {
                    ""
                };
                Ok(ServiceCmdResult {
                    status_code: 0,
                    stdout: stdout.to_string(),
                    stderr: String::new(),
                })
            })
            .expect("fallback verb");
            assert_eq!(fb_code, 0);
            let mut expected = vec![
                ("show".to_string(), DEFAULT_SERVICE_UNIT.to_string()),
                ("show".to_string(), LEGACY_SERVICE_UNIT.to_string()),
            ];
            if verb == "show" {
                assert!(fb_out.contains("MainPID=999"));
            } else {
                expected.push((verb.to_string(), LEGACY_SERVICE_UNIT.to_string()));
            }
            assert_eq!(fb_calls, expected);
        }

        // Neither loaded: show returns primary unit's not-found output cleanly.
        let (nf_code, nf_out) = execute_service_verb("show", |_v, _u| {
            Ok(ServiceCmdResult {
                status_code: 0,
                stdout: "LoadState=not-found\nActiveState=inactive\nMainPID=0\n".to_string(),
                stderr: String::new(),
            })
        })
        .expect("neither loaded");
        assert_eq!(nf_code, 0);
        assert!(nf_out.contains("LoadState=not-found"));
    }

    #[test]
    fn git_parent_repo_flag_parsing() {
        assert_eq!(parse_git_parent_repo_flag("rw").expect("rw"), "rw");
        assert_eq!(
            parse_git_parent_repo_flag("read-write").expect("read-write"),
            "rw"
        );
        assert_eq!(parse_git_parent_repo_flag("ro").expect("ro"), "ro");
        assert_eq!(
            parse_git_parent_repo_flag("read-only").expect("read-only"),
            "ro"
        );
        assert_eq!(parse_git_parent_repo_flag("none").expect("none"), "none");
        assert_eq!(
            parse_git_parent_repo_flag("not-mounted").expect("not-mounted"),
            "none"
        );
        assert_eq!(parse_git_parent_repo_flag("off").expect("off"), "none");
        assert!(parse_git_parent_repo_flag("bad").is_err());

        let parsed = parse_common_options(&[
            "--git-parent-repo".to_string(),
            "read-only".to_string(),
            "--".to_string(),
            "claude".to_string(),
        ])
        .expect("parse common options");
        assert_eq!(parsed.git_parent_repo.as_deref(), Some("ro"));
    }
}
