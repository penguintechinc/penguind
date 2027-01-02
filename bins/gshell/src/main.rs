//! Entrypoint for the `gshell` sandbox CLI.
//!
//! Dispatches `run`, `ps`, `stop`, `clean`, `logs`, `policy lint`, `tools`,
//! `rootfs`, `daemon`, `doctor`, and `healthcheck` with OTel flushing on exit.

#![recursion_limit = "256"]

#[cfg(unix)]
mod cli;
#[cfg(unix)]
mod host_bridges;
#[cfg(unix)]
mod runner;
#[cfg(unix)]
mod session;
#[cfg(unix)]
mod tty;
#[cfg(unix)]
mod userns;

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!(
        "gshell is only supported on Linux and macOS; on Windows, use gwshell.exe (or run gshell inside WSL2)."
    );
    std::process::ExitCode::FAILURE
}

#[cfg(unix)]
fn main() {
    app::run();
}

#[cfg(unix)]
mod app {
    use crate::{cli, runner, session, userns};
    use cli::{
        CliCommand, DaemonAction, HarnessCommand, KubeCommand, MarketplaceCommand, McpCommand,
        PluginCommand, RootfsCommand, SessionCommand, ToolsCommand, UpgradeOptions,
        default_agents_dir, default_oci_cache_dir, default_policy_path, default_rootfs_dir,
        default_tools_manifest_path, find_companion_binary, find_executable_on_path, parse_cli,
        resolve_effective_overlays,
    };
    use penguin_sandbox_core::agent::{AgentKind, GUEST_AGENT_MOUNT_DIR};
    use penguin_sandbox_core::ai_sandbox_ipc::{
        AiSandboxRecord, AiSandboxRequest, AiSandboxResponse, OrcaMetadata,
        default_ai_sandbox_socket_path, send_ai_sandbox_request,
    };
    use penguin_sandbox_core::flags::FeatureFlags;
    use penguin_sandbox_core::host_rootfs::{
        EffectiveRootfsMode, discover_host_agents, resolve_rootfs_mode,
    };
    use penguin_sandbox_core::layering::{LayerKind, merge_policy_values};
    use penguin_sandbox_core::oci_pull::pull_and_extract_oci_base;
    use penguin_sandbox_core::plugin::{
        HostPlatform, PluginArch, PluginTarget, add_marketplace, build_plugin_packages,
        install_plugins, list_available_plugins, list_installed_plugins, list_marketplaces,
        remove_marketplace, resolve_plugin_spec, set_plugin_enabled, uninstall_plugins,
        update_marketplaces, validate_plugin_dir, validate_plugin_dir_for_target,
    };
    use penguin_sandbox_core::policy::{
        KubeAccessMode, McpIsolationMode, PolicyManifest, expand_mcp_tilde_path,
        is_valid_mcp_server_name, resolve_host_home_dir,
    };
    use penguin_sandbox_core::telemetry::TelemetryHandle;
    use penguin_sandbox_core::tools::{
        ToolsManifest, normalize_guest_arch, stage_agent_host_overlays, stage_host_overlays,
        verify_linux_elf_arch,
    };
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::env;
    use std::path::{Path, PathBuf};
    use std::process;

    /// Runs `gshell`, flushing buffered OpenTelemetry signals before process exit.
    ///
    /// Maps any command error to stderr and a non-zero exit code.
    pub fn run() {
        let raw_args: Vec<String> = env::args().skip(1).collect();
        let default_sev = if cli::args_request_debug(&raw_args) {
            penguin_sandbox_core::telemetry::SEVERITY_DEBUG
        } else {
            penguin_sandbox_core::telemetry::SEVERITY_ERROR
        };
        let telemetry = TelemetryHandle::init_with_stderr_severity("gshell", default_sev);
        let code = match dispatch(&telemetry, raw_args) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("gshell error: {err}");
                1
            }
        };
        telemetry.flush_otlp();
        process::exit(code);
    }

    /// Parses CLI arguments and executes the requested `gshell` subcommand.
    ///
    /// Returns the intended process exit code on completion.
    fn dispatch(telemetry: &TelemetryHandle, raw_args: Vec<String>) -> Result<i32, String> {
        let cmd = parse_cli(raw_args)?;
        match cmd {
            CliCommand::Run(opts) => runner::execute_run(opts, telemetry),
            CliCommand::Ps { json } => cmd_ps(json),
            CliCommand::Stop { sandbox_id } => cmd_stop(&sandbox_id),
            CliCommand::Clean {
                max_age_hours,
                all,
                json,
            } => cmd_clean(max_age_hours, all, json),
            CliCommand::Logs {
                sandbox,
                limit,
                json,
            } => cmd_logs(sandbox, limit, json),
            CliCommand::PolicyLint {
                policy_path,
                policy_overlays,
                no_overlays,
                json,
            } => cmd_policy_lint(&policy_path, &policy_overlays, no_overlays, json),
            CliCommand::Tools(sub) => cmd_tools(sub),
            CliCommand::Rootfs(sub) => cmd_rootfs(sub),
            CliCommand::Daemon(action) => cmd_daemon(action),
            CliCommand::Mcp(sub) => cmd_mcp(sub),
            CliCommand::Plugin(sub) => cmd_plugin(sub),
            CliCommand::Harness(sub) => cmd_harness(sub),
            CliCommand::Session(sub) => cmd_session(sub),
            CliCommand::Upgrade(opts) => cmd_upgrade(opts),
            CliCommand::Kube(sub) => cmd_kube(sub),
            CliCommand::Doctor { json } => cmd_doctor(json),
            CliCommand::Healthcheck => cmd_healthcheck(),
            CliCommand::SandboxRegister {
                policy_path,
                policy_overlays,
                no_overlays,
                workdir,
                name,
                secret_file,
                agent,
                json,
            } => cmd_sandbox_register(
                &policy_path,
                &policy_overlays,
                no_overlays,
                &workdir,
                name,
                &secret_file,
                agent,
                json,
            ),
            CliCommand::InternalExecRunsc {
                landlock_plan,
                runsc_bin,
                runsc_args,
            } => cmd_internal_exec_runsc(landlock_plan.as_deref(), &runsc_bin, &runsc_args),
        }
    }

    /// Enters rootless userns, applies Landlock, and `execv`s `runsc` inside a systemd scope.
    #[cfg(target_os = "linux")]
    fn cmd_internal_exec_runsc(
        landlock_plan_path: Option<&Path>,
        runsc_bin: &Path,
        runsc_args: &[String],
    ) -> Result<i32, String> {
        use penguin_sandbox_core::landlock::{
            LandlockPlan, PreparedLandlock, enforce_ruleset_fd_pre_exec,
            prepare_landlock_for_linux_runsc,
        };
        use std::os::unix::process::CommandExt;
        use std::process::Command;

        let prepared_ll = if let Some(plan_path) = landlock_plan_path {
            let raw = std::fs::read_to_string(plan_path).map_err(|e| {
                format!("failed to read landlock plan {}: {e}", plan_path.display())
            })?;
            let plan: LandlockPlan = serde_json::from_str(&raw).map_err(|e| {
                format!("failed to parse landlock plan {}: {e}", plan_path.display())
            })?;
            Some(prepare_landlock_for_linux_runsc(&plan)?)
        } else {
            None
        };

        #[allow(unsafe_code)] // Query caller euid/egid for rootless userns setup before exec.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        if uid != 0 {
            #[allow(unsafe_code)] // Async-signal-safe rootless userns setup prior to exec.
            if let Err(err) = unsafe { userns::enter_rootless_userns_pre_exec(uid, gid) } {
                let install_dir = runsc_bin
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("/usr/local/bin"));
                if userns::apparmor_restricts_userns() {
                    return Err(format!(
                        "rootless user namespace setup failed ({err})\n{}",
                        userns::apparmor_remediation_hint(&install_dir)
                    ));
                }
                return Err(format!("rootless user namespace setup failed ({err})"));
            }
        }

        if let Some(PreparedLandlock::Ready(ref ruleset)) = prepared_ll {
            #[allow(unsafe_code)] // Enforce prepared Landlock ruleset fd immediately before exec.
            unsafe { enforce_ruleset_fd_pre_exec(ruleset.raw_fd()) }
                .map_err(|e| format!("failed to enforce Landlock ruleset: {e}"))?;
        }

        let err = Command::new(runsc_bin).args(runsc_args).exec();
        drop(prepared_ll);
        Err(format!("failed to exec {}: {err}", runsc_bin.display()))
    }

    /// Rejects Linux-only `__exec-runsc` on non-Linux hosts.
    #[cfg(not(target_os = "linux"))]
    fn cmd_internal_exec_runsc(
        _landlock_plan_path: Option<&Path>,
        _runsc_bin: &Path,
        _runsc_args: &[String],
    ) -> Result<i32, String> {
        Err("__exec-runsc is only supported on Linux".to_string())
    }

    /// JSON row emitted by `gshell ps --json`, matching `integrations/orca-plugin/src/gshell.mjs`.
    #[derive(Debug, Clone, serde::Serialize)]
    struct PsSandboxRow {
        sandbox_id: String,
        name: Option<String>,
        agent: Option<String>,
        pid: Option<u32>,
        status: String,
        workdir: String,
        created_at_secs: u64,
        gshell_version: Option<String>,
        outdated: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        outdated_reason: Option<String>,
        features: Vec<String>,
        orca: Option<OrcaMetadata>,
    }

    /// Parses an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ` or fractional seconds) into epoch secs.
    fn parse_rfc3339_utc_secs(raw: &str) -> u64 {
        let trimmed = raw.trim();
        let Some(base) = trimmed.strip_suffix('Z') else {
            return 0;
        };
        let date_time = base.split('.').next().unwrap_or(base);
        let Some((date, time)) = date_time.split_once('T') else {
            return 0;
        };
        let mut dp = date.split('-');
        let mut tp = time.split(':');
        let (Some(y), Some(m), Some(d)) = (
            dp.next().and_then(|s| s.parse::<i64>().ok()),
            dp.next().and_then(|s| s.parse::<u32>().ok()),
            dp.next().and_then(|s| s.parse::<u32>().ok()),
        ) else {
            return 0;
        };
        let (Some(hh), Some(mm), Some(ss)) = (
            tp.next().and_then(|s| s.parse::<u64>().ok()),
            tp.next().and_then(|s| s.parse::<u64>().ok()),
            tp.next().and_then(|s| s.parse::<u64>().ok()),
        ) else {
            return 0;
        };
        if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
            return 0;
        }
        // Howard Hinnant's days-from-civil algorithm.
        let y_adj = y - i64::from(m <= 2);
        let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
        let yoe = (y_adj - era * 400) as u64;
        let m_u = u64::from(m);
        let d_u = u64::from(d);
        let doy = (153 * (if m_u > 2 { m_u - 3 } else { m_u + 9 }) + 2) / 5 + d_u - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe as i64 - 719_468;
        if days < 0 {
            return 0;
        }
        (days as u64) * 86_400 + hh * 3_600 + mm * 60 + ss
    }

    /// Evaluates whether a running sandbox uses an older `gshell-guest` build or version.
    fn evaluate_sandbox_outdated(
        sb: &AiSandboxRecord,
        current_guest_fp: Option<&str>,
    ) -> (bool, Option<String>) {
        if sb.state != "running" {
            return (false, None);
        }
        if let Some(cur) = current_guest_fp {
            match sb.guest_fingerprint.as_deref() {
                None => return (true, Some("legacy sandbox (pre-fingerprint)".to_string())),
                Some(old) if old != cur => {
                    return (true, Some(format!("gshell-guest changed ({old} -> {cur})")));
                }
                Some(_) => return (false, None),
            }
        }
        let cur_ver = env!("CARGO_PKG_VERSION");
        if sb.gshell_version.as_deref() != Some(cur_ver) {
            let old = sb.gshell_version.as_deref().unwrap_or("unknown");
            return (
                true,
                Some(format!("gshell version changed ({old} -> {cur_ver})")),
            );
        }
        (false, None)
    }

    /// Triggers a live policy reload on `penguin-ai-sandbox` and returns a concise status string.
    fn reload_daemon_policy(sock: &Path) -> String {
        if !sock.exists() {
            return "daemon_not_running".to_string();
        }
        match send_ai_sandbox_request(sock, &AiSandboxRequest::ReloadPolicy) {
            Ok(AiSandboxResponse::Ok { .. }) => "ok: policy reloaded".to_string(),
            Ok(AiSandboxResponse::Error { message }) => format!("error: {message}"),
            Ok(other) => format!("unexpected: {other:?}"),
            Err(err) => format!("error: {err}"),
        }
    }

    /// Suggests a best-effort wrapper resume command for an agent sandbox.
    fn resume_command_for_agent(agent: Option<&str>, workdir: &str) -> String {
        match agent {
            Some("claude") => "gclaude --continue".to_string(),
            Some("codex") => "gcodex resume --last".to_string(),
            Some("opencode") => "gopencode --continue".to_string(),
            Some("hermes") => "ghermes --continue".to_string(),
            Some("agy") => "gagy".to_string(),
            _ => {
                let escaped = workdir.replace('\'', "'\\''");
                format!("gshell run --workdir '{escaped}'")
            }
        }
    }

    /// Lists sandboxes registered with `penguin-ai-sandbox` (`gshell ps`).
    ///
    /// Formats either a concise status table or JSON rows compatible with `gshell.mjs`.
    fn cmd_ps(json_out: bool) -> Result<i32, String> {
        let sock = default_ai_sandbox_socket_path();
        let current_fp = runner::compute_current_guest_fingerprint();
        match send_ai_sandbox_request(&sock, &AiSandboxRequest::ListSandboxes)? {
            AiSandboxResponse::SandboxList { sandboxes } => {
                let rows: Vec<PsSandboxRow> = sandboxes
                    .into_iter()
                    .map(|record| {
                        let (outdated, outdated_reason) =
                            evaluate_sandbox_outdated(&record, current_fp.as_deref());
                        let created_at_secs = parse_rfc3339_utc_secs(&record.started_at);
                        let agent = if record.agent.is_empty() {
                            None
                        } else {
                            Some(record.agent)
                        };
                        PsSandboxRow {
                            sandbox_id: record.sandbox_id,
                            name: record.name,
                            agent,
                            pid: record.pid,
                            status: record.state,
                            workdir: record.workdir.unwrap_or_default(),
                            created_at_secs,
                            gshell_version: record.gshell_version,
                            outdated,
                            outdated_reason,
                            features: record.features,
                            orca: record.orca,
                        }
                    })
                    .collect();
                if json_out {
                    let text = serde_json::to_string_pretty(&rows)
                        .map_err(|e| format!("failed serializing sandbox list: {e}"))?;
                    println!("{text}");
                } else if rows.is_empty() {
                    println!("No sandboxes registered.");
                } else {
                    let mut any_outdated = false;
                    println!(
                        "{:<16} {:<10} {:<16} {:<10} {:<8} WORKDIR",
                        "SANDBOX_ID", "AGENT", "NAME", "STATUS", "PID"
                    );
                    for row in &rows {
                        let pid_str = row
                            .pid
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| "-".to_string());
                        let status_disp = if row.outdated {
                            any_outdated = true;
                            format!("{}*", row.status)
                        } else {
                            row.status.clone()
                        };
                        println!(
                            "{:<16} {:<10} {:<16} {:<10} {:<8} {}",
                            row.sandbox_id,
                            row.agent.as_deref().unwrap_or("-"),
                            row.name.as_deref().unwrap_or("-"),
                            status_disp,
                            pid_str,
                            row.workdir
                        );
                    }
                    if any_outdated {
                        println!(
                            "* outdated gshell-guest build; run 'gshell upgrade' or use Orca's gVisor Sandboxes panel"
                        );
                    }
                }
                Ok(0)
            }
            AiSandboxResponse::Error { message } => Err(message),
            other => Err(format!(
                "unexpected response from penguin-ai-sandbox: {other:?}"
            )),
        }
    }

    /// Stops a running sandbox via `AiSandboxRequest::StopSandbox`.
    fn cmd_stop(sandbox_id: &str) -> Result<i32, String> {
        let sock = default_ai_sandbox_socket_path();
        match send_ai_sandbox_request(
            &sock,
            &AiSandboxRequest::StopSandbox {
                sandbox_id: sandbox_id.to_string(),
            },
        )? {
            AiSandboxResponse::Ok { .. } => {
                session::cleanup_session_for_sandbox_id(sandbox_id);
                println!("stop requested for {sandbox_id}");
                Ok(0)
            }
            AiSandboxResponse::Error { message } => Err(message),
            other => Err(format!(
                "unexpected response from penguin-ai-sandbox: {other:?}"
            )),
        }
    }

    /// Triggers stale sandbox reaping on `penguin-ai-sandbox` (`gshell clean`).
    ///
    /// Cleans stale persistent session bundles first, then sweeps exited, stopped,
    /// or age-expired sandbox records and reports counts in text or JSON.
    fn cmd_clean(max_age_hours: u64, all: bool, json_out: bool) -> Result<i32, String> {
        let sock = default_ai_sandbox_socket_path();
        let stale_sessions_cleaned = session::clean_stale_sessions(&sock).unwrap_or(0);
        match send_ai_sandbox_request(
            &sock,
            &AiSandboxRequest::CleanSandboxes {
                max_age_secs: max_age_hours.saturating_mul(3600),
                all,
            },
        )? {
            AiSandboxResponse::CleanReport {
                examined,
                cleaned,
                skipped,
            } => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "examined": examined,
                            "cleaned": cleaned,
                            "skipped": skipped,
                            "stale_sessions_cleaned": stale_sessions_cleaned,
                        }))
                        .map_err(|e| format!("failed serializing clean report: {e}"))?
                    );
                } else if stale_sessions_cleaned > 0 {
                    println!(
                        "Cleaned {cleaned} exited/stopped sandbox(es) and {stale_sessions_cleaned} stale session(s) (examined={examined} cleaned={cleaned} skipped={skipped} stale_sessions_cleaned={stale_sessions_cleaned})"
                    );
                } else {
                    println!(
                        "Cleaned {cleaned} exited/stopped sandbox(es) (examined={examined} cleaned={cleaned} skipped={skipped})"
                    );
                }
                Ok(0)
            }
            AiSandboxResponse::Error { message } => Err(message),
            other => Err(format!(
                "unexpected response from penguin-ai-sandbox: {other:?}"
            )),
        }
    }

    /// Fetches recent egress proxy audit events from `penguin-ai-sandbox` (`gshell logs`).
    ///
    /// Supports filtering by sandbox ID and limiting returned entries.
    fn cmd_logs(sandbox_id: Option<String>, limit: usize, json_out: bool) -> Result<i32, String> {
        let sock = default_ai_sandbox_socket_path();
        match send_ai_sandbox_request(
            &sock,
            &AiSandboxRequest::GetAuditEvents { sandbox_id, limit },
        )? {
            AiSandboxResponse::AuditList { events } => {
                if json_out {
                    let text = serde_json::to_string_pretty(&events)
                        .map_err(|e| format!("failed serializing audit events: {e}"))?;
                    println!("{text}");
                } else if events.is_empty() {
                    println!("No audit events recorded.");
                } else {
                    for ev in events {
                        let line = serde_json::to_string(&ev)
                            .map_err(|e| format!("failed serializing audit event: {e}"))?;
                        println!("{line}");
                    }
                }
                Ok(0)
            }
            AiSandboxResponse::Error { message } => Err(message),
            other => Err(format!(
                "unexpected response from penguin-ai-sandbox: {other:?}"
            )),
        }
    }

    /// Validates an OpenShell policy YAML manifest (`gshell policy lint`).
    ///
    /// Exits non-zero when parsing or semantic validation fails.
    fn cmd_policy_lint(
        policy_path: &Path,
        policy_overlays: &[PathBuf],
        no_overlays: bool,
        json_out: bool,
    ) -> Result<i32, String> {
        let effective_overlays = resolve_effective_overlays(
            policy_path,
            LayerKind::Policy,
            policy_overlays,
            no_overlays,
        )?;
        let policy = PolicyManifest::load_with_overlays(policy_path, &effective_overlays)
            .map_err(|e| format!("failed to parse {}: {e}", policy_path.display()))?;
        match policy.validate() {
            Ok(warnings) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "valid": true,
                            "path": policy_path,
                            "overlays": effective_overlays,
                            "warnings": warnings,
                        }))
                        .map_err(|e| format!("failed serializing lint result: {e}"))?
                    );
                } else {
                    println!("Policy valid: {}", policy_path.display());
                    for ov in &effective_overlays {
                        println!("  overlay: {}", ov.display());
                    }
                    for w in &warnings {
                        println!("  warning: {w}");
                    }
                }
                Ok(0)
            }
            Err(errors) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "valid": false,
                            "path": policy_path,
                            "overlays": effective_overlays,
                            "errors": errors,
                        }))
                        .map_err(|e| format!("failed serializing lint errors: {e}"))?
                    );
                } else {
                    eprintln!("Policy invalid: {}", policy_path.display());
                    for err in &errors {
                        eprintln!("  error: {err}");
                    }
                }
                Ok(1)
            }
        }
    }

    /// Executes `gshell tools <list|verify|sync|install>`.
    ///
    /// Validates `tools.yaml` before listing, verifying ELF archs, staging host
    /// overlays, or rendering/running provisioning scripts.
    fn cmd_tools(sub: ToolsCommand) -> Result<i32, String> {
        match sub {
            ToolsCommand::List {
                manifest,
                overlays,
                no_overlays,
            } => {
                let effective_overlays = resolve_effective_overlays(
                    &manifest,
                    LayerKind::Tools,
                    &overlays,
                    no_overlays,
                )?;
                let tm = load_valid_tools_manifest(&manifest, &effective_overlays)?;
                if !effective_overlays.is_empty() {
                    println!("Overlays ({}):", effective_overlays.len());
                    for ov in &effective_overlays {
                        println!("  - {}", ov.display());
                    }
                }
                println!(
                    "Base image: {}/{}:{}@{}",
                    tm.base_image.registry,
                    tm.base_image.repository,
                    tm.base_image.tag,
                    tm.base_image.digest
                );
                println!("apt ({}): {}", tm.apt.len(), tm.apt.join(", "));
                println!("pip ({}): {}", tm.pip.len(), tm.pip.join(", "));
                println!("npm ({}): {}", tm.npm.len(), tm.npm.join(", "));
                println!("binaries ({}):", tm.binaries.len());
                for bin in &tm.binaries {
                    println!(
                        "  - {} {} -> {} ({})",
                        bin.name, bin.version, bin.install_path, bin.archive
                    );
                }
                println!("wrapper_scripts ({}):", tm.wrapper_scripts.len());
                for ws in &tm.wrapper_scripts {
                    println!("  - {} -> {} (mode {})", ws.name, ws.install_path, ws.mode);
                }
                println!("host_overlays ({}):", tm.host_overlays.len());
                for ov in &tm.host_overlays {
                    println!(
                        "  - {} -> {} (required={})",
                        ov.name, ov.install_path, ov.required
                    );
                }
                println!("agents ({}):", tm.agents.len());
                for (agent_name, spec) in &tm.agents {
                    println!(
                        "  - {}: npm={} binaries={} host_overlays={}",
                        agent_name,
                        spec.npm.len(),
                        spec.binaries.len(),
                        spec.host_overlays.len()
                    );
                }
                Ok(0)
            }
            ToolsCommand::Verify {
                manifest,
                overlays,
                no_overlays,
                rootfs,
                arch,
                agents,
                agents_dir,
            } => {
                let effective_overlays = resolve_effective_overlays(
                    &manifest,
                    LayerKind::Tools,
                    &overlays,
                    no_overlays,
                )?;
                let tm = load_valid_tools_manifest(&manifest, &effective_overlays)?;
                let norm_arch = normalize_guest_arch(&arch)?;
                let _ = tm.render_provision_script(norm_arch, None)?;
                let selected_agents = select_manifest_agents(&tm, &agents);
                for agent in &selected_agents {
                    let _ = tm.render_agent_provision_script(agent, norm_arch)?;
                }
                let Some(rootfs) = rootfs else {
                    println!(
                        "Tools manifest valid: {} (arch={}, binaries={}, overlays={}, agents={})",
                        manifest.display(),
                        norm_arch,
                        tm.binaries.len(),
                        tm.host_overlays.len(),
                        tm.agents.len()
                    );
                    return Ok(0);
                };
                if !rootfs.is_dir() {
                    return Err(format!("rootfs directory not found: {}", rootfs.display()));
                }
                let mut failures: Vec<String> = Vec::new();
                for bin in &tm.binaries {
                    let rel = bin.install_path.trim_start_matches('/');
                    let target = rootfs.join(rel);
                    match verify_linux_elf_arch(&target, norm_arch) {
                        Ok(true) => println!("OK   {} ({})", bin.name, target.display()),
                        Ok(false) => failures.push(format!(
                            "{}: {} ELF arch does not match {norm_arch}",
                            bin.name,
                            target.display()
                        )),
                        Err(err) => failures.push(format!("{}: {err}", bin.name)),
                    }
                }
                for ov in &tm.host_overlays {
                    let rel = ov.install_path.trim_start_matches('/');
                    let target = rootfs.join(rel);
                    if !target.exists() {
                        if ov.required {
                            failures.push(format!(
                                "required overlay {} missing at {}",
                                ov.name,
                                target.display()
                            ));
                        }
                        continue;
                    }
                    match verify_linux_elf_arch(&target, norm_arch) {
                        Ok(true) => println!("OK   overlay {} ({})", ov.name, target.display()),
                        Ok(false) => failures.push(format!(
                            "overlay {}: {} ELF arch does not match {norm_arch}",
                            ov.name,
                            target.display()
                        )),
                        Err(err) => failures.push(format!("overlay {}: {err}", ov.name)),
                    }
                }
                for agent in &selected_agents {
                    let Some(spec) = tm.agents.get(agent.as_str()) else {
                        continue;
                    };
                    let stage_dir = agents_dir.join(agent.as_str());
                    if !stage_dir.is_dir() {
                        continue;
                    }
                    for ov in &spec.host_overlays {
                        let target = stage_dir.join(ov.install_path.trim_start_matches('/'));
                        if !target.exists() {
                            if ov.required {
                                failures.push(format!(
                                    "required agent '{}' overlay {} missing at {}",
                                    agent.as_str(),
                                    ov.name,
                                    target.display()
                                ));
                            }
                            continue;
                        }
                        match verify_linux_elf_arch(&target, norm_arch) {
                            Ok(true) => println!(
                                "OK   agent {} overlay {} ({})",
                                agent.as_str(),
                                ov.name,
                                target.display()
                            ),
                            Ok(false) => failures.push(format!(
                                "agent {} overlay {}: {} ELF arch does not match {norm_arch}",
                                agent.as_str(),
                                ov.name,
                                target.display()
                            )),
                            Err(err) => failures.push(format!(
                                "agent {} overlay {}: {err}",
                                agent.as_str(),
                                ov.name
                            )),
                        }
                    }
                }
                if failures.is_empty() {
                    Ok(0)
                } else {
                    for f in &failures {
                        eprintln!("FAIL {f}");
                    }
                    Ok(1)
                }
            }
            ToolsCommand::Sync {
                manifest,
                overlays,
                no_overlays,
                rootfs,
                arch,
                agents,
                agents_dir,
            } => {
                let effective_overlays = resolve_effective_overlays(
                    &manifest,
                    LayerKind::Tools,
                    &overlays,
                    no_overlays,
                )?;
                let tm = load_valid_tools_manifest(&manifest, &effective_overlays)?;
                let norm_arch = normalize_guest_arch(&arch)?;
                let search_dirs = host_search_dirs();
                let staged = stage_host_overlays(&tm, &rootfs, norm_arch, &search_dirs)?;
                if staged.is_empty() {
                    println!("No matching host overlays staged into {}", rootfs.display());
                } else {
                    for path in staged {
                        println!("staged: {path}");
                    }
                }
                for agent in select_manifest_agents(&tm, &agents) {
                    let stage_dir = agents_dir.join(agent.as_str());
                    let agent_staged = stage_agent_host_overlays(
                        &tm,
                        &agent,
                        &stage_dir,
                        norm_arch,
                        &search_dirs,
                    )?;
                    for path in agent_staged {
                        println!("staged ({}): {path}", agent.as_str());
                    }
                }
                Ok(0)
            }
            ToolsCommand::Install {
                tool,
                manifest,
                overlays,
                no_overlays,
                rootfs,
                arch,
                agents,
                agents_dir,
                dry_run,
            } => {
                let effective_overlays = resolve_effective_overlays(
                    &manifest,
                    LayerKind::Tools,
                    &overlays,
                    no_overlays,
                )?;
                let tm = load_valid_tools_manifest(&manifest, &effective_overlays)?;
                let norm_arch = normalize_guest_arch(&arch)?;
                if agents.len() == 1 && tool.is_none() {
                    let agent = &agents[0];
                    let Some(script) = tm.render_agent_provision_script(agent, norm_arch)? else {
                        println!(
                            "No npm/binary provisioning script declared for agent '{}'.",
                            agent.as_str()
                        );
                        return Ok(0);
                    };
                    if dry_run {
                        print!("{script}");
                        return Ok(0);
                    }
                    let _ = stage_agent_atomic(&tm, agent, &rootfs, &agents_dir, norm_arch, None)?;
                    println!(
                        "Provisioned agent '{}' in {}",
                        agent.as_str(),
                        agents_dir.join(agent.as_str()).display()
                    );
                    return Ok(0);
                }
                let script = tm.render_provision_script(norm_arch, tool.as_deref())?;
                if dry_run {
                    print!("{script}");
                    return Ok(0);
                }
                run_provision_script(&rootfs, &script)?;
                println!("Provisioning complete in {}", rootfs.display());
                Ok(0)
            }
        }
    }

    /// Executes `gshell rootfs <pull|build>`.
    ///
    /// Supports `--dry-run` inspection as well as live OCI extraction and tool
    /// provisioning.
    fn cmd_rootfs(sub: RootfsCommand) -> Result<i32, String> {
        match sub {
            RootfsCommand::Pull {
                manifest,
                overlays,
                no_overlays,
                rootfs,
                arch,
                dry_run,
            } => {
                let effective_overlays = resolve_effective_overlays(
                    &manifest,
                    LayerKind::Tools,
                    &overlays,
                    no_overlays,
                )?;
                let tm = load_valid_tools_manifest(&manifest, &effective_overlays)?;
                let norm_arch = normalize_guest_arch(&arch)?;
                let cache_dir = default_oci_cache_dir();
                if dry_run {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "action": "rootfs pull",
                            "registry": tm.base_image.registry,
                            "repository": tm.base_image.repository,
                            "tag": tm.base_image.tag,
                            "digest": tm.base_image.digest,
                            "arch": norm_arch,
                            "cache_dir": cache_dir,
                            "dest_rootfs": rootfs,
                        }))
                        .map_err(|e| format!("failed serializing pull plan: {e}"))?
                    );
                    return Ok(0);
                }
                let layers =
                    pull_and_extract_oci_base(&tm.base_image, norm_arch, &cache_dir, &rootfs)?;
                println!(
                    "Extracted {} layer(s) into {}",
                    layers.len(),
                    rootfs.display()
                );
                Ok(0)
            }
            RootfsCommand::Build {
                manifest,
                overlays,
                no_overlays,
                rootfs,
                arch,
                agents,
                agents_dir,
                dry_run,
            } => {
                let effective_overlays = resolve_effective_overlays(
                    &manifest,
                    LayerKind::Tools,
                    &overlays,
                    no_overlays,
                )?;
                let tm = load_valid_tools_manifest(&manifest, &effective_overlays)?;
                let norm_arch = normalize_guest_arch(&arch)?;
                let cache_dir = default_oci_cache_dir();
                let script = tm.render_provision_script(norm_arch, None)?;
                let selected_agents = select_manifest_agents(&tm, &agents);
                let mut agent_scripts = serde_json::Map::new();
                for agent in &selected_agents {
                    if let Some(a_script) = tm.render_agent_provision_script(agent, norm_arch)? {
                        agent_scripts.insert(agent.as_str().to_string(), json!(a_script));
                    }
                }
                if dry_run {
                    println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "action": "rootfs build",
                        "base_image": format!(
                            "{}/{}:{}@{}",
                            tm.base_image.registry,
                            tm.base_image.repository,
                            tm.base_image.tag,
                            tm.base_image.digest
                        ),
                        "arch": norm_arch,
                        "cache_dir": cache_dir,
                        "dest_rootfs": rootfs,
                        "agents_dir": agents_dir,
                        "agents": selected_agents.iter().map(|a| a.as_str()).collect::<Vec<_>>(),
                        "provision_script": script,
                        "agent_provision_scripts": agent_scripts,
                    }))
                    .map_err(|e| format!("failed serializing build plan: {e}"))?
                );
                    return Ok(0);
                }
                let layers =
                    pull_and_extract_oci_base(&tm.base_image, norm_arch, &cache_dir, &rootfs)?;
                let search_dirs = host_search_dirs();
                let staged = stage_host_overlays(&tm, &rootfs, norm_arch, &search_dirs)?;
                run_provision_script(&rootfs, &script)?;
                let mut agents_staged = 0usize;
                let mut agent_overlays_staged = 0usize;
                for agent in &selected_agents {
                    if !tm.agents.contains_key(agent.as_str()) {
                        continue;
                    }
                    agent_overlays_staged += stage_agent_atomic(
                        &tm,
                        agent,
                        &rootfs,
                        &agents_dir,
                        norm_arch,
                        Some(&search_dirs),
                    )?;
                    agents_staged += 1;
                }
                println!(
                    "Built rootfs at {} ({} layers, {} base overlays, {} agents staged, {} agent overlays)",
                    rootfs.display(),
                    layers.len(),
                    staged.len(),
                    agents_staged,
                    agent_overlays_staged
                );
                Ok(0)
            }
        }
    }

    /// Manages `penguin-ai-sandbox` status and policy reload commands.
    ///
    /// Start/stop refuse loudly instead of spawning legacy `gshelld`.
    fn cmd_daemon(action: DaemonAction) -> Result<i32, String> {
        let sock = default_ai_sandbox_socket_path();
        match action {
        DaemonAction::Start => Err(
            "gshell no longer spawns legacy gshelld; start penguin-ai-sandbox via `systemctl --user start penguind-user.service`, `penguind`, or `pdcli`."
                .to_string(),
        ),
        DaemonAction::Stop => Err(
            "gshell no longer stops legacy gshelld; stop penguin-ai-sandbox via `systemctl --user stop penguind-user.service`, `penguind`, or `pdcli`."
                .to_string(),
        ),
        DaemonAction::Status => match send_ai_sandbox_request(&sock, &AiSandboxRequest::Ping) {
            Ok(AiSandboxResponse::Pong {
                version,
                pid,
                active_sandboxes,
                managed,
                ..
            }) => {
                println!(
                    "penguin-ai-sandbox running: pid={pid} version={version} managed={managed} active={active_sandboxes} socket={}",
                    sock.display()
                );
                Ok(0)
            }
            Ok(other) => Err(format!(
                "unexpected response from penguin-ai-sandbox: {other:?}"
            )),
            Err(err) => {
                eprintln!(
                    "penguin-ai-sandbox not running ({}): {err}",
                    sock.display()
                );
                Ok(1)
            }
        },
        DaemonAction::Reload => {
            match send_ai_sandbox_request(&sock, &AiSandboxRequest::ReloadPolicy)? {
                AiSandboxResponse::Ok { .. } => {
                    println!("policy reloaded");
                    Ok(0)
                }
                AiSandboxResponse::Error { message } => Err(message),
                other => Err(format!(
                    "unexpected response from penguin-ai-sandbox: {other:?}"
                )),
            }
        }
    }
    }

    /// Reloads live daemon policies/kubeconfig seeds and upgrades outdated running sandboxes.
    fn cmd_upgrade(opts: UpgradeOptions) -> Result<i32, String> {
        let sock = default_ai_sandbox_socket_path();
        let current_fp = runner::compute_current_guest_fingerprint();
        let current_ver = env!("CARGO_PKG_VERSION");

        let daemon_reload = if opts.dry_run {
            "skipped_dry_run".to_string()
        } else {
            reload_daemon_policy(&sock)
        };

        let sandboxes = if sock.exists() {
            match send_ai_sandbox_request(&sock, &AiSandboxRequest::ListSandboxes)? {
                AiSandboxResponse::SandboxList { sandboxes } => sandboxes,
                AiSandboxResponse::Error { message } => return Err(message),
                other => {
                    return Err(format!(
                        "unexpected response from penguin-ai-sandbox: {other:?}"
                    ));
                }
            }
        } else {
            Vec::new()
        };
        let sessions = if sock.exists() {
            session::list_persistent_sessions(&sock).unwrap_or_default()
        } else {
            Vec::new()
        };
        let session_by_sb: BTreeMap<String, session::PersistentSessionStatus> = sessions
            .into_iter()
            .filter(|s| s.status == "running")
            .map(|s| (s.sandbox_id.clone(), s))
            .collect();

        let mut outdated_count = 0usize;
        let mut restarted_sessions: Vec<String> = Vec::new();
        let mut stopped_sandboxes: Vec<serde_json::Value> = Vec::new();
        let mut report_rows: Vec<serde_json::Value> = Vec::new();

        for sb in &sandboxes {
            if sb.state != "running" {
                continue;
            }
            let sb_workdir = sb.workdir.as_deref().unwrap_or("");
            let sb_agent = if sb.agent.is_empty() {
                None
            } else {
                Some(sb.agent.as_str())
            };
            let (outdated, outdated_reason) = evaluate_sandbox_outdated(sb, current_fp.as_deref());
            if outdated {
                outdated_count += 1;
            }
            let persist = session_by_sb.get(&sb.sandbox_id);
            let targeted = if let Some(ref target_id) = opts.sandbox {
                sb.sandbox_id == *target_id
            } else if let Some(ref target_sess) = opts.session {
                persist.is_some_and(|p| p.session_key == *target_sess)
            } else if opts.all {
                true
            } else {
                outdated
            };

            let resume_cmd = format!(
                "cd '{}' && {}",
                sb_workdir.replace('\'', "'\\''"),
                resume_command_for_agent(sb_agent, sb_workdir)
            );
            let (kind, action) = if !targeted {
                let k = if persist.is_some() {
                    "persistent_session"
                } else if let Some(ref orca) = sb.orca {
                    if orca.pane_key.is_none() {
                        "orca_native_chat"
                    } else {
                        "orca_managed"
                    }
                } else {
                    "standalone"
                };
                (k, if outdated { "skipped" } else { "up_to_date" })
            } else if let Some(p) = persist {
                if !opts.dry_run && (opts.restart_sessions || opts.session.is_some()) {
                    if session::restart_persistent_session(&sock, &p.session_key)? {
                        restarted_sessions.push(p.session_key.clone());
                    }
                    ("persistent_session", "restarted")
                } else {
                    ("persistent_session", "restart_session")
                }
            } else if let Some(ref orca) = sb.orca {
                if opts.sandbox.as_deref() == Some(sb.sandbox_id.as_str()) && !opts.dry_run {
                    match send_ai_sandbox_request(
                        &sock,
                        &AiSandboxRequest::StopSandbox {
                            sandbox_id: sb.sandbox_id.clone(),
                        },
                    )? {
                        AiSandboxResponse::Ok { .. } => {
                            session::cleanup_session_for_sandbox_id(&sb.sandbox_id);
                            stopped_sandboxes.push(json!({
                                "sandbox_id": sb.sandbox_id,
                                "agent": sb_agent,
                                "workdir": sb_workdir,
                                "resume_command": resume_cmd,
                            }));
                        }
                        AiSandboxResponse::Error { message } => return Err(message),
                        other => {
                            return Err(format!(
                                "unexpected response from penguin-ai-sandbox: {other:?}"
                            ));
                        }
                    }
                    if orca.pane_key.is_none() {
                        ("orca_native_chat", "stopped")
                    } else {
                        ("orca_managed", "stopped")
                    }
                } else if orca.pane_key.is_none() {
                    ("orca_native_chat", "manual_restart")
                } else {
                    ("orca_managed", "use_orca_panel")
                }
            } else if !opts.dry_run
                && (opts.stop_standalone || opts.sandbox.as_deref() == Some(sb.sandbox_id.as_str()))
            {
                match send_ai_sandbox_request(
                    &sock,
                    &AiSandboxRequest::StopSandbox {
                        sandbox_id: sb.sandbox_id.clone(),
                    },
                )? {
                    AiSandboxResponse::Ok { .. } => {
                        session::cleanup_session_for_sandbox_id(&sb.sandbox_id);
                        stopped_sandboxes.push(json!({
                            "sandbox_id": sb.sandbox_id,
                            "agent": sb_agent,
                            "workdir": sb_workdir,
                            "resume_command": resume_cmd,
                        }));
                    }
                    AiSandboxResponse::Error { message } => return Err(message),
                    other => {
                        return Err(format!(
                            "unexpected response from penguin-ai-sandbox: {other:?}"
                        ));
                    }
                }
                ("standalone", "stopped")
            } else {
                ("standalone", "stop_and_resume")
            };

            report_rows.push(json!({
                "sandbox_id": sb.sandbox_id,
                "agent": sb_agent,
                "workdir": sb_workdir,
                "session_key": persist.map(|p| p.session_key.as_str()),
                "kind": kind,
                "outdated": outdated,
                "outdated_reason": outdated_reason,
                "targeted": targeted,
                "action": action,
                "resume_command": resume_cmd,
            }));
        }

        if opts.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "daemon_reload": daemon_reload,
                    "current_gshell_version": current_ver,
                    "current_guest_fingerprint": current_fp,
                    "outdated_count": outdated_count,
                    "sandboxes": report_rows,
                    "restarted_sessions": restarted_sessions,
                    "stopped_sandboxes": stopped_sandboxes,
                }))
                .map_err(|e| format!("failed serializing upgrade report: {e}"))?
            );
        } else {
            println!("Live policy/kubeconfig reload: {daemon_reload}");
            println!(
                "Current build: gshell={current_ver} gshell-guest={}",
                current_fp.as_deref().unwrap_or("missing")
            );
            if report_rows.is_empty() {
                println!("No running sandboxes.");
            } else {
                for row in &report_rows {
                    let id = row["sandbox_id"].as_str().unwrap_or("-");
                    let agent = row["agent"].as_str().unwrap_or("-");
                    let kind = row["kind"].as_str().unwrap_or("-");
                    let action = row["action"].as_str().unwrap_or("-");
                    let reason = row["outdated_reason"].as_str().unwrap_or("up to date");
                    println!("- {id} ({agent}, {kind}): {action} [{reason}]");
                    match action {
                        "use_orca_panel" => {
                            println!(
                                "    Orca: open the gVisor Sandboxes panel and click 'Upgrade outdated' to stop and resume automatically."
                            );
                        }
                        "restart_session" => {
                            if let Some(sk) = row["session_key"].as_str() {
                                println!("    Run: gshell session restart {sk}");
                            }
                        }
                        "stop_and_resume" | "stopped" => {
                            if let Some(cmd) = row["resume_command"].as_str() {
                                println!("    Resume: {cmd}");
                            }
                        }
                        _ => {}
                    }
                }
            }
            if !restarted_sessions.is_empty() {
                println!(
                    "Restarted persistent session(s): {} (next command boots fresh)",
                    restarted_sessions.join(", ")
                );
            }
            if outdated_count == 0 {
                println!("All running sandboxes are up to date.");
            }
        }
        Ok(0)
    }

    /// Checks host runtime dependencies, manifests, rootfs, and daemon reachability.
    ///
    /// Exits non-zero when required platform isolation binaries are unavailable.
    fn cmd_doctor(json_out: bool) -> Result<i32, String> {
        let policy_path = default_policy_path();
        let tools_path = default_tools_manifest_path();
        let policy_overlays =
            resolve_effective_overlays(&policy_path, LayerKind::Policy, &[], false)
                .unwrap_or_default();
        let tools_overlays = resolve_effective_overlays(&tools_path, LayerKind::Tools, &[], false)
            .unwrap_or_default();
        let rootfs_dir = default_rootfs_dir();
        let agents_dir = default_agents_dir();
        let sock_path = default_ai_sandbox_socket_path();

        let runtime_bin_name = if cfg!(target_os = "macos") {
            "sentrydarwin"
        } else {
            "runsc"
        };
        let (daemon_ping, daemon_pid, daemon_version, daemon_managed) =
            match send_ai_sandbox_request(&sock_path, &AiSandboxRequest::Ping) {
                Ok(AiSandboxResponse::Pong {
                    pid,
                    version,
                    managed,
                    ..
                }) => (true, Some(pid), Some(version), managed),
                _ => (false, None, None, false),
            };
        let daemon_runtime_path = if daemon_ping {
            match send_ai_sandbox_request(&sock_path, &AiSandboxRequest::GetPolicy) {
                Ok(AiSandboxResponse::Policy { snapshot }) => snapshot.runtime_path,
                _ => None,
            }
        } else {
            None
        };
        let daemon_exe: Option<String> = None;
        let daemon_exe_mismatch = false;
        let gshelld_exists = daemon_ping;
        let companion_gshelld_canon: Option<PathBuf> = None;
        let runtime_found = daemon_runtime_path
            .as_deref()
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .or_else(|| {
                if daemon_managed {
                    None
                } else {
                    let companion_runtime = find_companion_binary(runtime_bin_name);
                    if companion_runtime.is_file() {
                        Some(companion_runtime)
                    } else {
                        find_executable_on_path(runtime_bin_name)
                    }
                }
            });
        let guest_path = find_companion_binary("gshell-guest");
        let guest_exists =
            guest_path.is_file() || find_executable_on_path("gshell-guest").is_some();

        let unshare_found = find_executable_on_path("unshare").is_some();
        let systemd_run_found = find_executable_on_path("systemd-run").is_some();
        let sandbox_exec_found = find_executable_on_path("sandbox-exec").is_some();

        let staged_agents: Vec<String> = AgentKind::all_registered()
            .into_iter()
            .filter(|a| a.is_staged_in(&agents_dir))
            .map(|a| a.as_str().to_string())
            .collect();
        let bundled_agents: Vec<String> = AgentKind::all_registered()
            .into_iter()
            .filter(|a| a.is_bundled_in(&rootfs_dir))
            .map(|a| a.as_str().to_string())
            .collect();
        let home_dir = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let host_agents: Vec<String> =
            discover_host_agents(env::var_os("PATH").as_deref(), home_dir.as_deref())
                .into_iter()
                .map(|a| a.as_str().to_string())
                .collect();
        let loaded_policy = PolicyManifest::load_with_overlays(&policy_path, &policy_overlays).ok();
        let policy_mode = loaded_policy
            .as_ref()
            .map(|p| p.gvisor.rootfs_mode.clone())
            .unwrap_or_else(|| "auto".to_string());
        let flags = FeatureFlags::load();
        let effective_mode =
            resolve_rootfs_mode(&policy_mode, None, false, &flags, env::consts::OS)
                .unwrap_or(EffectiveRootfsMode::Image);
        let userns_res = userns::probe_rootless_userns();
        let userns_ok = userns_res.is_ok();
        let apparmor_restricts = userns::apparmor_restricts_userns();
        let safe_fetch_mcp = penguin_sandbox_core::mcp_bridge::find_host_safe_fetch_mcp();
        let mcp_http_bridge = penguin_sandbox_core::mcp_bridge::find_host_mcp_http_bridge();
        let git_sign_status = penguin_sandbox_core::git_sign::probe_host_git_sign_status();
        let kube_proxy_bin = penguin_sandbox_core::kube_proxy::find_host_kube_proxy();
        let kube_paths = penguin_sandbox_core::kube_proxy::resolve_host_kubeconfig_paths();
        let kube_ctxs = penguin_sandbox_core::kube_proxy::discover_host_kube_contexts(&kube_paths)
            .map(|(v, _)| v)
            .unwrap_or_default();
        let (kube_rw, kube_ro, kube_deny) = loaded_policy
            .as_ref()
            .map(|p| {
                let mut rw = 0usize;
                let mut ro = 0usize;
                let mut deny = 0usize;
                for c in &kube_ctxs {
                    match p.kubernetes.evaluate_context(&c.name) {
                        KubeAccessMode::ReadWrite => rw += 1,
                        KubeAccessMode::ReadOnly => ro += 1,
                        KubeAccessMode::Deny => deny += 1,
                    }
                }
                (rw, ro, deny)
            })
            .unwrap_or((0, 0, kube_ctxs.len()));
        let kube_enabled = flags.kube_proxy_enabled()
            && loaded_policy
                .as_ref()
                .map(|p| p.kubernetes.enabled)
                .unwrap_or(false);
        let searxng_url = penguin_sandbox_core::mcp_bridge::resolve_host_searxng_url();
        let searxng_reachable =
            penguin_sandbox_core::mcp_bridge::probe_searxng_reachable(&searxng_url);
        let mut mcp_servers_report = serde_json::Map::new();
        let mut mcp_servers_text: Vec<String> = Vec::new();
        if let Some(ref pol) = loaded_policy {
            for (name, rule) in pol.enabled_mcp_servers() {
                if rule.transport == "http" {
                    let status = mcp_http_bridge.as_deref().and_then(|bin| {
                        penguin_sandbox_core::mcp_bridge::probe_host_mcp_server_status(
                            bin, &name, &rule,
                        )
                    });
                    let auth_summary = if let Some(ref st) = status {
                        let authed = st
                            .get("authenticated")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let src = st.get("source").and_then(|v| v.as_str()).unwrap_or("none");
                        if authed {
                            format!("authenticated ({src})")
                        } else {
                            match rule.auth.mode.as_str() {
                            "github_oauth2" => format!(
                                "not authenticated (run 'gshell-mcp-bridge --login {name}' or 'gh auth login --web')"
                            ),
                            "google_oauth2" => format!(
                                "not authenticated (run 'gshell-mcp-bridge --login {name}' or 'gcloud auth application-default login')"
                            ),
                            "oauth2_device" | "oauth2_pkce" => format!(
                                "not authenticated (run 'gshell-mcp-bridge --login {name}')"
                            ),
                            "bearer_vault" => {
                                "not authenticated (store secret in host keychain or 0600 keys.env)"
                                    .to_string()
                            }
                            _ => "not authenticated".to_string(),
                        }
                        }
                    } else if mcp_http_bridge.is_none() {
                        "bridge missing".to_string()
                    } else {
                        "status unavailable".to_string()
                    };
                    mcp_servers_text.push(format!(
                        "{name}: http {} [isolation={}] — {auth_summary}",
                        rule.url.as_deref().unwrap_or("-"),
                        rule.isolation.mode.as_str()
                    ));
                    mcp_servers_report.insert(
                    name,
                    json!({
                        "transport": "http",
                        "url": rule.url,
                        "auth_mode": rule.auth.mode,
                        "isolation": rule.isolation.mode.as_str(),
                        "tools_filtered": !rule.allow_tools.is_empty() || !rule.deny_tools.is_empty(),
                        "status": status,
                    }),
                );
                } else {
                    let cmd_exists = rule
                        .command
                        .as_deref()
                        .map(|c| expand_mcp_tilde_path(c, home_dir.as_deref()).is_file())
                        .unwrap_or(false);
                    mcp_servers_text.push(format!(
                        "{name}: stdio {} [isolation={}] ({})",
                        rule.command.as_deref().unwrap_or("-"),
                        rule.isolation.mode.as_str(),
                        if cmd_exists { "ok" } else { "missing" }
                    ));
                    mcp_servers_report.insert(
                    name,
                    json!({
                        "transport": "stdio",
                        "command": rule.command,
                        "command_exists": cmd_exists,
                        "isolation": rule.isolation.mode.as_str(),
                        "tools_filtered": !rule.allow_tools.is_empty() || !rule.deny_tools.is_empty(),
                    }),
                );
                }
            }
        }

        let policy_valid = loaded_policy.as_ref().is_some_and(|p| p.validate().is_ok());
        let ready = if effective_mode == EffectiveRootfsMode::Host && cfg!(target_os = "linux") {
            runtime_found.is_some()
                && userns_ok
                && policy_path.is_file()
                && policy_valid
                && guest_exists
                && daemon_ping
        } else {
            runtime_found.is_some()
                && (!cfg!(target_os = "macos") || sandbox_exec_found)
                && (!cfg!(target_os = "linux") || userns_ok)
                && policy_path.is_file()
                && policy_valid
                && rootfs_dir.is_dir()
                && daemon_ping
        };

        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "os": env::consts::OS,
                    "arch": env::consts::ARCH,
                    "runtime_binary": runtime_bin_name,
                    "runtime_found": runtime_found,
                    "runtime_path": daemon_runtime_path,
                    "unshare_found": unshare_found,
                    "systemd_run_found": systemd_run_found,
                    "sandbox_exec_found": sandbox_exec_found,
                    "userns_ok": userns_ok,
                    "apparmor_restricts_userns": apparmor_restricts,
                    "gshelld_available": gshelld_exists,
                    "gshell_guest_available": guest_exists,
                    "daemon_reachable": daemon_ping,
                    "penguin_ai_sandbox_reachable": daemon_ping,
                    "daemon_pid": daemon_pid,
                    "daemon_version": daemon_version,
                    "daemon_managed": daemon_managed,
                    "daemon_exe": daemon_exe,
                    "policy_path": policy_path,
                    "policy_exists": policy_path.is_file(),
                    "policy_valid": policy_valid,
                    "policy_overlays": policy_overlays,
                    "tools_manifest": tools_path,
                    "tools_exists": tools_path.is_file(),
                    "tools_overlays": tools_overlays,
                    "rootfs_mode": effective_mode.as_str(),
                    "rootfs_dir": rootfs_dir,
                    "rootfs_exists": rootfs_dir.is_dir(),
                    "agents_dir": agents_dir,
                    "host_agents": host_agents,
                    "bundled_agents": bundled_agents,
                    "staged_agents": staged_agents,
                    "safe_fetch_mcp": safe_fetch_mcp,
                    "mcp_http_bridge": mcp_http_bridge,
                    "mcp_servers": mcp_servers_report,
                    "git_sign": {
                        "enabled": flags.git_sign_enabled(),
                        "format": git_sign_status.format,
                        "signing_key_configured": git_sign_status.signing_key_configured,
                        "binary_available": git_sign_status.binary_available,
                        "ready": git_sign_status.ready,
                    },
                    "kube_proxy": {
                        "enabled": kube_enabled,
                        "helper_found": kube_proxy_bin.is_some(),
                        "contexts_total": kube_ctxs.len(),
                        "read_write": kube_rw,
                        "read_only": kube_ro,
                        "denied": kube_deny,
                    },
                    "searxng_url": searxng_url,
                    "searxng_reachable": searxng_reachable,
                    "ready": ready,
                }))
                .map_err(|e| format!("failed serializing doctor output: {e}"))?
            );
        } else {
            println!("OS/Arch:        {}/{}", env::consts::OS, env::consts::ARCH);
            println!(
                "Runtime ({}): {}",
                runtime_bin_name,
                runtime_found
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "MISSING (run scripts/setup-gshell.sh)".to_string())
            );
            if cfg!(target_os = "linux") {
                println!("unshare:        {}", yes_no(unshare_found));
                println!("systemd-run:    {}", yes_no(systemd_run_found));
                match userns_res {
                    Ok(()) => println!("userns:         ok"),
                    Err(ref msg) => println!("userns:         BLOCKED — {msg}"),
                }
            } else if cfg!(target_os = "macos") {
                println!("sandbox-exec:   {}", yes_no(sandbox_exec_found));
            }
            println!("gshelld:        {}", yes_no(gshelld_exists));
            println!("gshell-guest:   {}", yes_no(guest_exists));
            if daemon_ping {
                match (daemon_pid, daemon_exe.as_deref()) {
                    (Some(pid), Some(exe)) => println!("daemon ping:    ok (pid={pid}, exe={exe})"),
                    (Some(pid), None) => println!("daemon ping:    ok (pid={pid})"),
                    _ => println!("daemon ping:    ok"),
                }
                if daemon_exe_mismatch
                    && let (Some(running), Some(expected)) = (&daemon_exe, &companion_gshelld_canon)
                {
                    println!(
                        "WARN: running gshelld ({running}) differs from companion binary ({}) — run 'gshell daemon stop'",
                        expected.display()
                    );
                }
            } else {
                println!("daemon ping:    no");
            }
            println!(
                "policy:         {} ({})",
                policy_path.display(),
                yes_no(policy_path.is_file())
            );
            if !policy_overlays.is_empty() {
                println!(
                    "policy overlays:{}",
                    policy_overlays
                        .iter()
                        .map(|p| format!(" {}", p.display()))
                        .collect::<Vec<_>>()
                        .join(",")
                );
            }
            println!(
                "tools.yaml:     {} ({})",
                tools_path.display(),
                yes_no(tools_path.is_file())
            );
            if !tools_overlays.is_empty() {
                println!(
                    "tools overlays: {}",
                    tools_overlays
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            println!(
                "rootfs mode:    {}",
                if effective_mode == EffectiveRootfsMode::Host {
                    "host (zero-overlay)"
                } else {
                    "image"
                }
            );
            println!(
                "rootfs:         {} ({})",
                rootfs_dir.display(),
                yes_no(rootfs_dir.is_dir())
            );
            println!(
                "agents:         {} (host: {}; bundled: {}; staged: {})",
                agents_dir.display(),
                if host_agents.is_empty() {
                    "none".to_string()
                } else {
                    host_agents.join(", ")
                },
                if bundled_agents.is_empty() {
                    "none".to_string()
                } else {
                    bundled_agents.join(", ")
                },
                if staged_agents.is_empty() {
                    "none".to_string()
                } else {
                    staged_agents.join(", ")
                }
            );
            println!(
                "safe-fetch MCP: {}",
                safe_fetch_mcp
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "not found (run scripts/setup-gshell.sh)".to_string())
            );
            println!(
                "mcp gateway:    {} (binary: {})",
                if flags.mcp_gateway_enabled() {
                    "enabled"
                } else {
                    "disabled"
                },
                mcp_http_bridge
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "not found (run scripts/setup-gshell.sh)".to_string())
            );
            for line in mcp_servers_text {
                println!("mcp server:     {line}");
            }
            println!(
                "git-sign:       {} (format={}, key={}, bin={})",
                if !flags.git_sign_enabled() {
                    "disabled"
                } else if git_sign_status.ready {
                    "ready"
                } else {
                    "incomplete"
                },
                git_sign_status.format,
                yes_no(git_sign_status.signing_key_configured),
                yes_no(git_sign_status.binary_available)
            );
            println!(
                "kube-proxy:     {} (helper={}, contexts={} [rw={}, ro={}, deny={}])",
                if kube_enabled { "enabled" } else { "disabled" },
                yes_no(kube_proxy_bin.is_some()),
                kube_ctxs.len(),
                kube_rw,
                kube_ro,
                kube_deny
            );
            println!(
                "searxng:        {} ({})",
                searxng_url,
                if searxng_reachable {
                    "reachable"
                } else {
                    "unreachable"
                }
            );
        }

        Ok(if ready { 0 } else { 1 })
    }

    /// Legacy `gshelld` sandbox registration entrypoint (replaced by in-process bridges in `gshell run`).
    #[allow(clippy::too_many_arguments)]
    fn cmd_sandbox_register(
        _policy_path: &Path,
        _policy_overlays: &[PathBuf],
        _no_overlays: bool,
        _workdir: &Path,
        _name: Option<String>,
        _secret_file: &Path,
        _agent: Option<AgentKind>,
        _json_out: bool,
    ) -> Result<i32, String> {
        Err(
        "sandbox-register is retired: per-sandbox host bridges now run inside `gshell run` chained to penguin-ai-sandbox."
            .to_string(),
    )
    }

    /// Manages declarative `mcp_servers:` selection and syncs agent MCP configs.
    fn cmd_mcp(sub: McpCommand) -> Result<i32, String> {
        match sub {
            McpCommand::List {
                policy_path,
                policy_overlays,
                no_overlays,
                json,
            } => cmd_mcp_list(&policy_path, &policy_overlays, no_overlays, json),
            McpCommand::Enable {
                name,
                agents,
                no_sync,
                json,
            } => cmd_mcp_toggle(&name, true, &agents, no_sync, json),
            McpCommand::Disable {
                name,
                no_sync,
                json,
            } => cmd_mcp_toggle(&name, false, &[], no_sync, json),
            McpCommand::Isolate {
                name,
                mode,
                compatibility,
                fs_ro,
                fs_rw,
                allow_loopback,
                allow_network,
                allow_tcp_ports,
                allow_tools,
                deny_tools,
                reset,
                json,
            } => cmd_mcp_isolate(
                &name,
                mode,
                compatibility.as_deref(),
                &fs_ro,
                &fs_rw,
                allow_loopback,
                allow_network,
                &allow_tcp_ports,
                &allow_tools,
                &deny_tools,
                reset,
                json,
            ),
            McpCommand::Sync {
                policy_path,
                policy_overlays,
                no_overlays,
                agents,
                target_homes,
                all,
                force,
                dry_run,
                json,
            } => cmd_mcp_sync(
                &policy_path,
                &policy_overlays,
                no_overlays,
                &agents,
                &target_homes,
                all,
                force,
                dry_run,
                json,
            ),
        }
    }

    fn cmd_mcp_list(
        policy_path: &Path,
        policy_overlays: &[PathBuf],
        no_overlays: bool,
        json_out: bool,
    ) -> Result<i32, String> {
        let effective_overlays = resolve_effective_overlays(
            policy_path,
            LayerKind::Policy,
            policy_overlays,
            no_overlays,
        )?;
        let policy = PolicyManifest::load_with_overlays(policy_path, &effective_overlays)
            .map_err(|e| format!("failed to load policy {}: {e}", policy_path.display()))?;
        if let Err(errs) = policy.validate() {
            return Err(format!(
                "invalid policy {}: {}",
                policy_path.display(),
                errs.join("; ")
            ));
        }
        let home_dir = resolve_host_home_dir();
        let mut rows = Vec::new();
        for (name, rule) in &policy.mcp_servers {
            let available = if rule.transport == "stdio" {
                rule.command
                    .as_deref()
                    .map(|c| expand_mcp_tilde_path(c, home_dir.as_deref()).is_file())
                    .unwrap_or(false)
            } else {
                true
            };
            let target = if rule.transport == "stdio" {
                rule.command.as_deref().unwrap_or("-").to_string()
            } else {
                rule.url.as_deref().unwrap_or("-").to_string()
            };
            rows.push(json!({
                "name": name,
                "enabled": rule.enabled,
                "transport": rule.transport,
                "isolation": rule.isolation.mode.as_str(),
                "tools_filtered": !rule.allow_tools.is_empty() || !rule.deny_tools.is_empty(),
                "agents": rule.agents,
                "target": target,
                "available": available,
            }));
        }
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "policy_path": policy_path,
                    "overlays": effective_overlays,
                    "mcp_servers": rows,
                }))
                .map_err(|e| format!("failed serializing MCP list: {e}"))?
            );
        } else if rows.is_empty() {
            println!("No mcp_servers declared in {}", policy_path.display());
        } else {
            for row in &rows {
                let name = row["name"].as_str().unwrap_or("-");
                let enabled = if row["enabled"].as_bool().unwrap_or(false) {
                    "enabled"
                } else {
                    "disabled"
                };
                let transport = row["transport"].as_str().unwrap_or("-");
                let isolation = row["isolation"].as_str().unwrap_or("host");
                let filtered = if row["tools_filtered"].as_bool().unwrap_or(false) {
                    " tools=filtered"
                } else {
                    ""
                };
                let avail = if row["available"].as_bool().unwrap_or(false) {
                    "ok"
                } else {
                    "missing"
                };
                let target = row["target"].as_str().unwrap_or("-");
                let agents_str = row["agents"]
                    .as_array()
                    .filter(|a| !a.is_empty())
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_else(|| "all".to_string());
                println!(
                    "{name:<24} {enabled:<9} {transport:<6} {avail:<8} isolation={isolation:<4}{filtered} agents={agents_str} target={target}"
                );
            }
        }
        Ok(0)
    }

    fn cmd_mcp_toggle(
        name: &str,
        enable: bool,
        agents: &[AgentKind],
        no_sync: bool,
        json_out: bool,
    ) -> Result<i32, String> {
        if !is_valid_mcp_server_name(name) {
            return Err(format!(
                "invalid MCP server name '{name}' (expected [A-Za-z0-9._-]{{1,64}})"
            ));
        }
        let policy_path = default_policy_path();
        let cfg_dir = policy_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let override_path = cfg_dir.join("policy.d").join("90-mcp-overrides.yaml");

        let mut doc = if override_path.is_file() {
            let raw = std::fs::read_to_string(&override_path)
                .map_err(|e| format!("failed reading {}: {e}", override_path.display()))?;
            penguin_sandbox_core::yaml::parse_yaml(&raw)
                .map_err(|e| format!("failed parsing {}: {e}", override_path.display()))?
        } else {
            json!({})
        };
        let root = doc
            .as_object_mut()
            .ok_or_else(|| format!("{} root must be a YAML mapping", override_path.display()))?;
        let mcp_entry = root
            .entry("mcp_servers".to_string())
            .or_insert_with(|| json!({}));
        let mcp_obj = mcp_entry.as_object_mut().ok_or_else(|| {
            format!(
                "{} mcp_servers must be a YAML mapping",
                override_path.display()
            )
        })?;
        let entry_val = mcp_obj.entry(name.to_string()).or_insert_with(|| json!({}));
        let entry = entry_val.as_object_mut().ok_or_else(|| {
            format!(
                "{} mcp_servers.{name} must be a YAML mapping",
                override_path.display()
            )
        })?;
        entry.insert("enabled".to_string(), json!(enable));
        if enable && !agents.is_empty() {
            entry.insert(
                "agents".to_string(),
                json!(agents.iter().map(|a| a.as_str()).collect::<Vec<_>>()),
            );
        }

        if let Some(parent) = override_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
        }
        let rendered = penguin_sandbox_core::yaml::to_yaml(&doc);
        std::fs::write(&override_path, rendered)
            .map_err(|e| format!("failed writing {}: {e}", override_path.display()))?;

        let sock = default_ai_sandbox_socket_path();
        let reload_status = reload_daemon_policy(&sock);

        let sync_report = if !no_sync && policy_path.is_file() {
            let all_agents = AgentKind::all_registered();
            let eff_overlays =
                resolve_effective_overlays(&policy_path, LayerKind::Policy, &[], false)?;
            let policy = PolicyManifest::load_with_overlays(&policy_path, &eff_overlays)
                .map_err(|e| format!("failed reloading {}: {e}", policy_path.display()))?;
            if let Err(errs) = policy.validate() {
                return Err(format!(
                    "override produced invalid policy {}: {}",
                    policy_path.display(),
                    errs.join("; ")
                ));
            }
            Some(sync_mcp_agent_configs_with_windows(
                &policy,
                &all_agents,
                resolve_host_home_dir().as_deref(),
                &[],
                false,
                false,
                false,
            )?)
        } else {
            None
        };

        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "server": name,
                    "enabled": enable,
                    "override_file": override_path,
                    "daemon_reload": reload_status,
                    "sync": sync_report,
                }))
                .map_err(|e| format!("failed serializing toggle result: {e}"))?
            );
        } else {
            println!(
                "{} MCP server '{name}' in {} (daemon_reload: {reload_status})",
                if enable { "Enabled" } else { "Disabled" },
                override_path.display()
            );
        }
        Ok(0)
    }

    /// Updates `policy.d/90-mcp-overrides.yaml` with isolation/tool-filter settings for one MCP.
    #[allow(clippy::too_many_arguments)]
    fn apply_mcp_isolate_override(
        doc: &mut serde_json::Value,
        name: &str,
        mode: Option<McpIsolationMode>,
        compatibility: Option<&str>,
        fs_ro: &[String],
        fs_rw: &[String],
        allow_loopback: Option<bool>,
        allow_network: Option<bool>,
        allow_tcp_ports: &[u16],
        allow_tools: &[String],
        deny_tools: &[String],
        reset: bool,
        ctx: &str,
    ) -> Result<(), String> {
        let root = doc
            .as_object_mut()
            .ok_or_else(|| format!("{ctx} root must be a YAML mapping"))?;
        let mcp_entry = root
            .entry("mcp_servers".to_string())
            .or_insert_with(|| json!({}));
        let mcp_obj = mcp_entry
            .as_object_mut()
            .ok_or_else(|| format!("{ctx} mcp_servers must be a YAML mapping"))?;
        let entry_val = mcp_obj.entry(name.to_string()).or_insert_with(|| json!({}));
        let entry = entry_val
            .as_object_mut()
            .ok_or_else(|| format!("{ctx} mcp_servers.{name} must be a YAML mapping"))?;

        if reset {
            entry.remove("isolation");
            entry.remove("allow_tools");
            entry.remove("deny_tools");
        }

        let has_iso_edit = mode.is_some()
            || compatibility.is_some()
            || !fs_ro.is_empty()
            || !fs_rw.is_empty()
            || allow_loopback.is_some()
            || allow_network.is_some()
            || !allow_tcp_ports.is_empty();
        if has_iso_edit {
            let iso_val = entry
                .entry("isolation".to_string())
                .or_insert_with(|| json!({}));
            let iso = iso_val.as_object_mut().ok_or_else(|| {
                format!("{ctx} mcp_servers.{name}.isolation must be a YAML mapping")
            })?;
            if let Some(m) = mode {
                iso.insert("mode".to_string(), json!(m.as_str()));
            }
            if let Some(c) = compatibility {
                iso.insert("compatibility".to_string(), json!(c));
            }
            if !fs_ro.is_empty() {
                iso.insert("fs_ro".to_string(), json!(fs_ro));
            }
            if !fs_rw.is_empty() {
                iso.insert("fs_rw".to_string(), json!(fs_rw));
            }
            if let Some(lb) = allow_loopback {
                iso.insert("allow_loopback".to_string(), json!(lb));
            }
            if let Some(net) = allow_network {
                iso.insert("allow_network".to_string(), json!(net));
            }
            if !allow_tcp_ports.is_empty() {
                iso.insert("allow_tcp_ports".to_string(), json!(allow_tcp_ports));
            }
        }
        if !allow_tools.is_empty() {
            entry.insert("allow_tools".to_string(), json!(allow_tools));
        }
        if !deny_tools.is_empty() {
            entry.insert("deny_tools".to_string(), json!(deny_tools));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn cmd_mcp_isolate(
        name: &str,
        mode: Option<McpIsolationMode>,
        compatibility: Option<&str>,
        fs_ro: &[String],
        fs_rw: &[String],
        allow_loopback: Option<bool>,
        allow_network: Option<bool>,
        allow_tcp_ports: &[u16],
        allow_tools: &[String],
        deny_tools: &[String],
        reset: bool,
        json_out: bool,
    ) -> Result<i32, String> {
        if !is_valid_mcp_server_name(name) {
            return Err(format!(
                "invalid MCP server name '{name}' (expected [A-Za-z0-9._-]{{1,64}})"
            ));
        }
        let policy_path = default_policy_path();
        let cfg_dir = policy_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let override_path = cfg_dir.join("policy.d").join("90-mcp-overrides.yaml");

        let mut doc = if override_path.is_file() {
            let raw = std::fs::read_to_string(&override_path)
                .map_err(|e| format!("failed reading {}: {e}", override_path.display()))?;
            penguin_sandbox_core::yaml::parse_yaml(&raw)
                .map_err(|e| format!("failed parsing {}: {e}", override_path.display()))?
        } else {
            json!({})
        };

        apply_mcp_isolate_override(
            &mut doc,
            name,
            mode,
            compatibility,
            fs_ro,
            fs_rw,
            allow_loopback,
            allow_network,
            allow_tcp_ports,
            allow_tools,
            deny_tools,
            reset,
            &override_path.display().to_string(),
        )?;

        // Validate the resulting effective policy BEFORE writing 90-mcp-overrides.yaml.
        let effective_isolation = if policy_path.is_file() {
            let eff_overlays =
                resolve_effective_overlays(&policy_path, LayerKind::Policy, &[], false)?;
            let base_policy = PolicyManifest::load_with_overlays(&policy_path, &eff_overlays)
                .map_err(|e| format!("failed loading {}: {e}", policy_path.display()))?;
            let mut base_val = serde_json::to_value(&base_policy).map_err(|e| e.to_string())?;
            // When resetting, remove isolation/allow_tools/deny_tools from the target server before re-validating.
            if reset
                && let Some(srv) = base_val
                    .get_mut("mcp_servers")
                    .and_then(|m| m.as_object_mut())
                    .and_then(|m| m.get_mut(name))
                    .and_then(|s| s.as_object_mut())
            {
                srv.remove("isolation");
                srv.remove("allow_tools");
                srv.remove("deny_tools");
            }
            let merged_val = merge_policy_values(base_val, doc.clone())?;
            let candidate: PolicyManifest = serde_json::from_value(merged_val)
                .map_err(|e| format!("override produced invalid policy schema: {e}"))?;
            if let Err(errs) = candidate.validate() {
                return Err(format!(
                    "override produced invalid policy {}: {}",
                    policy_path.display(),
                    errs.join("; ")
                ));
            }
            candidate
                .mcp_servers
                .get(name)
                .map(|r| {
                    json!({
                        "mode": r.isolation.mode.as_str(),
                        "compatibility": r.isolation.compatibility,
                        "fs_ro": r.isolation.fs_ro,
                        "fs_rw": r.isolation.fs_rw,
                        "allow_loopback": r.isolation.allow_loopback,
                        "allow_network": r.isolation.allow_network,
                        "allow_tcp_ports": r.isolation.allow_tcp_ports,
                        "allow_tools": r.allow_tools,
                        "deny_tools": r.deny_tools,
                    })
                })
                .unwrap_or(serde_json::Value::Null)
        } else {
            let candidate: PolicyManifest = serde_json::from_value(doc.clone())
                .map_err(|e| format!("override produced invalid policy schema: {e}"))?;
            if let Err(errs) = candidate.validate() {
                return Err(format!(
                    "override produced invalid policy: {}",
                    errs.join("; ")
                ));
            }
            serde_json::Value::Null
        };

        if let Some(parent) = override_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
        }
        let rendered = penguin_sandbox_core::yaml::to_yaml(&doc);
        std::fs::write(&override_path, rendered)
            .map_err(|e| format!("failed writing {}: {e}", override_path.display()))?;

        let sock = default_ai_sandbox_socket_path();
        let reload_status = reload_daemon_policy(&sock);

        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "server": name,
                    "reset": reset,
                    "override_file": override_path,
                    "daemon_reload": reload_status,
                    "effective": effective_isolation,
                }))
                .map_err(|e| format!("failed serializing isolate result: {e}"))?
            );
        } else {
            println!(
                "Updated isolation overrides for MCP server '{name}' in {} (daemon_reload: {reload_status})",
                override_path.display()
            );
        }
        Ok(0)
    }

    #[allow(clippy::too_many_arguments)]
    fn cmd_mcp_sync(
        policy_path: &Path,
        policy_overlays: &[PathBuf],
        no_overlays: bool,
        agents: &[AgentKind],
        target_homes: &[PathBuf],
        include_missing: bool,
        force: bool,
        dry_run: bool,
        json_out: bool,
    ) -> Result<i32, String> {
        let effective_overlays = resolve_effective_overlays(
            policy_path,
            LayerKind::Policy,
            policy_overlays,
            no_overlays,
        )?;
        let policy = PolicyManifest::load_with_overlays(policy_path, &effective_overlays)
            .map_err(|e| format!("failed to load policy {}: {e}", policy_path.display()))?;
        if let Err(errs) = policy.validate() {
            return Err(format!(
                "invalid policy {}: {}",
                policy_path.display(),
                errs.join("; ")
            ));
        }
        let home_dir = resolve_host_home_dir();
        let report = sync_mcp_agent_configs_with_windows(
            &policy,
            agents,
            home_dir.as_deref(),
            target_homes,
            include_missing,
            force,
            dry_run,
        )?;
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&report)
                    .map_err(|e| format!("failed serializing MCP sync report: {e}"))?
            );
        } else {
            println!(
                "MCP sync {} (registered={}, updated={}, removed={}, preserved={}, skipped_missing={})",
                if dry_run { "dry-run" } else { "complete" },
                report["registered"].as_u64().unwrap_or(0),
                report["updated"].as_u64().unwrap_or(0),
                report["removed"].as_u64().unwrap_or(0),
                report["preserved"].as_u64().unwrap_or(0),
                report["skipped_missing"].as_u64().unwrap_or(0),
            );
        }
        Ok(0)
    }

    #[derive(Default)]
    struct McpSyncCounters {
        registered: u64,
        updated: u64,
        removed: u64,
        preserved: u64,
        skipped_missing: u64,
        actions: Vec<String>,
    }

    struct McpSyncEntry {
        key: String,
        cmd: String,
        args: Vec<String>,
        allowed_agents: Vec<AgentKind>,
        direct_cmds: Vec<String>,
    }

    fn sync_mcp_agent_configs_with_windows(
        policy: &PolicyManifest,
        agents: &[AgentKind],
        home_dir: Option<&Path>,
        extra_homes: &[PathBuf],
        include_missing: bool,
        force: bool,
        dry_run: bool,
    ) -> Result<serde_json::Value, String> {
        let mut totals = serde_json::Map::new();
        let mut reg = 0u64;
        let mut upd = 0u64;
        let mut rem = 0u64;
        let mut pre = 0u64;
        let mut skp = 0u64;
        let mut actions: Vec<serde_json::Value> = Vec::new();
        let mut merge = |rep: serde_json::Value| {
            reg += rep["registered"].as_u64().unwrap_or(0);
            upd += rep["updated"].as_u64().unwrap_or(0);
            rem += rep["removed"].as_u64().unwrap_or(0);
            pre += rep["preserved"].as_u64().unwrap_or(0);
            skp += rep["skipped_missing"].as_u64().unwrap_or(0);
            if let Some(arr) = rep["actions"].as_array() {
                actions.extend(arr.iter().cloned());
            }
        };

        if home_dir.is_some() {
            merge(sync_mcp_agent_configs(
                policy,
                agents,
                home_dir,
                include_missing,
                force,
                dry_run,
            )?);
        }
        for h in extra_homes {
            if h.is_dir() && home_dir != Some(h.as_path()) {
                merge(sync_mcp_agent_configs(
                    policy,
                    agents,
                    Some(h),
                    include_missing,
                    force,
                    dry_run,
                )?);
            }
        }

        let win_profile = env::var_os("GSHELL_WINDOWS_USERPROFILE_WSL")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let win_appdata = env::var_os("GSHELL_WINDOWS_APPDATA_WSL")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        if win_profile.is_some() || win_appdata.is_some() {
            let mut counters = McpSyncCounters::default();
            let (entries, disabled) = build_mcp_sync_entries(
                policy,
                home_dir.or(win_profile.as_deref()),
                include_missing,
                &mut counters,
            )?;
            for agent in agents {
                let spec = agent.resolve_spec();
                let mcp_cfg = &spec.mcp_config;
                if mcp_cfg.format == "none" {
                    continue;
                }
                let target_path = if let Some(ref win_rel) = mcp_cfg.windows_rel_path {
                    match win_rel.base.to_ascii_lowercase().as_str() {
                        "appdata" => win_appdata.as_ref().map(|d| d.join(&win_rel.rel_path)),
                        "userprofile" => win_profile.as_ref().map(|d| d.join(&win_rel.rel_path)),
                        _ => None,
                    }
                } else {
                    win_profile.as_ref().map(|d| d.join(&mcp_cfg.rel_path))
                };
                let Some(path) = target_path else {
                    continue;
                };
                if let Some(parent) = path.parent()
                    && !parent.exists()
                    && path.to_string_lossy().contains("/mnt/")
                {
                    // Only sync into existing Windows app directories unless user profile exists.
                    if let Some(ref wp) = win_profile {
                        if !parent.starts_with(wp) {
                            continue;
                        }
                    } else {
                        continue;
                    }
                }
                apply_mcp_sync_file(
                    &path,
                    agent,
                    mcp_cfg,
                    &entries,
                    &disabled,
                    force,
                    dry_run,
                    &mut counters,
                )?;
            }
            reg += counters.registered;
            upd += counters.updated;
            rem += counters.removed;
            pre += counters.preserved;
            skp += counters.skipped_missing;
            actions.extend(
                counters
                    .actions
                    .into_iter()
                    .map(|a| json!(format!("win:{a}"))),
            );
        }

        totals.insert("dry_run".to_string(), json!(dry_run));
        totals.insert("registered".to_string(), json!(reg));
        totals.insert("updated".to_string(), json!(upd));
        totals.insert("removed".to_string(), json!(rem));
        totals.insert("preserved".to_string(), json!(pre));
        totals.insert("skipped_missing".to_string(), json!(skp));
        totals.insert("actions".to_string(), json!(actions));
        Ok(serde_json::Value::Object(totals))
    }

    fn build_mcp_sync_entries(
        policy: &PolicyManifest,
        home: Option<&Path>,
        include_missing: bool,
        counters: &mut McpSyncCounters,
    ) -> Result<(Vec<McpSyncEntry>, Vec<String>), String> {
        let mut entries: Vec<McpSyncEntry> = vec![McpSyncEntry {
            key: "penguintech-safe-fetch".to_string(),
            cmd: "gshell-safe-fetch-mcp".to_string(),
            args: Vec::new(),
            allowed_agents: Vec::new(),
            direct_cmds: Vec::new(),
        }];
        let mut disabled: Vec<String> = Vec::new();
        for (name, rule) in &policy.mcp_servers {
            if !rule.enabled {
                disabled.push(name.clone());
                continue;
            }
            let mut direct_cmds = Vec::new();
            if rule.transport == "stdio" {
                let Some(ref raw_cmd) = rule.command else {
                    continue;
                };
                let expanded = expand_mcp_tilde_path(raw_cmd, home);
                if !include_missing && !expanded.is_file() {
                    counters.skipped_missing += 1;
                    counters
                        .actions
                        .push(format!("skip-missing:{name}:{}", expanded.display()));
                    continue;
                }
                direct_cmds.push(raw_cmd.clone());
                direct_cmds.push(expanded.to_string_lossy().into_owned());
            } else if rule.transport != "http" {
                continue;
            }
            let allowed_agents: Vec<AgentKind> = rule
                .agents
                .iter()
                .filter_map(|a| AgentKind::parse(a).ok())
                .collect();
            entries.push(McpSyncEntry {
                key: name.clone(),
                cmd: "gshell-mcp-bridge".to_string(),
                args: vec!["--server".to_string(), name.clone()],
                allowed_agents,
                direct_cmds,
            });
        }
        Ok((entries, disabled))
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_mcp_sync_file(
        path: &Path,
        agent: &AgentKind,
        mcp_cfg: &penguin_sandbox_core::agent::HarnessMcpConfigSpec,
        entries: &[McpSyncEntry],
        disabled: &[String],
        force: bool,
        dry_run: bool,
        counters: &mut McpSyncCounters,
    ) -> Result<(), String> {
        match mcp_cfg.format.as_str() {
            "json_mcp_servers" => update_json_mcp_file(
                path,
                &mcp_cfg.top_key,
                agent,
                entries,
                disabled,
                force,
                dry_run,
                mcp_cfg.chmod_0600,
                mcp_cfg.include_type_stdio,
                false,
                counters,
            ),
            "json_opencode" => update_json_mcp_file(
                path,
                &mcp_cfg.top_key,
                agent,
                entries,
                disabled,
                force,
                dry_run,
                mcp_cfg.chmod_0600,
                false,
                true,
                counters,
            ),
            "toml_codex" => {
                update_codex_toml_mcp_file(path, entries, disabled, force, dry_run, counters)
            }
            "yaml_mcp_servers" => update_yaml_mcp_file(
                path,
                &mcp_cfg.top_key,
                agent,
                entries,
                disabled,
                force,
                dry_run,
                mcp_cfg.chmod_0600,
                counters,
            ),
            _ => Ok(()),
        }
    }

    fn sync_mcp_agent_configs(
        policy: &PolicyManifest,
        agents: &[AgentKind],
        home_dir: Option<&Path>,
        include_missing: bool,
        force: bool,
        dry_run: bool,
    ) -> Result<serde_json::Value, String> {
        let home = home_dir
            .map(Path::to_path_buf)
            .ok_or_else(|| "HOME must be set to sync agent MCP configs".to_string())?;
        let mut counters = McpSyncCounters::default();
        let (entries, disabled) =
            build_mcp_sync_entries(policy, Some(&home), include_missing, &mut counters)?;

        for agent in agents {
            let spec = agent.resolve_spec();
            if spec.mcp_config.format == "none" {
                continue;
            }
            let target_path = home.join(&spec.mcp_config.rel_path);
            apply_mcp_sync_file(
                &target_path,
                agent,
                &spec.mcp_config,
                &entries,
                &disabled,
                force,
                dry_run,
                &mut counters,
            )?;
        }

        Ok(json!({
            "dry_run": dry_run,
            "registered": counters.registered,
            "updated": counters.updated,
            "removed": counters.removed,
            "preserved": counters.preserved,
            "skipped_missing": counters.skipped_missing,
            "actions": counters.actions,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn update_json_mcp_file(
        path: &Path,
        top_key: &str,
        agent: &AgentKind,
        entries: &[McpSyncEntry],
        disabled: &[String],
        force: bool,
        dry_run: bool,
        chmod_0600_on_create: bool,
        include_type_stdio: bool,
        opencode_format: bool,
        counters: &mut McpSyncCounters,
    ) -> Result<(), String> {
        let existed = path.exists();
        let mut data: serde_json::Value = if existed {
            let raw = std::fs::read_to_string(path)
                .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
            serde_json::from_str(&raw)
                .map_err(|e| format!("failed parsing JSON {}: {e}", path.display()))?
        } else {
            json!({})
        };
        let root = data
            .as_object_mut()
            .ok_or_else(|| format!("{} root JSON must be an object", path.display()))?;
        let sec_val = root.entry(top_key.to_string()).or_insert_with(|| json!({}));
        let section = sec_val
            .as_object_mut()
            .ok_or_else(|| format!("{} '{top_key}' must be a JSON object", path.display()))?;
        let mut changed = false;

        for e in entries {
            if !e.allowed_agents.is_empty() && !e.allowed_agents.contains(agent) {
                continue;
            }
            let target_val = if opencode_format {
                let mut cmdline = vec![e.cmd.clone()];
                cmdline.extend(e.args.clone());
                json!({ "type": "local", "command": cmdline, "enabled": true })
            } else if include_type_stdio {
                json!({ "type": "stdio", "command": e.cmd, "args": e.args })
            } else {
                json!({ "command": e.cmd, "args": e.args })
            };

            if let Some(existing) = section.get(&e.key) {
                if *existing == target_val {
                    continue;
                }
                let existing_cmd = if opencode_format {
                    existing
                        .get("command")
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                } else {
                    existing.get("command").and_then(|v| v.as_str())
                };
                let is_direct_upgrade = existing_cmd
                    .map(|c| e.direct_cmds.iter().any(|dc| dc == c))
                    .unwrap_or(false);
                if !force && !is_direct_upgrade {
                    counters.preserved += 1;
                    counters
                        .actions
                        .push(format!("preserve:{}:{}", agent.as_str(), e.key));
                    continue;
                }
                section.insert(e.key.clone(), target_val);
                counters.updated += 1;
                counters
                    .actions
                    .push(format!("update:{}:{}", agent.as_str(), e.key));
                changed = true;
            } else {
                section.insert(e.key.clone(), target_val);
                counters.registered += 1;
                counters
                    .actions
                    .push(format!("register:{}:{}", agent.as_str(), e.key));
                changed = true;
            }
        }

        for dis in disabled {
            if let Some(existing) = section.get(dis) {
                let is_bridged = if opencode_format {
                    existing
                        .get("command")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            let strs: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
                            strs == ["gshell-mcp-bridge", "--server", dis.as_str()]
                        })
                        .unwrap_or(false)
                } else {
                    existing.get("command").and_then(|v| v.as_str()) == Some("gshell-mcp-bridge")
                        && existing
                            .get("args")
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                let strs: Vec<&str> =
                                    arr.iter().filter_map(|v| v.as_str()).collect();
                                strs == ["--server", dis.as_str()]
                            })
                            .unwrap_or(false)
                };
                if is_bridged {
                    section.remove(dis);
                    counters.removed += 1;
                    counters
                        .actions
                        .push(format!("remove:{}:{}", agent.as_str(), dis));
                    changed = true;
                }
            }
        }

        if changed && !dry_run {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
            }
            let encoded = serde_json::to_string_pretty(&data)
                .map_err(|e| format!("failed serializing {}: {e}", path.display()))?;
            std::fs::write(path, format!("{encoded}\n"))
                .map_err(|e| format!("failed writing {}: {e}", path.display()))?;
            #[cfg(unix)]
            if !existed && chmod_0600_on_create {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("failed chmod 0600 on {}: {e}", path.display()))?;
            }
        }
        Ok(())
    }

    fn find_toml_mcp_section(raw: &str, server_key: &str) -> Option<(usize, usize)> {
        let header = format!("[mcp_servers.{server_key}]");
        let mut offset = 0usize;
        for line in raw.split_inclusive('\n') {
            let trimmed = line.trim_end_matches(&['\r', '\n'][..]).trim_end();
            if trimmed == header {
                let start = offset;
                let body_start = offset + line.len();
                let mut body_offset = body_start;
                let mut end = raw.len();
                for next_line in raw[body_start..].split_inclusive('\n') {
                    if next_line.starts_with('[') {
                        end = body_offset;
                        break;
                    }
                    body_offset += next_line.len();
                }
                return Some((start, end));
            }
            offset += line.len();
        }
        None
    }

    fn extract_toml_command(section_body: &str) -> Option<String> {
        for line in section_body.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("command") {
                let rest = rest.trim_start();
                if let Some(val) = rest.strip_prefix('=') {
                    let val = val.trim();
                    if let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                        return Some(inner.to_string());
                    }
                }
            }
        }
        None
    }

    fn update_codex_toml_mcp_file(
        path: &Path,
        entries: &[McpSyncEntry],
        disabled: &[String],
        force: bool,
        dry_run: bool,
        counters: &mut McpSyncCounters,
    ) -> Result<(), String> {
        let mut raw = if path.exists() {
            std::fs::read_to_string(path)
                .map_err(|e| format!("failed reading {}: {e}", path.display()))?
        } else {
            String::new()
        };
        let mut changed = false;

        for e in entries {
            if !e.allowed_agents.is_empty() && !e.allowed_agents.contains(&AgentKind::Codex) {
                continue;
            }
            let args_toml = e
                .args
                .iter()
                .map(|a| format!("\"{}\"", a.replace('\\', "\\\\").replace('"', "\\\"")))
                .collect::<Vec<_>>()
                .join(", ");
            let cmd_esc = e.cmd.replace('\\', "\\\\").replace('"', "\\\"");
            let block = format!(
                "[mcp_servers.{}]\ncommand = \"{cmd_esc}\"\nargs = [{args_toml}]\n",
                e.key
            );

            if let Some((start, end)) = find_toml_mcp_section(&raw, &e.key) {
                let section_body = &raw[start..end];
                if section_body.trim_end() == block.trim_end() {
                    continue;
                }
                let existing_cmd = extract_toml_command(section_body);
                let is_direct_upgrade = existing_cmd
                    .as_deref()
                    .map(|c| e.direct_cmds.iter().any(|dc| dc == c))
                    .unwrap_or(false);
                if !force && !is_direct_upgrade {
                    counters.preserved += 1;
                    counters.actions.push(format!("preserve:codex:{}", e.key));
                    continue;
                }
                let tail = raw[end..].trim_start_matches('\n').to_string();
                raw = format!("{}{block}\n{tail}", &raw[..start]);
                counters.updated += 1;
                counters.actions.push(format!("update:codex:{}", e.key));
                changed = true;
            } else {
                let sep = if raw.is_empty() || raw.ends_with("\n\n") {
                    ""
                } else if raw.ends_with('\n') {
                    "\n"
                } else {
                    "\n\n"
                };
                raw.push_str(sep);
                raw.push_str(&block);
                counters.registered += 1;
                counters.actions.push(format!("register:codex:{}", e.key));
                changed = true;
            }
        }

        for dis in disabled {
            if let Some((start, end)) = find_toml_mcp_section(&raw, dis) {
                let body = &raw[start..end];
                let needle = format!("\"--server\", \"{dis}\"");
                if body.contains("command = \"gshell-mcp-bridge\"") && body.contains(&needle) {
                    let tail = raw[end..].trim_start_matches('\n').to_string();
                    raw = format!("{}{tail}", &raw[..start]);
                    counters.removed += 1;
                    counters.actions.push(format!("remove:codex:{dis}"));
                    changed = true;
                }
            }
        }

        if changed && !dry_run {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
            }
            std::fs::write(path, raw)
                .map_err(|e| format!("failed writing {}: {e}", path.display()))?;
        }
        Ok(())
    }

    /// Locates a column-0 YAML top-level mapping block (`<top_key>:`) preserving surrounding
    /// comments and sibling sections verbatim.
    fn find_yaml_top_level_block(raw: &str, top_key: &str) -> Option<(usize, usize)> {
        let mut offset = 0usize;
        let mut iter = raw.split_inclusive('\n');
        while let Some(line) = iter.next() {
            let starts_at_col0 = !line.starts_with(' ')
                && !line.starts_with('\t')
                && !line.starts_with('#')
                && !line.starts_with('\r')
                && !line.starts_with('\n');
            if starts_at_col0 {
                let no_eol = line.trim_end_matches(&['\r', '\n'][..]);
                if let Some(rest) = no_eol.strip_prefix(top_key)
                    && let Some(after_colon) = rest.strip_prefix(':')
                    && (after_colon.is_empty()
                        || after_colon.starts_with(' ')
                        || after_colon.starts_with('\t')
                        || after_colon.starts_with('#'))
                {
                    let start = offset;
                    let mut body_offset = offset + line.len();
                    let mut last_content_end = body_offset;
                    for next_line in iter {
                        let next_trimmed = next_line.trim();
                        if next_trimmed.is_empty() || next_trimmed.starts_with('#') {
                            body_offset += next_line.len();
                            continue;
                        }
                        if !next_line.starts_with(' ') && !next_line.starts_with('\t') {
                            break;
                        }
                        body_offset += next_line.len();
                        last_content_end = body_offset;
                    }
                    return Some((start, last_content_end));
                }
            }
            offset += line.len();
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn update_yaml_mcp_file(
        path: &Path,
        top_key: &str,
        agent: &AgentKind,
        entries: &[McpSyncEntry],
        disabled: &[String],
        force: bool,
        dry_run: bool,
        chmod_0600_on_create: bool,
        counters: &mut McpSyncCounters,
    ) -> Result<(), String> {
        let existed = path.exists();
        let raw = if existed {
            std::fs::read_to_string(path)
                .map_err(|e| format!("failed reading {}: {e}", path.display()))?
        } else {
            String::new()
        };

        let block_span = find_yaml_top_level_block(&raw, top_key);
        let mut section_map: serde_json::Map<String, serde_json::Value> =
            if let Some((start, end)) = block_span {
                let parsed =
                    penguin_sandbox_core::yaml::parse_yaml(&raw[start..end]).map_err(|e| {
                        format!(
                            "failed parsing YAML block '{top_key}' in {}: {e}",
                            path.display()
                        )
                    })?;
                let root_obj = parsed.as_object().ok_or_else(|| {
                    format!(
                        "{} '{top_key}' block must be a YAML mapping",
                        path.display()
                    )
                })?;
                match root_obj.get(top_key) {
                    None | Some(serde_json::Value::Null) => serde_json::Map::new(),
                    Some(serde_json::Value::Object(m)) => m.clone(),
                    Some(_) => {
                        return Err(format!(
                            "{} '{top_key}' must be a YAML mapping",
                            path.display()
                        ));
                    }
                }
            } else {
                serde_json::Map::new()
            };

        let mut changed = false;
        for e in entries {
            if !e.allowed_agents.is_empty() && !e.allowed_agents.contains(agent) {
                continue;
            }
            let target_val = json!({ "command": e.cmd, "args": e.args });
            if let Some(existing) = section_map.get(&e.key) {
                if *existing == target_val {
                    continue;
                }
                let existing_cmd = existing.get("command").and_then(|v| v.as_str());
                let is_direct_upgrade = existing_cmd
                    .map(|c| e.direct_cmds.iter().any(|dc| dc == c))
                    .unwrap_or(false);
                if !force && !is_direct_upgrade {
                    counters.preserved += 1;
                    counters
                        .actions
                        .push(format!("preserve:{}:{}", agent.as_str(), e.key));
                    continue;
                }
                section_map.insert(e.key.clone(), target_val);
                counters.updated += 1;
                counters
                    .actions
                    .push(format!("update:{}:{}", agent.as_str(), e.key));
                changed = true;
            } else {
                section_map.insert(e.key.clone(), target_val);
                counters.registered += 1;
                counters
                    .actions
                    .push(format!("register:{}:{}", agent.as_str(), e.key));
                changed = true;
            }
        }

        for dis in disabled {
            if let Some(existing) = section_map.get(dis) {
                let is_bridged = existing.get("command").and_then(|v| v.as_str())
                    == Some("gshell-mcp-bridge")
                    && existing
                        .get("args")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            let strs: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
                            strs == ["--server", dis.as_str()]
                        })
                        .unwrap_or(false);
                if is_bridged {
                    section_map.remove(dis);
                    counters.removed += 1;
                    counters
                        .actions
                        .push(format!("remove:{}:{}", agent.as_str(), dis));
                    changed = true;
                }
            }
        }

        if changed && !dry_run {
            let mut wrapper = serde_json::Map::new();
            wrapper.insert(top_key.to_string(), serde_json::Value::Object(section_map));
            let rendered = penguin_sandbox_core::yaml::to_yaml(&serde_json::Value::Object(wrapper));
            let updated = if let Some((start, end)) = block_span {
                format!("{}{rendered}{}", &raw[..start], &raw[end..])
            } else if raw.is_empty() {
                rendered
            } else {
                let sep = if raw.ends_with("\n\n") {
                    ""
                } else if raw.ends_with('\n') {
                    "\n"
                } else {
                    "\n\n"
                };
                format!("{raw}{sep}{rendered}")
            };
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
            let fname = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("config.yaml");
            let tmp_path = parent.join(format!(".{fname}.tmp.{}", unique_nonce()));
            let write_res = (|| -> Result<(), String> {
                std::fs::write(&tmp_path, updated)
                    .map_err(|e| format!("failed writing {}: {e}", tmp_path.display()))?;
                #[cfg(unix)]
                if !existed && chmod_0600_on_create {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
                        .map_err(|e| format!("failed chmod 0600 on {}: {e}", tmp_path.display()))?;
                }
                std::fs::rename(&tmp_path, path)
                    .map_err(|e| format!("failed replacing {}: {e}", path.display()))?;
                Ok(())
            })();
            if write_res.is_err() {
                let _ = std::fs::remove_file(&tmp_path);
            }
            write_res?;
        }
        Ok(())
    }

    /// Resolves the active `gshell` config directory (`policy_path.parent()`).
    fn default_config_dir() -> PathBuf {
        default_policy_path()
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    /// Resolves the default directory receiving generated `gshell-wrap-<harness>` scripts.
    fn default_plugin_bin_dir(override_dir: Option<&Path>) -> Option<PathBuf> {
        if let Some(d) = override_dir {
            return Some(d.to_path_buf());
        }
        if let Some(d) = env::var_os("GSHELL_INSTALL_DIR").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(d));
        }
        resolve_host_home_dir().map(|h| h.join(".local").join("bin"))
    }

    /// Reloads `gshelld` (if running) and syncs MCP agent configs after plugin mutations.
    fn reload_and_sync_after_plugin_change(
        config_dir: &Path,
        no_sync: bool,
    ) -> (String, Option<serde_json::Value>) {
        let sock = default_ai_sandbox_socket_path();
        let reload_status = reload_daemon_policy(&sock);
        let policy_path = config_dir.join("agent-policy.yaml");
        let sync_report = if !no_sync && policy_path.is_file() {
            let res = (|| -> Result<serde_json::Value, String> {
                let eff_overlays =
                    resolve_effective_overlays(&policy_path, LayerKind::Policy, &[], false)?;
                let policy = PolicyManifest::load_with_overlays(&policy_path, &eff_overlays)?;
                sync_mcp_agent_configs_with_windows(
                    &policy,
                    &AgentKind::all_registered(),
                    resolve_host_home_dir().as_deref(),
                    &[],
                    false,
                    false,
                    false,
                )
            })();
            match res {
                Ok(rep) => Some(rep),
                Err(err) => {
                    tracing::warn!(error = %err, "post-plugin MCP config sync skipped");
                    Some(json!({ "error": err }))
                }
            }
        } else {
            None
        };
        (reload_status, sync_report)
    }

    /// Dispatches `gshell session <ls|list|stop|clean>`.
    fn cmd_session(sub: SessionCommand) -> Result<i32, String> {
        let sock = default_ai_sandbox_socket_path();
        match sub {
            SessionCommand::List { json: json_out } => {
                let items = session::list_persistent_sessions(&sock)?;
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&items).map_err(|e| e.to_string())?
                    );
                } else if items.is_empty() {
                    println!("No persistent sessions.");
                } else {
                    println!(
                        "{:<28} {:<16} {:<10} {:<10} WORKDIR",
                        "SESSION", "SANDBOX_ID", "AGENT", "STATUS"
                    );
                    for it in &items {
                        println!(
                            "{:<28} {:<16} {:<10} {:<10} {}",
                            it.session_key,
                            it.sandbox_id,
                            it.agent.as_deref().unwrap_or("-"),
                            it.status,
                            it.workdir
                        );
                    }
                }
                Ok(0)
            }
            SessionCommand::Stop {
                name,
                all,
                json: json_out,
            } => {
                if all {
                    let stopped = session::stop_all_persistent_sessions(&sock)?;
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({ "stopped": stopped }))
                                .map_err(|e| e.to_string())?
                        );
                    } else if stopped.is_empty() {
                        println!("No persistent sessions to stop.");
                    } else {
                        println!(
                            "Stopped {} session(s): {}",
                            stopped.len(),
                            stopped.join(", ")
                        );
                    }
                    Ok(0)
                } else if let Some(key) = name {
                    let existed = session::stop_persistent_session(&sock, &key)?;
                    if !existed {
                        return Err(format!("unknown persistent session '{key}'"));
                    }
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({ "stopped": [key] }))
                                .map_err(|e| e.to_string())?
                        );
                    } else {
                        println!("Stopped persistent session {key}");
                    }
                    Ok(0)
                } else {
                    Err("Usage: gshell session stop <name> | --all [--json]".to_string())
                }
            }
            SessionCommand::Restart {
                name,
                all,
                outdated,
                json: json_out,
            } => {
                let restarted = if let Some(key) = name {
                    let existed = session::restart_persistent_session(&sock, &key)?;
                    if !existed {
                        return Err(format!("unknown persistent session '{key}'"));
                    }
                    vec![key]
                } else if all {
                    session::restart_persistent_sessions(&sock, false)?
                } else if outdated {
                    session::restart_persistent_sessions(&sock, true)?
                } else {
                    return Err(
                        "Usage: gshell session restart <name> | --all | --outdated [--json]"
                            .to_string(),
                    );
                };
                if json_out {
                    println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "restarted": restarted,
                        "note": "next command boots fresh container with latest binaries/features"
                    }))
                    .map_err(|e| e.to_string())?
                );
                } else if restarted.is_empty() {
                    println!("No matching persistent sessions to restart.");
                } else {
                    println!(
                        "Restarted {} persistent session(s): {} (next command boots fresh)",
                        restarted.len(),
                        restarted.join(", ")
                    );
                }
                Ok(0)
            }
            SessionCommand::Clean { json: json_out } => {
                let cleaned = session::clean_stale_sessions(&sock)?;
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({ "cleaned": cleaned }))
                            .map_err(|e| e.to_string())?
                    );
                } else {
                    println!("Cleaned {cleaned} stale persistent session(s).");
                }
                Ok(0)
            }
        }
    }

    /// Manages host-side Kubernetes API proxy context rules (`policy.d/90-kube-overrides.yaml`).
    fn cmd_kube(sub: KubeCommand) -> Result<i32, String> {
        let override_path = default_config_dir()
            .join("policy.d")
            .join("90-kube-overrides.yaml");

        let send_reload = || -> String {
            let sock = default_ai_sandbox_socket_path();
            reload_daemon_policy(&sock)
        };

        match sub {
            KubeCommand::List {
                policy_path,
                policy_overlays,
                no_overlays,
                json: json_out,
            } => {
                let eff_overlays = resolve_effective_overlays(
                    &policy_path,
                    LayerKind::Policy,
                    &policy_overlays,
                    no_overlays,
                )?;
                let policy = PolicyManifest::load_with_overlays(&policy_path, &eff_overlays)
                    .map_err(|e| format!("failed loading policy {}: {e}", policy_path.display()))?;
                if let Err(errs) = policy.validate() {
                    return Err(format!(
                        "invalid policy {}: {}",
                        policy_path.display(),
                        errs.join("; ")
                    ));
                }
                let kc_paths = penguin_sandbox_core::kube_proxy::resolve_host_kubeconfig_paths();
                let (contexts, current_ctx) =
                    penguin_sandbox_core::kube_proxy::discover_host_kube_contexts(&kc_paths)?;
                let rows: Vec<serde_json::Value> = contexts
                    .iter()
                    .map(|c| {
                        let access = policy.kubernetes.evaluate_context(&c.name);
                        json!({
                            "name": c.name,
                            "access": access.as_str(),
                            "current": c.is_current,
                            "namespace": c.namespace,
                            "cluster": c.cluster,
                            "server": c.server,
                        })
                    })
                    .collect();
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "enabled": policy.kubernetes.enabled,
                            "default_access": policy.kubernetes.default_access.as_str(),
                            "deny_secrets_on_readonly": policy.kubernetes.deny_secrets_on_readonly,
                            "current_context": current_ctx,
                            "kubeconfig_paths": kc_paths,
                            "contexts": rows,
                        }))
                        .map_err(|e| format!("failed serializing kube list: {e}"))?
                    );
                } else if rows.is_empty() {
                    println!(
                        "No host kubeconfig contexts found (enabled={}, default_access={}).",
                        policy.kubernetes.enabled,
                        policy.kubernetes.default_access.as_str()
                    );
                } else {
                    println!(
                        "Kubernetes proxy: enabled={}, default_access={}",
                        policy.kubernetes.enabled,
                        policy.kubernetes.default_access.as_str()
                    );
                    for c in &contexts {
                        let access = policy.kubernetes.evaluate_context(&c.name);
                        let cur = if c.is_current { "*" } else { " " };
                        let ns = c.namespace.as_deref().unwrap_or("-");
                        println!(
                            "{cur} {:<36} {:<10} ns={:<16} server={}",
                            c.name,
                            access.as_str(),
                            ns,
                            c.server
                        );
                    }
                }
                Ok(0)
            }
            KubeCommand::Allow { ref pattern, json }
            | KubeCommand::ReadOnly { ref pattern, json }
            | KubeCommand::Deny { ref pattern, json } => {
                if !penguin_sandbox_core::policy::is_valid_kube_context_pattern(pattern) {
                    return Err(format!(
                        "invalid kubernetes context pattern '{pattern}' (expected non-empty printable ASCII without whitespace or '/' and max 128 chars)"
                    ));
                }
                let mode = match &sub {
                    KubeCommand::Allow { .. } => KubeAccessMode::ReadWrite,
                    KubeCommand::ReadOnly { .. } => KubeAccessMode::ReadOnly,
                    KubeCommand::Deny { .. } => KubeAccessMode::Deny,
                    _ => unreachable!(),
                };
                let mut doc = if override_path.is_file() {
                    let raw = std::fs::read_to_string(&override_path)
                        .map_err(|e| format!("failed reading {}: {e}", override_path.display()))?;
                    penguin_sandbox_core::yaml::parse_yaml(&raw)
                        .map_err(|e| format!("failed parsing {}: {e}", override_path.display()))?
                } else {
                    json!({})
                };
                let root = doc
                    .as_object_mut()
                    .ok_or_else(|| format!("{} must be a YAML mapping", override_path.display()))?;
                let kube_entry = root
                    .entry("kubernetes".to_string())
                    .or_insert_with(|| json!({}));
                let kube_obj = kube_entry.as_object_mut().ok_or_else(|| {
                    format!(
                        "{} kubernetes must be a YAML mapping",
                        override_path.display()
                    )
                })?;
                let ctxs_entry = kube_obj
                    .entry("contexts".to_string())
                    .or_insert_with(|| json!({}));
                let ctxs_obj = ctxs_entry.as_object_mut().ok_or_else(|| {
                    format!(
                        "{} kubernetes.contexts must be a YAML mapping",
                        override_path.display()
                    )
                })?;
                ctxs_obj.insert(pattern.clone(), json!(mode.as_str()));

                // Validate resulting merged policy BEFORE writing 90-kube-overrides.yaml.
                let policy_path = default_policy_path();
                let candidate: PolicyManifest = if policy_path.is_file() {
                    let eff_overlays =
                        resolve_effective_overlays(&policy_path, LayerKind::Policy, &[], false)?;
                    let base_policy =
                        PolicyManifest::load_with_overlays(&policy_path, &eff_overlays).map_err(
                            |e| format!("failed loading {}: {e}", policy_path.display()),
                        )?;
                    let base_val = serde_json::to_value(&base_policy).map_err(|e| e.to_string())?;
                    let merged_val = merge_policy_values(base_val, doc.clone())?;
                    let cand: PolicyManifest = serde_json::from_value(merged_val)
                        .map_err(|e| format!("kube override produced invalid policy: {e}"))?;
                    if let Err(errs) = cand.validate() {
                        return Err(format!(
                            "kube override produced invalid policy {}: {}",
                            policy_path.display(),
                            errs.join("; ")
                        ));
                    }
                    cand
                } else {
                    let base_val = serde_json::to_value(PolicyManifest::default())
                        .map_err(|e| e.to_string())?;
                    let merged_val = merge_policy_values(base_val, doc.clone())?;
                    let cand: PolicyManifest = serde_json::from_value(merged_val)
                        .map_err(|e| format!("kube override produced invalid policy: {e}"))?;
                    if let Err(errs) = cand.validate() {
                        return Err(format!(
                            "kube override produced invalid policy: {}",
                            errs.join("; ")
                        ));
                    }
                    cand
                };

                let shadowing_globs: Vec<String> = if pattern.contains('*') || pattern.contains('?')
                {
                    candidate
                        .kubernetes
                        .contexts
                        .iter()
                        .filter(|&(other_pat, &other_mode)| {
                            other_pat != pattern
                                && (other_pat.contains('*') || other_pat.contains('?'))
                                && matches!(
                                    (mode, other_mode),
                                    (
                                        KubeAccessMode::ReadWrite,
                                        KubeAccessMode::ReadOnly | KubeAccessMode::Deny
                                    ) | (KubeAccessMode::ReadOnly, KubeAccessMode::Deny)
                                )
                        })
                        .map(|(other_pat, &other_mode)| {
                            format!("{other_pat}={}", other_mode.as_str())
                        })
                        .collect()
                } else {
                    Vec::new()
                };

                if let Some(parent) = override_path.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
                }
                let rendered = penguin_sandbox_core::yaml::to_yaml(&doc);
                std::fs::write(&override_path, rendered)
                    .map_err(|e| format!("failed writing {}: {e}", override_path.display()))?;
                let reload = send_reload();
                if !shadowing_globs.is_empty() {
                    eprintln!(
                        "warning: glob '{pattern}' ({}) may be shadowed by more restrictive glob(s): {} (most-restrictive glob wins; use an exact context name from `gshell kube list` to override)",
                        mode.as_str(),
                        shadowing_globs.join(", ")
                    );
                }
                if json {
                    let mut payload = json!({
                        "pattern": pattern,
                        "access": mode.as_str(),
                        "override_file": override_path,
                        "reload": reload,
                    });
                    if !shadowing_globs.is_empty() {
                        payload["shadowing_globs"] = json!(shadowing_globs);
                    }
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&payload)
                            .map_err(|e| format!("failed serializing kube override: {e}"))?
                    );
                } else {
                    println!(
                        "Set kubernetes context rule '{pattern}' => {} (wrote {}, reload={reload})",
                        mode.as_str(),
                        override_path.display()
                    );
                }
                Ok(0)
            }
            KubeCommand::Reset { json } => {
                let existed = override_path.is_file();
                if existed {
                    std::fs::remove_file(&override_path)
                        .map_err(|e| format!("failed removing {}: {e}", override_path.display()))?;
                }
                let reload = send_reload();
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "removed": existed,
                            "override_file": override_path,
                            "reload": reload,
                        }))
                        .map_err(|e| format!("failed serializing kube reset: {e}"))?
                    );
                } else if existed {
                    println!("Removed {} (reload={reload})", override_path.display());
                } else {
                    println!(
                        "No kube override file present at {}",
                        override_path.display()
                    );
                }
                Ok(0)
            }
        }
    }

    /// Dispatches `gshell harness list`.
    fn cmd_harness(sub: HarnessCommand) -> Result<i32, String> {
        match sub {
            HarnessCommand::List { json: json_out } => {
                let rows: Vec<serde_json::Value> = AgentKind::all_registered()
                    .into_iter()
                    .map(|a| {
                        let spec = a.resolve_spec();
                        json!({
                            "name": spec.name,
                            "display_name": spec.display_name,
                            "binary": spec.effective_binary(),
                            "dot_dir": spec.dot_dir,
                            "builtin": !matches!(a, AgentKind::Custom(_)),
                            "mcp_format": spec.mcp_config.format,
                            "mcp_config": spec.mcp_config.rel_path,
                        })
                    })
                    .collect();
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "{:<14} {:<10} {:<16} DOT_DIR",
                        "HARNESS", "ORIGIN", "BINARY"
                    );
                    for row in &rows {
                        let origin = if row["builtin"].as_bool().unwrap_or(false) {
                            "builtin"
                        } else {
                            "plugin"
                        };
                        println!(
                            "{:<14} {:<10} {:<16} {}",
                            row["name"].as_str().unwrap_or("-"),
                            origin,
                            row["binary"].as_str().unwrap_or("-"),
                            row["dot_dir"].as_str().unwrap_or("-")
                        );
                    }
                }
                Ok(0)
            }
        }
    }

    /// Dispatches `gshell plugin <marketplace|list|info|validate|build|install|uninstall|enable|disable>`.
    fn cmd_plugin(sub: PluginCommand) -> Result<i32, String> {
        let config_dir = default_config_dir();
        match sub {
            PluginCommand::Marketplace(mkt) => match mkt {
                MarketplaceCommand::List { json: json_out } => {
                    let items = list_marketplaces(&config_dir)?;
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&items).map_err(|e| e.to_string())?
                        );
                    } else if items.is_empty() {
                        println!("No marketplaces registered.");
                    } else {
                        for m in &items {
                            println!(
                                "{:<20} {:?} ref={} path={}",
                                m.name,
                                m.kind,
                                m.pinned_ref.as_deref().unwrap_or("-"),
                                m.local_path.display()
                            );
                        }
                    }
                    Ok(0)
                }
                MarketplaceCommand::Add {
                    source,
                    alias,
                    pinned_ref,
                    json: json_out,
                } => {
                    let added = add_marketplace(
                        &config_dir,
                        &source,
                        alias.as_deref(),
                        pinned_ref.as_deref(),
                    )?;
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&added).map_err(|e| e.to_string())?
                        );
                    } else {
                        println!(
                            "Added marketplace '{}' ({})",
                            added.name,
                            added.local_path.display()
                        );
                    }
                    Ok(0)
                }
                MarketplaceCommand::Update {
                    name,
                    json: json_out,
                } => {
                    let updated = update_marketplaces(&config_dir, name.as_deref())?;
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&updated).map_err(|e| e.to_string())?
                        );
                    } else {
                        println!("Updated {} marketplace(s).", updated.len());
                    }
                    Ok(0)
                }
                MarketplaceCommand::Remove {
                    name,
                    json: json_out,
                } => {
                    remove_marketplace(&config_dir, &name)?;
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({ "removed": name }))
                                .map_err(|e| e.to_string())?
                        );
                    } else {
                        println!("Removed marketplace '{name}'.");
                    }
                    Ok(0)
                }
            },
            PluginCommand::List {
                available,
                installed,
                marketplace,
                kind,
                category,
                platform,
                arch,
                tag,
                json: json_out,
            } => {
                if installed && !available {
                    let items = list_installed_plugins(&config_dir)?;
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&items).map_err(|e| e.to_string())?
                        );
                    } else if items.is_empty() {
                        println!("No plugins installed.");
                    } else {
                        for p in &items {
                            println!(
                                "{:<28} {:<8} {:<9} {:<14} {}",
                                p.name,
                                p.kind.as_str(),
                                if p.enabled { "enabled" } else { "disabled" },
                                p.target,
                                p.version
                            );
                        }
                    }
                    return Ok(0);
                }
                let items = list_available_plugins(
                    &config_dir,
                    marketplace.as_deref(),
                    kind,
                    category.as_deref(),
                    platform,
                    arch,
                    tag.as_deref(),
                )?;
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&items).map_err(|e| e.to_string())?
                    );
                } else if items.is_empty() {
                    println!("No matching plugins found.");
                } else {
                    for p in &items {
                        let state = if p.installed {
                            if p.enabled { "installed" } else { "disabled" }
                        } else {
                            "available"
                        };
                        println!(
                            "{:<28} {:<8} {:<10} tags=[{}] {}",
                            p.name,
                            p.kind,
                            state,
                            p.targets.canonical_target_tags().join(","),
                            p.marketplace
                        );
                    }
                }
                Ok(0)
            }
            PluginCommand::Info {
                spec,
                platform,
                arch,
                json: json_out,
            } => {
                let target = PluginTarget {
                    os: platform.unwrap_or_else(HostPlatform::detect),
                    arch: arch.unwrap_or_else(|| PluginArch::detect().unwrap_or(PluginArch::Amd64)),
                };
                let (src_label, dir) = resolve_plugin_spec(&config_dir, &spec)?;
                let bundle = validate_plugin_dir_for_target(&dir, &dir, target)?;
                let doc = json!({
                    "source": src_label,
                    "name": bundle.manifest.name,
                    "version": bundle.manifest.version,
                    "description": bundle.manifest.description,
                    "kind": bundle.effective_kind.as_str(),
                    "target": target.target_id(),
                    "capabilities": bundle.capabilities,
                    "requires": bundle.manifest.requires,
                });
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "{} {} ({})",
                        bundle.manifest.name,
                        bundle.manifest.version,
                        bundle.effective_kind.as_str()
                    );
                    println!("  description: {}", bundle.manifest.description);
                    println!(
                        "  targets: {}",
                        bundle
                            .capabilities
                            .targets
                            .canonical_target_tags()
                            .join(", ")
                    );
                    println!("  tags: {}", bundle.capabilities.tags.join(", "));
                    if !bundle.capabilities.mcp_servers.is_empty() {
                        println!(
                            "  mcp_servers: {}",
                            bundle.capabilities.mcp_servers.join(", ")
                        );
                    }
                    if !bundle.capabilities.mcp_isolation.is_empty() {
                        let pairs: Vec<String> = bundle
                            .capabilities
                            .mcp_isolation
                            .iter()
                            .map(|(k, v)| format!("{k}={v}"))
                            .collect();
                        println!("  mcp_isolation: {}", pairs.join(", "));
                    }
                    if !bundle.capabilities.egress_hosts.is_empty() {
                        println!(
                            "  egress_hosts: {}",
                            bundle.capabilities.egress_hosts.join(", ")
                        );
                    }
                    if let Some(ref h) = bundle.capabilities.harness {
                        println!("  harness: {h}");
                    }
                }
                Ok(0)
            }
            PluginCommand::Validate {
                paths,
                json: json_out,
            } => {
                let mut results = Vec::new();
                let mut failures = Vec::new();
                for p in &paths {
                    match validate_plugin_dir(p) {
                        Ok(bundles) => {
                            let targets: Vec<String> =
                                bundles.iter().map(|b| b.target.target_id()).collect();
                            results.push(json!({
                                "path": p,
                                "valid": true,
                                "name": bundles[0].manifest.name,
                                "targets": targets,
                                "tags": bundles[0].capabilities.tags,
                            }));
                        }
                        Err(err) => {
                            failures.push(format!("{}: {err}", p.display()));
                            results.push(json!({
                                "path": p,
                                "valid": false,
                                "error": err,
                            }));
                        }
                    }
                }
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "examined": paths.len(),
                            "failures": failures.len(),
                            "results": results,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                } else {
                    for r in &results {
                        if r["valid"].as_bool().unwrap_or(false) {
                            println!(
                                "OK   {} ({} target(s))",
                                r["name"].as_str().unwrap_or("-"),
                                r["targets"].as_array().map(|a| a.len()).unwrap_or(0)
                            );
                        } else {
                            eprintln!(
                                "FAIL {}: {}",
                                r["path"].as_str().unwrap_or("-"),
                                r["error"].as_str().unwrap_or("invalid")
                            );
                        }
                    }
                }
                Ok(if failures.is_empty() { 0 } else { 1 })
            }
            PluginCommand::Build {
                sources,
                all,
                out_dir,
                targets,
                json: json_out,
            } => {
                let report = build_plugin_packages(&config_dir, &sources, all, &out_dir, &targets)?;
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "Built {} plugin archive(s) into {} (skipped_unsupported={})",
                        report.artifacts.len(),
                        out_dir.display(),
                        report.skipped_unsupported
                    );
                }
                Ok(0)
            }
            PluginCommand::Install {
                specs,
                bin_dir,
                platform,
                arch,
                force_platform,
                no_sync,
                json: json_out,
            } => {
                let target = PluginTarget {
                    os: platform.unwrap_or_else(HostPlatform::detect),
                    arch: arch.unwrap_or_else(|| PluginArch::detect().unwrap_or(PluginArch::Amd64)),
                };
                let eff_bin = default_plugin_bin_dir(bin_dir.as_deref());
                let installed = install_plugins(
                    &config_dir,
                    &specs,
                    target,
                    eff_bin.as_deref(),
                    force_platform,
                )?;
                let (reload, sync) = reload_and_sync_after_plugin_change(&config_dir, no_sync);
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "installed": installed,
                            "daemon_reload": reload,
                            "sync": sync,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "Installed {} plugin(s) for {} (daemon_reload: {reload})",
                        installed.len(),
                        target.target_id()
                    );
                }
                Ok(0)
            }
            PluginCommand::Uninstall {
                names,
                bin_dir,
                force,
                no_sync,
                json: json_out,
            } => {
                let eff_bin = default_plugin_bin_dir(bin_dir.as_deref());
                let removed = uninstall_plugins(&config_dir, &names, eff_bin.as_deref(), force)?;
                let (reload, sync) = reload_and_sync_after_plugin_change(&config_dir, no_sync);
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "removed": removed,
                            "daemon_reload": reload,
                            "sync": sync,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "Uninstalled {} plugin(s) (daemon_reload: {reload})",
                        removed.len()
                    );
                }
                Ok(0)
            }
            PluginCommand::Enable {
                name,
                bin_dir,
                platform,
                arch,
                no_sync,
                json: json_out,
            } => {
                let target = PluginTarget {
                    os: platform.unwrap_or_else(HostPlatform::detect),
                    arch: arch.unwrap_or_else(|| PluginArch::detect().unwrap_or(PluginArch::Amd64)),
                };
                let eff_bin = default_plugin_bin_dir(bin_dir.as_deref());
                let rec = set_plugin_enabled(&config_dir, &name, true, target, eff_bin.as_deref())?;
                let (reload, sync) = reload_and_sync_after_plugin_change(&config_dir, no_sync);
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "plugin": rec,
                            "daemon_reload": reload,
                            "sync": sync,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                } else {
                    println!("Enabled plugin '{name}' (daemon_reload: {reload})");
                }
                Ok(0)
            }
            PluginCommand::Disable {
                name,
                bin_dir,
                no_sync,
                json: json_out,
            } => {
                let target = PluginTarget::detect();
                let eff_bin = default_plugin_bin_dir(bin_dir.as_deref());
                let rec =
                    set_plugin_enabled(&config_dir, &name, false, target, eff_bin.as_deref())?;
                let (reload, sync) = reload_and_sync_after_plugin_change(&config_dir, no_sync);
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "plugin": rec,
                            "daemon_reload": reload,
                            "sync": sync,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                } else {
                    println!("Disabled plugin '{name}' (daemon_reload: {reload})");
                }
                Ok(0)
            }
        }
    }

    /// Probes `penguin-ai-sandbox` over its UDS and exits 0 only on `Pong`.
    ///
    /// Intended for service supervision and pre-commit smoke checks.
    fn cmd_healthcheck() -> Result<i32, String> {
        let sock = default_ai_sandbox_socket_path();
        match send_ai_sandbox_request(&sock, &AiSandboxRequest::Ping) {
            Ok(AiSandboxResponse::Pong {
                version,
                pid,
                active_sandboxes,
                managed,
                ..
            }) => {
                println!(
                    "healthy: pid={pid} version={version} managed={managed} active={active_sandboxes} socket={}",
                    sock.display()
                );
                Ok(0)
            }
            Ok(other) => Err(format!("unexpected healthcheck response: {other:?}")),
            Err(err) => Err(format!("healthcheck failed ({}): {err}", sock.display())),
        }
    }

    /// Loads and validates a layered `tools.yaml` manifest, failing loudly on any schema errors.
    ///
    /// Shared by `gshell tools` and `gshell rootfs` subcommands.
    fn load_valid_tools_manifest(
        path: &Path,
        overlays: &[PathBuf],
    ) -> Result<ToolsManifest, String> {
        let tm = ToolsManifest::load_with_overlays(path, overlays)
            .map_err(|e| format!("failed to parse {}: {e}", path.display()))?;
        if let Err(errs) = tm.validate() {
            return Err(format!(
                "invalid tools manifest {}: {}",
                path.display(),
                errs.join("; ")
            ));
        }
        Ok(tm)
    }

    /// Collects host directories searched when staging ELF overlays into the rootfs.
    ///
    /// Includes the directory of the running `gshell` binary, all `PATH` entries,
    /// and common user-local tool directories (`~/.local/bin`, `~/.opencode/bin`,
    /// `~/.gemini/bin`, `~/.cargo/bin`), deduplicated while preserving order.
    fn host_search_dirs() -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        let mut push_unique = |dir: PathBuf| {
            if !dirs.contains(&dir) {
                dirs.push(dir);
            }
        };
        if let Ok(exe) = env::current_exe()
            && let Some(parent) = exe.parent()
        {
            push_unique(parent.to_path_buf());
        }
        if let Some(path_env) = env::var_os("PATH") {
            for p in env::split_paths(&path_env) {
                push_unique(p);
            }
        }
        if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
            let home_dir = PathBuf::from(home);
            for rel in [".local/bin", ".opencode/bin", ".gemini/bin", ".cargo/bin"] {
                push_unique(home_dir.join(rel));
            }
        }
        dirs
    }

    /// Returns explicitly selected agents, or all valid agents declared in `tm.agents`.
    fn select_manifest_agents(tm: &ToolsManifest, requested: &[AgentKind]) -> Vec<AgentKind> {
        if !requested.is_empty() {
            return requested.to_vec();
        }
        let mut out = Vec::new();
        for key in tm.agents.keys() {
            if let Ok(kind) = AgentKind::parse(key)
                && !out.contains(&kind)
            {
                out.push(kind);
            }
        }
        out
    }

    /// Generates a nanosecond-resolution nonce for unique staging and backup paths.
    fn unique_nonce() -> u128 {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed) as u128;
        ts.wrapping_add(seq)
    }

    /// Renders the in-sandbox runner script that provisions and persists `/` to `/run/gshell-rootfs-out`.
    ///
    /// Omits `--one-file-system` because gVisor `overlay2` reports distinct `st_dev`
    /// values across lower and upper layers.
    fn render_persist_runner_script() -> &'static str {
        "#!/bin/bash\n\
set -euo pipefail\n\
/bin/bash -euo pipefail /run/gshell-provision.sh\n\
printf '[gshell] Persisting provisioned rootfs...\\n'\n\
tar --warning=no-file-ignored \\\n\
  --exclude='./dev' \\\n\
  --exclude='./proc' \\\n\
  --exclude='./sys' \\\n\
  --exclude='./run' \\\n\
  --exclude='./tmp' \\\n\
  --exclude='./var/tmp' \\\n\
  --exclude='./etc/resolv.conf' \\\n\
  --exclude='./var/cache/apt/archives/*.deb' \\\n\
  -cf - -C / . \\\n\
  | tar --no-same-owner -xp --delay-directory-restore -f - -C /run/gshell-rootfs-out\n\
mkdir -p \\\n\
  /run/gshell-rootfs-out/dev \\\n\
  /run/gshell-rootfs-out/proc \\\n\
  /run/gshell-rootfs-out/sys \\\n\
  /run/gshell-rootfs-out/run \\\n\
  /run/gshell-rootfs-out/run/gshell \\\n\
  /run/gshell-rootfs-out/tmp \\\n\
  /run/gshell-rootfs-out/var/tmp \\\n\
  /run/gshell-rootfs-out/opt/gshell-agent \\\n\
  /run/gshell-rootfs-out/workspace \\\n\
  /run/gshell-rootfs-out/sandbox \\\n\
  /run/gshell-rootfs-out/mnt \\\n\
  /run/gshell-rootfs-out/etc\n\
chmod 1777 /run/gshell-rootfs-out/tmp /run/gshell-rootfs-out/var/tmp\n\
: > /run/gshell-rootfs-out/etc/resolv.conf\n"
    }

    /// Recursively adds owner `rwx` bits to directories under `dir` without following symlinks.
    fn ensure_dirs_writable(dir: &Path) -> std::io::Result<()> {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let meta = match fs::symlink_metadata(dir) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        if !meta.file_type().is_dir() {
            return Ok(());
        }
        let mode = meta.permissions().mode();
        if mode & 0o700 != 0o700 {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode | 0o700));
        }
        for entry_res in fs::read_dir(dir)? {
            let entry = entry_res?;
            let path = entry.path();
            let entry_meta = fs::symlink_metadata(&path)?;
            if entry_meta.file_type().is_dir() {
                ensure_dirs_writable(&path)?;
            }
        }
        Ok(())
    }

    /// Removes a directory tree after making read-only subdirectories owner-writable.
    fn remove_dir_all_writable(dir: &Path) -> std::io::Result<()> {
        ensure_dirs_writable(dir)?;
        match std::fs::remove_dir_all(dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Atomically replaces `target` with `replacement` using a sibling backup rename.
    ///
    /// Rolls `backup -> target` back if moving `replacement` into place fails, and
    /// cleans up the previous tree best-effort (including read-only `0555` subdirs).
    fn swap_directory_atomic(target: &Path, replacement: &Path) -> Result<(), String> {
        use std::fs;

        if target.symlink_metadata().is_err() {
            return fs::rename(replacement, target).map_err(|e| {
                format!(
                    "failed to move {} -> {}: {e}",
                    replacement.display(),
                    target.display()
                )
            });
        }
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let backup = parent.join(format!(
            ".gshell-swap-old-{}-{}",
            process::id(),
            unique_nonce()
        ));
        fs::rename(target, &backup).map_err(|e| {
            format!(
                "failed to move previous directory {} -> {}: {e}",
                target.display(),
                backup.display()
            )
        })?;
        if let Err(err) = fs::rename(replacement, target) {
            let _ = fs::rename(&backup, target);
            return Err(format!(
                "failed to move replacement {} -> {} (rolled back previous directory): {err}",
                replacement.display(),
                target.display()
            ));
        }
        let _ = remove_dir_all_writable(&backup);
        Ok(())
    }

    /// Stages one agent into a temporary directory and atomically swaps it into `agents_dir/<agent>`.
    ///
    /// Removes the temporary directory on any error so failed builds never leave empty agent folders.
    fn stage_agent_atomic(
        tm: &ToolsManifest,
        agent: &AgentKind,
        rootfs: &Path,
        agents_dir: &Path,
        norm_arch: &str,
        search_dirs: Option<&[PathBuf]>,
    ) -> Result<usize, String> {
        use std::fs;

        fs::create_dir_all(agents_dir)
            .map_err(|e| format!("failed to create agents dir {}: {e}", agents_dir.display()))?;
        let tmp_stage = agents_dir.join(format!(
            ".staging-{}-{}-{}",
            agent.as_str(),
            process::id(),
            unique_nonce()
        ));
        fs::create_dir_all(&tmp_stage).map_err(|e| {
            format!(
                "failed to create temporary agent stage dir {}: {e}",
                tmp_stage.display()
            )
        })?;

        let stage_res = (|| -> Result<usize, String> {
            let ov_count = if let Some(dirs) = search_dirs {
                stage_agent_host_overlays(tm, agent, &tmp_stage, norm_arch, dirs)?.len()
            } else {
                0
            };
            if let Some(a_script) = tm.render_agent_provision_script(agent, norm_arch)? {
                run_provision_script_with_binds(
                    rootfs,
                    &a_script,
                    &[(tmp_stage.clone(), GUEST_AGENT_MOUNT_DIR.to_string(), false)],
                    false,
                )?;
            }
            swap_directory_atomic(&agents_dir.join(agent.as_str()), &tmp_stage)?;
            Ok(ov_count)
        })();

        if stage_res.is_err() {
            let _ = remove_dir_all_writable(&tmp_stage);
        }
        stage_res
    }

    /// Executes a rendered provisioning shell script inside `rootfs` and persists changes atomically.
    fn run_provision_script(rootfs: &Path, script: &str) -> Result<(), String> {
        run_provision_script_with_binds(rootfs, script, &[], true)
    }

    /// Builds `runsc` arguments for rootless rootfs provisioning (`--rootless`, `--directfs=false`).
    #[cfg(any(target_os = "linux", test))]
    fn provision_runsc_args(
        state_dir: &Path,
        provision_dir: &Path,
        container_id: &str,
    ) -> Vec<String> {
        vec![
            "--rootless".to_string(),
            "--platform=systrap".to_string(),
            "--network=host".to_string(),
            "--overlay2=root:self".to_string(),
            "--ignore-cgroups".to_string(),
            "--directfs=false".to_string(),
            "--root".to_string(),
            state_dir.to_string_lossy().into_owned(),
            "run".to_string(),
            "--bundle".to_string(),
            provision_dir.to_string_lossy().into_owned(),
            container_id.to_string(),
        ]
    }

    /// Executes a rendered provisioning shell script inside `rootfs` with extra bind mounts.
    ///
    /// Builds an ephemeral OCI bundle with `--network=host` and explicit
    /// `--overlay2=root:self`, binds `/run` tmpfs, `/etc/resolv.conf`,
    /// `APT::Sandbox::User "root"`, and any `extra_binds`. When `persist_rootfs` is
    /// `true`, streams `/` out to a sibling staging directory and atomically swaps
    /// it into `rootfs` on success.
    #[cfg(target_os = "linux")]
    fn run_provision_script_with_binds(
        rootfs: &Path,
        script: &str,
        extra_binds: &[(PathBuf, String, bool)],
        persist_rootfs: bool,
    ) -> Result<(), String> {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Command, Stdio};

        if !rootfs.is_dir() {
            return Err(format!(
                "rootfs directory does not exist: {}",
                rootfs.display()
            ));
        }
        let canonical_rootfs = fs::canonicalize(rootfs)
            .map_err(|e| format!("failed to canonicalize rootfs {}: {e}", rootfs.display()))?;

        let companion_runsc = find_companion_binary("runsc");
        let runsc_bin = if companion_runsc.is_file() {
            companion_runsc
        } else {
            find_executable_on_path("runsc").ok_or_else(|| {
            "required runtime `runsc` not found beside gshell or on PATH; run scripts/setup-gshell.sh"
                .to_string()
        })?
        };

        let nonce = unique_nonce();
        let pid = process::id();
        let provision_dir = env::temp_dir().join(format!("gshell-provision-{pid}-{nonce}"));
        let state_dir = provision_dir.join("state");
        fs::create_dir_all(&state_dir)
            .map_err(|e| format!("failed to create {}: {e}", state_dir.display()))?;
        let _ = fs::set_permissions(&provision_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700));

        let rootfs_next_opt = if persist_rootfs {
            let parent = canonical_rootfs.parent().ok_or_else(|| {
                format!(
                    "rootfs {} has no parent directory",
                    canonical_rootfs.display()
                )
            })?;
            let next = parent.join(format!(".gshell-rootfs-next-{pid}-{nonce}"));
            fs::create_dir_all(&next)
                .map_err(|e| format!("failed to create {}: {e}", next.display()))?;
            let _ = fs::set_permissions(&next, fs::Permissions::from_mode(0o755));
            Some(next)
        } else {
            None
        };

        let res = (|| -> Result<(), String> {
            let script_path = provision_dir.join("provision.sh");
            fs::write(&script_path, script.as_bytes())
                .map_err(|e| format!("failed to write {}: {e}", script_path.display()))?;
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("failed to chmod {}: {e}", script_path.display()))?;

            let apt_conf_path = provision_dir.join("apt.conf");
            fs::write(&apt_conf_path, b"APT::Sandbox::User \"root\";\n")
                .map_err(|e| format!("failed to write {}: {e}", apt_conf_path.display()))?;
            fs::set_permissions(&apt_conf_path, fs::Permissions::from_mode(0o644))
                .map_err(|e| format!("failed to chmod {}: {e}", apt_conf_path.display()))?;

            let mut mounts = vec![
                json!({ "destination": "/proc", "type": "proc", "source": "proc" }),
                json!({
                    "destination": "/dev",
                    "type": "tmpfs",
                    "source": "tmpfs",
                    "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]
                }),
                json!({
                    "destination": "/dev/pts",
                    "type": "devpts",
                    "source": "devpts",
                    "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"]
                }),
                json!({
                    "destination": "/tmp",
                    "type": "tmpfs",
                    "source": "tmpfs",
                    "options": ["nosuid", "nodev", "mode=1777"]
                }),
                json!({
                    "destination": "/run",
                    "type": "tmpfs",
                    "source": "tmpfs",
                    "options": ["nosuid", "nodev", "mode=755"]
                }),
                json!({
                    "destination": "/run/gshell-provision.sh",
                    "type": "bind",
                    "source": script_path.to_string_lossy(),
                    "options": ["rbind", "ro"]
                }),
                json!({
                    "destination": "/run/gshell-apt.conf",
                    "type": "bind",
                    "source": apt_conf_path.to_string_lossy(),
                    "options": ["rbind", "ro"]
                }),
            ];

            let resolv_copy = provision_dir.join("resolv.conf");
            if let Ok(resolv_bytes) = fs::read("/etc/resolv.conf") {
                fs::write(&resolv_copy, resolv_bytes)
                    .map_err(|e| format!("failed to write {}: {e}", resolv_copy.display()))?;
                let _ = fs::set_permissions(&resolv_copy, fs::Permissions::from_mode(0o644));
                mounts.push(json!({
                    "destination": "/etc/resolv.conf",
                    "type": "bind",
                    "source": resolv_copy.to_string_lossy(),
                    "options": ["rbind", "ro"]
                }));
            }

            let entry_script = if let Some(ref rootfs_next) = rootfs_next_opt {
                let runner_path = provision_dir.join("provision-runner.sh");
                fs::write(&runner_path, render_persist_runner_script().as_bytes())
                    .map_err(|e| format!("failed to write {}: {e}", runner_path.display()))?;
                fs::set_permissions(&runner_path, fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("failed to chmod {}: {e}", runner_path.display()))?;
                mounts.push(json!({
                    "destination": "/run/gshell-provision-runner.sh",
                    "type": "bind",
                    "source": runner_path.to_string_lossy(),
                    "options": ["rbind", "ro"]
                }));
                mounts.push(json!({
                    "destination": "/run/gshell-rootfs-out",
                    "type": "bind",
                    "source": rootfs_next.to_string_lossy(),
                    "options": ["rbind", "rw"]
                }));
                "/run/gshell-provision-runner.sh"
            } else {
                "/run/gshell-provision.sh"
            };

            for (host_path, guest_path, read_only) in extra_binds {
                let mode = if *read_only { "ro" } else { "rw" };
                mounts.push(json!({
                    "destination": guest_path,
                    "type": "bind",
                    "source": host_path.to_string_lossy(),
                    "options": ["rbind", mode]
                }));
            }

            let mut env_vars = vec![
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
                "HOME=/root".to_string(),
                "DEBIAN_FRONTEND=noninteractive".to_string(),
                "APT_CONFIG=/run/gshell-apt.conf".to_string(),
            ];
            for key in [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "NO_PROXY",
                "http_proxy",
                "https_proxy",
                "no_proxy",
            ] {
                if let Ok(val) = env::var(key) {
                    env_vars.push(format!("{key}={val}"));
                }
            }

            let caps = vec![
                "CAP_CHOWN",
                "CAP_DAC_OVERRIDE",
                "CAP_FOWNER",
                "CAP_FSETID",
                "CAP_KILL",
                "CAP_SETGID",
                "CAP_SETUID",
                "CAP_NET_BIND_SERVICE",
            ];
            let empty_caps: Vec<&str> = Vec::new();
            let oci_cfg = json!({
                "ociVersion": "1.0.2",
                "root": {
                    "path": canonical_rootfs.to_string_lossy(),
                    "readonly": false
                },
                "hostname": "gshell-provision",
                "mounts": mounts,
                "process": {
                    "terminal": false,
                    "user": { "uid": 0, "gid": 0 },
                    "args": ["/bin/bash", "-euo", "pipefail", entry_script],
                    "env": env_vars,
                    "cwd": "/",
                    "noNewPrivileges": false,
                    "capabilities": {
                        "bounding": caps,
                        "effective": caps,
                        "inheritable": caps,
                        "permitted": caps,
                        "ambient": empty_caps
                    }
                },
                "linux": {
                    "namespaces": [
                        { "type": "pid" },
                        { "type": "ipc" },
                        { "type": "uts" },
                        { "type": "mount" }
                    ]
                }
            });

            let config_path = provision_dir.join("config.json");
            let cfg_text = serde_json::to_string_pretty(&oci_cfg)
                .map_err(|e| format!("failed to serialize provisioning OCI config: {e}"))?;
            fs::write(&config_path, cfg_text.as_bytes())
                .map_err(|e| format!("failed to write {}: {e}", config_path.display()))?;

            let container_id = format!("gshell-provision-{pid}");
            userns::probe_rootless_userns()?;
            let mut cmd = Command::new(&runsc_bin);
            cmd.args(provision_runsc_args(
                &state_dir,
                &provision_dir,
                &container_id,
            ));
            cmd.stdin(Stdio::null());
            #[allow(unsafe_code)] // Query caller euid/egid for rootless userns pre_exec setup.
            let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
            if uid != 0 {
                use std::os::unix::process::CommandExt;
                #[allow(unsafe_code)] // Async-signal-safe rootless userns pre_exec setup.
                unsafe {
                    cmd.pre_exec(move || userns::enter_rootless_userns_pre_exec(uid, gid));
                }
            }

            let status = cmd
                .status()
                .map_err(|e| format!("failed to spawn runsc for rootfs provisioning: {e}"))?;
            if !status.success() {
                return Err(format!("provisioning script exited with status {status}"));
            }

            if let Some(ref rootfs_next) = rootfs_next_opt {
                if !rootfs_next.join("usr").is_dir() || !rootfs_next.join("etc").is_dir() {
                    return Err(format!(
                        "persisted rootfs {} is incomplete (missing usr/ or etc/)",
                        rootfs_next.display()
                    ));
                }
                swap_directory_atomic(&canonical_rootfs, rootfs_next)?;
            }
            Ok(())
        })();

        let _ = fs::remove_dir_all(&provision_dir);
        if res.is_err()
            && let Some(ref rootfs_next) = rootfs_next_opt
        {
            let _ = remove_dir_all_writable(rootfs_next);
        }
        res
    }

    /// Rejects Linux rootfs provisioning on non-Linux hosts without running host commands.
    ///
    /// Prevents guest `apt-get`/install scripts from executing against a macOS host.
    #[cfg(not(target_os = "linux"))]
    fn run_provision_script_with_binds(
        _rootfs: &Path,
        _script: &str,
        _extra_binds: &[(PathBuf, String, bool)],
        _persist_rootfs: bool,
    ) -> Result<(), String> {
        Err("guest Linux rootfs provisioning requires a Linux host with runsc".to_string())
    }

    /// Formats a boolean availability check as `"ok"` or `"missing"`.
    ///
    /// Used by `gshell doctor` human-readable diagnostics.
    fn yes_no(val: bool) -> &'static str {
        if val { "ok" } else { "missing" }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::cli::{RunOptions, expand_tilde_path, parse_agent_dot_spec, parse_mount_spec};
        use penguin_sandbox_core::compiler::HostBindMount;
        use penguin_sandbox_core::policy::PolicyMount;
        use std::fs;

        #[test]
        fn test_cli_parse_run_and_mounts() {
            let cmd = parse_cli(
                [
                    "run",
                    "--policy",
                    "/tmp/p.yaml",
                    "--workdir",
                    "/tmp/repo",
                    "--agent-dot",
                    "/tmp/dot:/workspace/.dot",
                    "--mount",
                    "/tmp/ro:/data:ro",
                    "--standalone",
                    "--dry-run",
                    "--",
                    "claude",
                    "--help",
                ]
                .into_iter()
                .map(String::from),
            )
            .expect("parse run");

            match cmd {
                CliCommand::Run(opts) => {
                    assert_eq!(opts.policy_path, PathBuf::from("/tmp/p.yaml"));
                    assert_eq!(opts.workdir, PathBuf::from("/tmp/repo"));
                    assert_eq!(
                        opts.agent_dot,
                        Some((PathBuf::from("/tmp/dot"), "/workspace/.dot".to_string()))
                    );
                    assert_eq!(opts.mounts.len(), 1);
                    assert!(opts.mounts[0].read_only);
                    assert!(opts.standalone);
                    assert!(opts.dry_run);
                    assert_eq!(opts.command, vec!["claude", "--help"]);
                }
                other => panic!("unexpected command: {other:?}"),
            }
        }

        #[test]
        fn test_parse_mount_and_agent_dot_validation() {
            let m = parse_mount_spec("/host/a:/guest/a").expect("default rw");
            assert!(!m.read_only);
            assert!(parse_mount_spec("/host/a:/guest/a:bad").is_err());
            assert!(parse_agent_dot_spec("no_colon").is_err());
            assert!(parse_agent_dot_spec("../bad").is_err());
            assert!(parse_agent_dot_spec(".").is_err());
            assert!(parse_agent_dot_spec("..").is_err());
            let (host, guest) = parse_agent_dot_spec(".claude").expect("dot shorthand");
            assert!(host.ends_with(".claude"));
            assert_eq!(guest, "/root/.claude");

            let expanded = expand_tilde_path("~/proj").expect("expand tilde");
            assert!(expanded.ends_with("proj"));
            assert_eq!(
                expand_tilde_path("/abs/path").expect("abs"),
                PathBuf::from("/abs/path")
            );

            assert!(parse_mount_spec("/host/a:/:ro").is_err());
            assert!(parse_mount_spec("/host/a:relative/guest:ro").is_err());
            assert!(parse_mount_spec("/host/a:/guest/../escape:rw").is_err());
            let tilde_m = parse_mount_spec("~/.agents:/sandbox/.agents:ro").expect("tilde mount");
            assert!(tilde_m.host_path.ends_with(".agents"));
            assert!(tilde_m.read_only);
            assert!(parse_agent_dot_spec("~/.claude:/").is_err());
            assert!(parse_agent_dot_spec("~/.claude:rel").is_err());

            assert!(
                parse_cli(
                    [
                        "run",
                        "--mount",
                        "/tmp/a:/mnt/dup:ro",
                        "--mount",
                        "/tmp/b:/mnt/dup:rw",
                        "--",
                        "/bin/true",
                    ]
                    .into_iter()
                    .map(String::from),
                )
                .expect_err("duplicate mount must fail")
                .contains("duplicate")
            );
        }

        #[test]
        fn test_resolve_sandbox_mounts_precedence_optional_and_git_hooks() {
            let base = env::temp_dir().join(format!("gshell-resolve-mounts-{}", process::id()));
            let _ = fs::remove_dir_all(&base);
            let workdir = base.join("repo");
            let common_git = base.join("main-repo/.git");
            let wt_gitdir = common_git.join("worktrees/feat");
            let ro_dir = base.join("docs-ro");
            let cli_override = base.join("docs-rw");
            let missing_req = base.join("missing-required");
            let missing_opt = base.join("missing-optional");
            let dot_dir = base.join("new-dot");

            fs::create_dir_all(&workdir).expect("mkdir workdir");
            fs::create_dir_all(&wt_gitdir).expect("mkdir wt gitdir");
            fs::create_dir_all(common_git.join("hooks")).expect("mkdir common hooks");
            fs::create_dir_all(&ro_dir).expect("mkdir ro");
            fs::create_dir_all(&cli_override).expect("mkdir override");
            fs::write(
                workdir.join(".git"),
                format!("gitdir: {}\n", wt_gitdir.display()),
            )
            .expect("write .git file");
            fs::write(wt_gitdir.join("commondir"), "../..\n").expect("write commondir");

            let mut policy = PolicyManifest::default();
            policy.filesystem_policy.mounts = vec![
                PolicyMount {
                    host: ro_dir.to_string_lossy().into_owned(),
                    guest: "/mnt/shared".to_string(),
                    read_only: true,
                    optional: false,
                },
                PolicyMount {
                    host: missing_opt.to_string_lossy().into_owned(),
                    guest: "/mnt/opt".to_string(),
                    read_only: true,
                    optional: true,
                },
            ];
            let opts = RunOptions {
                policy_path: PathBuf::from("/tmp/p.yaml"),
                policy_overlays: Vec::new(),
                no_overlays: false,
                workdir: workdir.clone(),
                mirror_workdir: false,
                git_parent_repo: None,
                agent: None,
                agents_dir: base.join("agents"),
                agent_dot: Some((dot_dir.clone(), "/root/.claude".to_string())),
                mounts: vec![HostBindMount {
                    host_path: cli_override.clone(),
                    guest_path: "/mnt/shared".to_string(),
                    read_only: false,
                }],
                name: None,
                rootfs: base.join("rootfs"),
                rootfs_explicit: false,
                rootfs_mode: None,
                persist: None,
                orca_bot: false,
                standalone: false,
                dry_run: false,
                debug: false,
                extra_env: std::collections::BTreeMap::new(),
                command: vec!["/bin/true".to_string()],
            };

            let resolved =
                runner::resolve_sandbox_mounts(&policy, &opts, &workdir).expect("resolve");
            assert_eq!(resolved.workdir_guest, "/workspace");
            assert!(
                resolved
                    .host_binds
                    .iter()
                    .any(|b| b.guest_path == "/workspace/.git-common/hooks" && b.read_only)
            );
            assert!(
                !resolved
                    .extra_deny_paths
                    .contains(&"/workspace/.git-common/hooks".to_string())
            );
            assert!(dot_dir.is_dir(), "missing agent-dot dir must be created");
            assert_eq!(
                resolved
                    .extra_env
                    .get("GSHELL_SANDBOX_DOT")
                    .map(String::as_str),
                Some("/root/.claude")
            );
            let shared = resolved
                .host_binds
                .iter()
                .find(|b| b.guest_path == "/mnt/shared")
                .expect("shared mount");
            assert!(!shared.read_only, "CLI --mount must override policy mount");
            assert_eq!(
                shared.host_path,
                fs::canonicalize(&cli_override).unwrap_or(cli_override)
            );
            assert!(
                resolved
                    .host_binds
                    .iter()
                    .all(|b| b.guest_path != "/mnt/opt")
            );

            // Standard .git directory (non-worktree) mounts /workspace/.git/hooks read-only.
            let std_repo = base.join("std-repo");
            fs::create_dir_all(std_repo.join(".git/hooks")).expect("mkdir std .git");
            let std_res =
                runner::resolve_sandbox_mounts(&PolicyManifest::default(), &opts, &std_repo)
                    .expect("resolve std repo");
            assert!(
                std_res
                    .host_binds
                    .iter()
                    .any(|b| b.guest_path == "/workspace/.git/hooks" && b.read_only)
            );
            assert!(
                !std_res
                    .extra_deny_paths
                    .contains(&"/workspace/.git/hooks".to_string())
            );

            // include_workdir: false drops /workspace and falls back to /sandbox cwd.
            let mut no_wd_policy = PolicyManifest::default();
            no_wd_policy.filesystem_policy.include_workdir = false;
            let no_wd_res = runner::resolve_sandbox_mounts(&no_wd_policy, &opts, &std_repo)
                .expect("resolve no wd");
            assert_eq!(no_wd_res.workdir_guest, "/sandbox");
            assert!(
                no_wd_res
                    .host_binds
                    .iter()
                    .all(|b| b.guest_path != "/workspace")
            );

            // Required missing policy mount fails loudly on non-dry-run.
            let mut req_policy = PolicyManifest::default();
            req_policy.filesystem_policy.mounts = vec![PolicyMount {
                host: missing_req.to_string_lossy().into_owned(),
                guest: "/mnt/req".to_string(),
                read_only: true,
                optional: false,
            }];
            assert!(
                runner::resolve_sandbox_mounts(&req_policy, &opts, &workdir)
                    .expect_err("missing required must fail")
                    .contains("does not exist")
            );

            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn test_parse_sandbox_register() {
            let cmd = parse_cli(
                [
                    "sandbox",
                    "register",
                    "--policy",
                    "/tmp/p.yaml",
                    "--workdir",
                    "/tmp/w",
                    "--name",
                    "smoke",
                    "--secret-file",
                    "/tmp/s.key",
                    "--json",
                ]
                .into_iter()
                .map(String::from),
            )
            .expect("parse sandbox register");
            match cmd {
                CliCommand::SandboxRegister {
                    policy_path,
                    policy_overlays,
                    no_overlays,
                    workdir,
                    name,
                    secret_file,
                    agent,
                    json,
                } => {
                    assert_eq!(policy_path, PathBuf::from("/tmp/p.yaml"));
                    assert!(policy_overlays.is_empty());
                    assert!(!no_overlays);
                    assert_eq!(workdir, PathBuf::from("/tmp/w"));
                    assert_eq!(name.as_deref(), Some("smoke"));
                    assert_eq!(secret_file, PathBuf::from("/tmp/s.key"));
                    assert_eq!(agent, None);
                    assert!(json);
                }
                other => panic!("unexpected command: {other:?}"),
            }
            assert!(
                parse_cli(
                    ["sandbox", "register", "--policy", "/tmp/p.yaml"]
                        .into_iter()
                        .map(String::from)
                )
                .is_err()
            );
        }

        #[test]
        fn test_parse_agent_flag_and_resolve_agent_mounts() {
            let cmd = parse_cli(["run", "--agent", "claude"].into_iter().map(String::from))
                .expect("parse run --agent claude");
            match cmd {
                CliCommand::Run(opts) => {
                    assert_eq!(opts.agent, Some(AgentKind::Claude));
                    assert_eq!(opts.command, vec!["claude"]);
                }
                other => panic!("unexpected command: {other:?}"),
            }

            let alias = parse_cli(
                ["run", "--agent", "antigravity", "--", "agy", "--help"]
                    .into_iter()
                    .map(String::from),
            )
            .expect("parse alias");
            match alias {
                CliCommand::Run(opts) => {
                    assert_eq!(opts.agent, Some(AgentKind::Agy));
                    assert_eq!(opts.command, vec!["agy", "--help"]);
                }
                other => panic!("unexpected command: {other:?}"),
            }

            let base = env::temp_dir().join(format!("gshell-agent-mounts-{}", process::id()));
            let _ = fs::remove_dir_all(&base);
            let workdir = base.join("repo");
            let agents_dir = base.join("agents");
            let claude_stage = agents_dir.join("claude");
            let rootfs = base.join("rootfs");
            fs::create_dir_all(&workdir).expect("mkdir workdir");
            fs::create_dir_all(&claude_stage).expect("mkdir stage");
            fs::create_dir_all(&rootfs).expect("mkdir rootfs");

            let opts = RunOptions {
                policy_path: PathBuf::from("/tmp/p.yaml"),
                policy_overlays: Vec::new(),
                no_overlays: false,
                workdir: workdir.clone(),
                mirror_workdir: false,
                git_parent_repo: None,
                agent: Some(AgentKind::Claude),
                agents_dir: agents_dir.clone(),
                agent_dot: None,
                mounts: Vec::new(),
                name: None,
                rootfs: rootfs.clone(),
                rootfs_explicit: false,
                rootfs_mode: Some("image".to_string()),
                persist: None,
                orca_bot: false,
                standalone: false,
                dry_run: true,
                debug: false,
                extra_env: std::collections::BTreeMap::new(),
                command: vec!["claude".to_string()],
            };
            let resolved =
                runner::resolve_sandbox_mounts(&PolicyManifest::default(), &opts, &workdir)
                    .expect("resolve agent mounts");
            let agent_mount = resolved
                .host_binds
                .iter()
                .find(|b| b.guest_path == GUEST_AGENT_MOUNT_DIR)
                .expect("staged agent mount");
            assert!(agent_mount.read_only);
            assert_eq!(
                agent_mount.host_path,
                fs::canonicalize(&claude_stage).unwrap_or(claude_stage)
            );
            assert_eq!(
                resolved
                    .extra_env
                    .get("GSHELL_SANDBOX_DOT")
                    .map(String::as_str),
                Some("/root/.claude")
            );
            assert!(
                resolved
                    .extra_deny_paths
                    .contains(&"/usr/local/bin/codex".to_string())
            );
            assert!(
                resolved
                    .extra_deny_paths
                    .contains(&"/usr/local/bin/agy".to_string())
            );
            assert!(
                resolved
                    .extra_deny_paths
                    .contains(&"/usr/local/bin/opencode".to_string())
            );

            // Missing unstaged agent (and not bundled in rootfs) fails loudly.
            let mut missing_opts = opts;
            missing_opts.dry_run = false;
            missing_opts.agent = Some(AgentKind::Codex);
            let missing_err =
                runner::resolve_sandbox_mounts(&PolicyManifest::default(), &missing_opts, &workdir)
                    .expect_err("missing agent must fail");
            assert!(
                missing_err.contains("not installed in rootfs")
                    && missing_err.contains("or staged"),
                "unexpected missing-agent error: {missing_err}"
            );

            // Empty agent directory must still be treated as not staged.
            let empty_codex = agents_dir.join("codex");
            fs::create_dir_all(&empty_codex).expect("mkdir empty codex");
            let empty_err =
                runner::resolve_sandbox_mounts(&PolicyManifest::default(), &missing_opts, &workdir)
                    .expect_err("empty agent stage dir must fail");
            assert!(
                empty_err.contains("not installed in rootfs") && empty_err.contains("or staged"),
                "unexpected empty-stage error: {empty_err}"
            );

            // Once bin/codex exists, resolve_sandbox_mounts succeeds.
            fs::create_dir_all(empty_codex.join("bin")).expect("mkdir codex bin");
            fs::write(empty_codex.join("bin/codex"), b"elf").expect("write codex");
            let codex_resolved =
                runner::resolve_sandbox_mounts(&PolicyManifest::default(), &missing_opts, &workdir)
                    .expect("staged codex must resolve");
            assert!(
                codex_resolved
                    .host_binds
                    .iter()
                    .any(|b| b.guest_path == GUEST_AGENT_MOUNT_DIR)
            );

            // Singular bundled rootfs (e.g. symlink /usr/local/bin/claude with empty agents_dir)
            // resolves cleanly without /opt/gshell-agent while still masking unselected agents.
            let bundled_rootfs = base.join("bundled-rootfs");
            let empty_agents_dir = base.join("empty-agents");
            fs::create_dir_all(bundled_rootfs.join("usr/local/bin")).expect("mkdir bundled bin");
            fs::create_dir_all(&empty_agents_dir).expect("mkdir empty agents dir");
            std::os::unix::fs::symlink(
                "../lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe",
                bundled_rootfs.join("usr/local/bin/claude"),
            )
            .expect("write bundled claude symlink");
            let mut bundled_opts = missing_opts;
            bundled_opts.agent = Some(AgentKind::Claude);
            bundled_opts.rootfs = bundled_rootfs;
            bundled_opts.agents_dir = empty_agents_dir;
            let bundled_resolved =
                runner::resolve_sandbox_mounts(&PolicyManifest::default(), &bundled_opts, &workdir)
                    .expect("bundled claude must resolve");
            assert!(
                !bundled_resolved
                    .host_binds
                    .iter()
                    .any(|b| b.guest_path == GUEST_AGENT_MOUNT_DIR)
            );
            assert!(
                bundled_resolved
                    .extra_deny_paths
                    .contains(&"/usr/local/bin/codex".to_string())
            );
            assert!(
                bundled_resolved
                    .extra_deny_paths
                    .contains(&"/usr/local/bin/agy".to_string())
            );
            assert!(
                bundled_resolved
                    .extra_deny_paths
                    .contains(&"/usr/local/bin/opencode".to_string())
            );

            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn test_provision_runsc_args_rootless_no_directfs() {
            let args = provision_runsc_args(
                Path::new("/tmp/state"),
                Path::new("/tmp/bundle"),
                "gshell-provision-123",
            );
            assert!(args.contains(&"--rootless".to_string()));
            assert!(args.contains(&"--directfs=false".to_string()));
            assert!(args.contains(&"--network=host".to_string()));
            assert!(args.contains(&"--overlay2=root:self".to_string()));
            assert!(args.contains(&"--ignore-cgroups".to_string()));
            assert!(!args.iter().any(|a| a == "--directfs"));
        }

        #[test]
        fn test_parse_rootfs_mode_flag() {
            let cmd = parse_cli(
                ["run", "--rootfs-mode", "host", "--", "/bin/true"]
                    .into_iter()
                    .map(String::from),
            )
            .expect("parse --rootfs-mode host");
            match cmd {
                CliCommand::Run(opts) => {
                    assert_eq!(opts.rootfs_mode.as_deref(), Some("host"));
                    assert!(!opts.rootfs_explicit);
                }
                other => panic!("unexpected command: {other:?}"),
            }

            let cmd_img = parse_cli(
                ["run", "--rootfs", "/tmp/r", "--", "/bin/true"]
                    .into_iter()
                    .map(String::from),
            )
            .expect("parse --rootfs");
            match cmd_img {
                CliCommand::Run(opts) => {
                    assert!(opts.rootfs_explicit);
                    assert_eq!(opts.rootfs_mode, None);
                }
                other => panic!("unexpected command: {other:?}"),
            }

            assert!(
                parse_cli(
                    ["run", "--rootfs-mode", "invalid", "--", "/bin/true"]
                        .into_iter()
                        .map(String::from),
                )
                .is_err()
            );
        }

        #[test]
        fn test_render_persist_runner_script_and_atomic_swap() {
            use std::os::unix::fs::{PermissionsExt, symlink};

            let script = render_persist_runner_script();
            assert!(script.contains("/bin/bash -euo pipefail /run/gshell-provision.sh"));
            assert!(script.contains("--warning=no-file-ignored"));
            assert!(script.contains("--no-same-owner -xp --delay-directory-restore"));
            assert!(!script.contains("--one-file-system"));
            for excl in [
                "--exclude='./dev'",
                "--exclude='./proc'",
                "--exclude='./sys'",
                "--exclude='./run'",
                "--exclude='./tmp'",
                "--exclude='./var/tmp'",
                "--exclude='./etc/resolv.conf'",
                "--exclude='./var/cache/apt/archives/*.deb'",
            ] {
                assert!(script.contains(excl), "missing exclude: {excl}");
            }
            assert!(script.contains("/run/gshell-rootfs-out/opt/gshell-agent"));
            assert!(
                script.contains(
                    "chmod 1777 /run/gshell-rootfs-out/tmp /run/gshell-rootfs-out/var/tmp"
                )
            );

            let base = env::temp_dir().join(format!(
                "gshell-swap-test-{}-{}",
                process::id(),
                unique_nonce()
            ));
            let _ = remove_dir_all_writable(&base);
            let old_dir = base.join("rootfs");
            let new_dir = base.join("rootfs-new");
            fs::create_dir_all(old_dir.join("ro-sub")).expect("mkdir old ro-sub");
            fs::write(old_dir.join("ro-sub/old.txt"), b"old").expect("write old");
            fs::set_permissions(old_dir.join("ro-sub"), fs::Permissions::from_mode(0o555))
                .expect("chmod 0555");

            fs::create_dir_all(new_dir.join("usr")).expect("mkdir new usr");
            fs::write(new_dir.join("usr/new.txt"), b"new").expect("write new");

            // Replace existing tree containing 0555 subdir.
            swap_directory_atomic(&old_dir, &new_dir).expect("swap existing");
            assert!(old_dir.join("usr/new.txt").is_file());
            assert!(!old_dir.join("ro-sub").exists());
            assert!(!new_dir.exists());

            // Replace missing target.
            let missing_target = base.join("created");
            let staged = base.join("staged");
            fs::create_dir_all(&staged).expect("mkdir staged");
            fs::write(staged.join("ok.txt"), b"ok").expect("write ok");
            swap_directory_atomic(&missing_target, &staged).expect("swap missing");
            assert!(missing_target.join("ok.txt").is_file());

            // Exercise the exact tar export/import pipeline against a synthetic root tree.
            let src = base.join("src");
            let dst = base.join("dst");
            for d in [
                "dev",
                "proc",
                "sys",
                "run",
                "tmp",
                "var/tmp",
                "var/cache/apt/archives",
                "etc",
                "usr/bin",
                "ro-dir",
            ] {
                fs::create_dir_all(src.join(d)).expect("mkdir src sub");
            }
            fs::create_dir_all(&dst).expect("mkdir dst");
            fs::write(src.join("usr/bin/hello"), b"bin").expect("write hello");
            symlink("hello", src.join("usr/bin/hello-link")).expect("symlink");
            fs::write(src.join("dev/should-skip"), b"x").expect("write dev skip");
            fs::write(src.join("run/should-skip"), b"x").expect("write run skip");
            fs::write(src.join("tmp/should-skip"), b"x").expect("write tmp skip");
            fs::write(src.join("etc/resolv.conf"), b"nameserver 1.1.1.1\n").expect("write resolv");
            fs::write(src.join("var/cache/apt/archives/a.deb"), b"deb").expect("write deb");
            fs::write(src.join("ro-dir/file.txt"), b"ro").expect("write ro");
            fs::set_permissions(src.join("ro-dir"), fs::Permissions::from_mode(0o555))
                .expect("chmod 0555 ro-dir");

            let tar_cmd = format!(
                "set -euo pipefail; \
             tar --warning=no-file-ignored \
               --exclude='./dev' --exclude='./proc' --exclude='./sys' \
               --exclude='./run' --exclude='./tmp' --exclude='./var/tmp' \
               --exclude='./etc/resolv.conf' --exclude='./var/cache/apt/archives/*.deb' \
               -cf - -C '{}' . \
               | tar --no-same-owner -xp --delay-directory-restore -f - -C '{}'; \
             mkdir -p '{}/dev' '{}/proc' '{}/sys' '{}/run/gshell' '{}/tmp' '{}/var/tmp' '{}/opt/gshell-agent' '{}/workspace' '{}/sandbox' '{}/mnt' '{}/etc'; \
             chmod 1777 '{}/tmp' '{}/var/tmp'; \
             : > '{}/etc/resolv.conf'",
                src.display(),
                dst.display(),
                dst.display(),
                dst.display(),
                dst.display(),
                dst.display(),
                dst.display(),
                dst.display(),
                dst.display(),
                dst.display(),
                dst.display(),
                dst.display(),
                dst.display(),
                dst.display(),
                dst.display(),
                dst.display(),
            );
            let status = process::Command::new("/bin/bash")
                .arg("-c")
                .arg(&tar_cmd)
                .status()
                .expect("run tar pipeline");
            assert!(status.success(), "tar pipeline failed: {status}");
            assert!(dst.join("usr/bin/hello").is_file());
            assert!(
                dst.join("usr/bin/hello-link")
                    .symlink_metadata()
                    .expect("link meta")
                    .file_type()
                    .is_symlink()
            );
            assert!(dst.join("ro-dir/file.txt").is_file());
            assert!(!dst.join("dev/should-skip").exists());
            assert!(!dst.join("run/should-skip").exists());
            assert!(!dst.join("tmp/should-skip").exists());
            assert!(!dst.join("var/cache/apt/archives/a.deb").exists());
            assert!(dst.join("opt/gshell-agent").is_dir());
            assert!(dst.join("run/gshell").is_dir());
            assert_eq!(
                fs::read_to_string(dst.join("etc/resolv.conf")).expect("read resolv"),
                ""
            );

            remove_dir_all_writable(&base).expect("cleanup swap test");
        }

        #[test]
        fn test_parse_tools_verify_optional_rootfs() {
            let cmd = parse_cli(
                ["tools", "verify", "--manifest", "/tmp/tools.yaml"]
                    .into_iter()
                    .map(String::from),
            )
            .expect("parse tools verify");
            match cmd {
                CliCommand::Tools(ToolsCommand::Verify {
                    manifest,
                    overlays,
                    no_overlays,
                    rootfs,
                    arch: _,
                    agents: _,
                    agents_dir: _,
                }) => {
                    assert_eq!(manifest, PathBuf::from("/tmp/tools.yaml"));
                    assert!(overlays.is_empty());
                    assert!(!no_overlays);
                    assert_eq!(rootfs, None);
                }
                other => panic!("unexpected command: {other:?}"),
            }
        }

        #[test]
        fn test_parse_other_subcommands() {
            assert_eq!(
                parse_cli(["ps", "--json"].into_iter().map(String::from)).expect("ps"),
                CliCommand::Ps { json: true }
            );
            assert_eq!(
                parse_cli(["stop", "gs-123"].into_iter().map(String::from)).expect("stop"),
                CliCommand::Stop {
                    sandbox_id: "gs-123".to_string()
                }
            );
            assert_eq!(
                parse_cli(
                    ["clean", "--max-age-hours", "12", "--all"]
                        .into_iter()
                        .map(String::from)
                )
                .expect("clean"),
                CliCommand::Clean {
                    max_age_hours: 12,
                    all: true,
                    json: false,
                }
            );
            assert_eq!(
                parse_cli(["healthcheck"].into_iter().map(String::from)).expect("healthcheck"),
                CliCommand::Healthcheck
            );
        }

        #[test]
        fn test_parse_env_and_env_from_flags() {
            let host_key = "GSHELL_UNIT_TEST_ENV_FROM_VAL";
            #[allow(unsafe_code)] // Test-only process env mutation using a unique unit test key.
            unsafe {
                env::set_var(host_key, "from-host-secret-123");
            }
            let cmd = parse_cli(
                [
                    "run",
                    "--env",
                    "CUSTOM_FOO=bar=baz",
                    "--env-from",
                    host_key,
                    "--",
                    "/bin/true",
                ]
                .into_iter()
                .map(String::from),
            )
            .expect("parse --env and --env-from");
            #[allow(unsafe_code)] // Test-only cleanup of unique unit test key.
            unsafe {
                env::remove_var(host_key);
            }

            match cmd {
                CliCommand::Run(opts) => {
                    assert_eq!(
                        opts.extra_env.get("CUSTOM_FOO").map(String::as_str),
                        Some("bar=baz")
                    );
                    assert_eq!(
                        opts.extra_env.get(host_key).map(String::as_str),
                        Some("from-host-secret-123")
                    );
                }
                other => panic!("unexpected command: {other:?}"),
            }

            // Missing/empty --env-from fails loudly.
            let missing = "GSHELL_UNIT_TEST_MISSING_ENV_XYZ";
            #[allow(unsafe_code)] // Test-only cleanup of unique unit test key.
            unsafe {
                env::remove_var(missing);
            }
            let err_missing = parse_cli(
                ["run", "--env-from", missing, "--", "/bin/true"]
                    .into_iter()
                    .map(String::from),
            )
            .expect_err("missing env-from must fail");
            assert!(
                err_missing.contains("not set or empty"),
                "got: {err_missing}"
            );

            // Reserved security/proxy env keys are rejected.
            for bad in [
                "GSHELL_HMAC_SECRET",
                "HTTPS_PROXY",
                "http_proxy",
                "NO_PROXY",
            ] {
                let err_env = parse_cli(
                    ["run", "--env", &format!("{bad}=x"), "--", "/bin/true"]
                        .into_iter()
                        .map(String::from),
                )
                .expect_err("reserved --env must fail");
                assert!(err_env.contains("reserved"), "got: {err_env}");
                let err_from = parse_cli(
                    ["run", "--env-from", bad, "--", "/bin/true"]
                        .into_iter()
                        .map(String::from),
                )
                .expect_err("reserved --env-from must fail");
                assert!(err_from.contains("reserved"), "got: {err_from}");
            }
        }

        #[test]
        fn test_preseed_agent_keyring_and_dry_run_redaction() {
            use std::os::unix::fs::PermissionsExt;

            let base = env::temp_dir().join(format!("gshell-keyring-seed-{}", process::id()));
            let _ = fs::remove_dir_all(&base);
            let dot = base.join(".claude");
            fs::create_dir_all(&dot).expect("mkdir dot");

            runner::preseed_agent_keyring(&dot).expect("preseed");
            let kr_dir = dot.join("xdg-data/keyrings");
            let default_path = kr_dir.join("default");
            let login_path = kr_dir.join("login.keyring");
            assert_eq!(fs::read_to_string(&default_path).expect("default"), "login");
            assert_eq!(
                fs::metadata(&default_path)
                    .expect("stat default")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&login_path)
                    .expect("stat login")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert!(
                fs::read_to_string(&login_path)
                    .expect("login")
                    .contains("lock-on-idle=false")
            );

            // Existing login.keyring must not be overwritten.
            fs::write(&login_path, b"existing-keyring-data").expect("overwrite");
            runner::preseed_agent_keyring(&dot).expect("re-preseed");
            assert_eq!(
                fs::read_to_string(&login_path).expect("re-read"),
                "existing-keyring-data"
            );
            let _ = fs::remove_dir_all(&base);

            // Redaction masks secrets while leaving benign env vars untouched.
            let mut oci = serde_json::json!({
                "process": {
                    "env": [
                        "TERM=xterm-256color",
                        "GSHELL_AGENT=claude",
                        "DO_NOT_TRACK=1",
                        "GH_TOKEN=ghp_supersecret",
                        "ANTHROPIC_API_KEY=sk-ant-secret",
                        "GSHELL_HMAC_SECRET=deadbeef"
                    ]
                }
            });
            runner::redact_oci_env_for_dry_run(&mut oci);
            let envs = oci["process"]["env"].as_array().expect("env array");
            assert!(envs.iter().any(|v| v == "TERM=xterm-256color"));
            assert!(envs.iter().any(|v| v == "GSHELL_AGENT=claude"));
            assert!(envs.iter().any(|v| v == "DO_NOT_TRACK=1"));
            assert!(envs.iter().any(|v| v == "GH_TOKEN=[REDACTED]"));
            assert!(envs.iter().any(|v| v == "ANTHROPIC_API_KEY=[REDACTED]"));
            assert!(envs.iter().any(|v| v == "GSHELL_HMAC_SECRET=[REDACTED]"));
        }

        #[test]
        fn test_debug_flag_scoping() {
            let to_vec = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();

            // Leading --debug before subcommand.
            let lead = to_vec(&["--debug", "run", "--agent", "claude", "--", "claude"]);
            assert!(cli::args_request_debug(&lead));
            match parse_cli(lead).expect("parse leading --debug") {
                CliCommand::Run(opts) => {
                    assert!(opts.debug);
                    assert_eq!(opts.command, vec!["claude"]);
                }
                other => panic!("expected Run, got {other:?}"),
            }

            // --debug after run, before --agent.
            let before_agent = to_vec(&["run", "--debug", "--agent", "claude", "--", "claude"]);
            assert!(cli::args_request_debug(&before_agent));
            match parse_cli(before_agent).expect("parse run --debug") {
                CliCommand::Run(opts) => assert!(opts.debug),
                other => panic!("expected Run, got {other:?}"),
            }

            // --debug after --agent, before --.
            let after_agent = to_vec(&["run", "--agent", "claude", "--debug", "--", "claude"]);
            assert!(cli::args_request_debug(&after_agent));
            match parse_cli(after_agent).expect("parse run --agent claude --debug") {
                CliCommand::Run(opts) => assert!(opts.debug),
                other => panic!("expected Run, got {other:?}"),
            }

            // --debug after -- belongs to guest command, not gshell.
            let after_sep = to_vec(&["run", "--", "claude", "--debug"]);
            assert!(!cli::args_request_debug(&after_sep));
            match parse_cli(after_sep).expect("parse run -- claude --debug") {
                CliCommand::Run(opts) => {
                    assert!(!opts.debug);
                    assert_eq!(opts.command, vec!["claude", "--debug"]);
                }
                other => panic!("expected Run, got {other:?}"),
            }

            // --debug after positional guest command belongs to guest command, not gshell.
            let after_pos = to_vec(&["run", "--agent", "claude", "claude", "--debug"]);
            assert!(!cli::args_request_debug(&after_pos));
            match parse_cli(after_pos).expect("parse positional claude --debug") {
                CliCommand::Run(opts) => {
                    assert!(!opts.debug);
                    assert_eq!(opts.command, vec!["claude", "--debug"]);
                }
                other => panic!("expected Run, got {other:?}"),
            }

            // --debug as the value of --env must not trigger debug logging.
            let as_env_val = to_vec(&[
                "run", "--env", "--debug", "--agent", "claude", "--", "claude",
            ]);
            assert!(!cli::args_request_debug(&as_env_val));
        }

        #[test]
        fn test_build_claude_seed_json_injects_safe_fetch_and_preserves_existing() {
            let base =
                env::temp_dir().join(format!("gshell-claude-seed-test-{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(&base).expect("mkdir");
            let gw_servers = vec!["github".to_string(), "linear".to_string()];

            // 1. Missing host file with safe-fetch and gateway MCPs creates minimal mcpServers seed.
            let generated = runner::build_claude_seed_json(
                None,
                Some("/run/gshell/gshell-guest"),
                Some("/run/gshell/gshell-guest"),
                &gw_servers,
            )
            .expect("build none")
            .expect("some bytes");
            let parsed: serde_json::Value = serde_json::from_slice(&generated).expect("parse gen");
            assert_eq!(
                parsed["mcpServers"]["penguintech-safe-fetch"],
                json!({
                    "type": "stdio",
                    "command": "/run/gshell/gshell-guest",
                    "args": ["--mcp-stdio"]
                })
            );
            assert_eq!(
                parsed["mcpServers"]["github"],
                json!({
                    "type": "stdio",
                    "command": "/run/gshell/gshell-guest",
                    "args": ["--mcp-stdio", "--server", "github"]
                })
            );
            assert_eq!(
                parsed["mcpServers"]["linear"],
                json!({
                    "type": "stdio",
                    "command": "/run/gshell/gshell-guest",
                    "args": ["--mcp-stdio", "--server", "linear"]
                })
            );

            // 2. Existing host file preserves OAuth state and sibling MCP servers.
            let host_file = base.join(".claude.json");
            fs::write(
            &host_file,
            r#"{"oauthAccount":{"id":"u1"},"mcpServers":{"other":{"command":"other-mcp","args":[]}}}"#,
        )
        .expect("write host claude.json");
            let merged = runner::build_claude_seed_json(
                Some(&host_file),
                Some("/run/gshell/gshell-guest"),
                Some("/run/gshell/gshell-guest"),
                &gw_servers,
            )
            .expect("build merged")
            .expect("some merged");
            let merged_val: serde_json::Value =
                serde_json::from_slice(&merged).expect("parse merged");
            assert_eq!(merged_val["oauthAccount"]["id"], "u1");
            assert_eq!(merged_val["mcpServers"]["other"]["command"], "other-mcp");
            assert_eq!(
                merged_val["mcpServers"]["penguintech-safe-fetch"]["command"],
                "/run/gshell/gshell-guest"
            );
            assert_eq!(
                merged_val["mcpServers"]["penguintech-safe-fetch"]["args"],
                json!(["--mcp-stdio"])
            );
            assert_eq!(
                merged_val["mcpServers"]["github"]["args"],
                json!(["--mcp-stdio", "--server", "github"])
            );

            // 3. Invalid JSON falls back to unmodified original bytes.
            let bad_file = base.join("bad.json");
            fs::write(&bad_file, b"{not valid json").expect("write bad");
            let fallback = runner::build_claude_seed_json(
                Some(&bad_file),
                Some("/run/gshell/gshell-guest"),
                Some("/run/gshell/gshell-guest"),
                &gw_servers,
            )
            .expect("build bad")
            .expect("some bad");
            assert_eq!(fallback, b"{not valid json");

            // 4. Without mcp commands, raw bytes are preserved untouched.
            let raw_only = runner::build_claude_seed_json(Some(&host_file), None, None, &[])
                .expect("build raw")
                .expect("some raw");
            assert!(String::from_utf8_lossy(&raw_only).contains("oauthAccount"));
            assert!(!String::from_utf8_lossy(&raw_only).contains("penguintech-safe-fetch"));
            assert!(!String::from_utf8_lossy(&raw_only).contains("\"github\""));

            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn test_resolve_workspace_git_subdirectories_and_home_guard() {
            let base = env::temp_dir().join(format!("gshell-ws-git-test-{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let fake_home = base.join("home");
            let repo = fake_home.join("repo");
            let repo_sub = repo.join("sub").join("pkg");
            fs::create_dir_all(repo.join(".git/hooks")).expect("mkdir repo .git");
            fs::create_dir_all(&repo_sub).expect("mkdir repo sub");

            let ws_repo = runner::resolve_workspace_git(&repo_sub, Some(&fake_home), true)
                .expect("resolve repo subdir");
            assert_eq!(
                ws_repo.workspace_host_root,
                fs::canonicalize(&repo).unwrap_or_else(|_| repo.clone())
            );
            assert_eq!(ws_repo.workdir_guest, "/workspace/sub/pkg");
            assert_eq!(ws_repo.extra_binds.len(), 1);
            assert_eq!(ws_repo.extra_binds[0].guest_path, "/workspace/.git/hooks");
            assert!(ws_repo.extra_binds[0].read_only);
            assert!(ws_repo.extra_deny_paths.is_empty());

            // Missing or symlinked .git/hooks falls back to deny masking instead of RO bind.
            let no_hooks_repo = fake_home.join("no-hooks");
            fs::create_dir_all(no_hooks_repo.join(".git")).expect("mkdir no-hooks .git");
            let ws_no_hooks = runner::resolve_workspace_git(&no_hooks_repo, Some(&fake_home), true)
                .expect("resolve no hooks");
            assert!(ws_no_hooks.extra_binds.is_empty());
            assert_eq!(
                ws_no_hooks.extra_deny_paths,
                vec!["/workspace/.git/hooks".to_string()]
            );
            let sym_target = base.join("outside-hooks");
            fs::create_dir_all(&sym_target).expect("mkdir sym target");
            std::os::unix::fs::symlink(&sym_target, no_hooks_repo.join(".git/hooks"))
                .expect("symlink hooks");
            let ws_sym_hooks =
                runner::resolve_workspace_git(&no_hooks_repo, Some(&fake_home), true)
                    .expect("resolve symlink hooks");
            assert!(ws_sym_hooks.extra_binds.is_empty());
            assert_eq!(
                ws_sym_hooks.extra_deny_paths,
                vec!["/workspace/.git/hooks".to_string()]
            );

            // Worktree subdirectory resolves enclosing .git file and mounts shared common dir.
            let common_dir = fake_home.join("main-repo/.git");
            let wt_gitdir = common_dir.join("worktrees/wt1");
            let wt_root = fake_home.join("wt1");
            let wt_sub = wt_root.join("nested");
            fs::create_dir_all(wt_gitdir.clone()).expect("mkdir wt gitdir");
            fs::create_dir_all(common_dir.join("hooks")).expect("mkdir wt common hooks");
            fs::create_dir_all(&wt_sub).expect("mkdir wt sub");
            fs::write(wt_gitdir.join("commondir"), "../..\n").expect("write commondir");
            fs::write(
                wt_root.join(".git"),
                format!("gitdir: {}\n", wt_gitdir.display()),
            )
            .expect("write wt .git");

            let ws_wt = runner::resolve_workspace_git(&wt_sub, Some(&fake_home), true)
                .expect("resolve worktree subdir");
            assert_eq!(
                ws_wt.workspace_host_root,
                fs::canonicalize(&wt_root).unwrap_or_else(|_| wt_root.clone())
            );
            assert_eq!(ws_wt.workdir_guest, "/workspace/nested");
            assert_eq!(ws_wt.extra_binds.len(), 2);
            assert_eq!(ws_wt.extra_binds[0].guest_path, "/workspace/.git-common");
            assert!(!ws_wt.extra_binds[0].read_only);
            assert_eq!(
                ws_wt.extra_binds[1].guest_path,
                "/workspace/.git-common/hooks"
            );
            assert!(ws_wt.extra_binds[1].read_only);
            assert_eq!(
                ws_wt.extra_env.get("GIT_WORK_TREE").map(String::as_str),
                Some("/workspace")
            );
            assert!(ws_wt.extra_deny_paths.is_empty());

            // Stop before host_home even if host_home/.git exists (never expose raw $HOME).
            let loose_dir = fake_home.join("loose/child");
            fs::create_dir_all(fake_home.join(".git")).expect("mkdir home .git");
            fs::create_dir_all(&loose_dir).expect("mkdir loose");
            let ws_home = runner::resolve_workspace_git(&loose_dir, Some(&fake_home), true)
                .expect("resolve home guard");
            assert_eq!(ws_home.workspace_host_root, loose_dir);
            assert_eq!(ws_home.workdir_guest, "/workspace");
            assert!(ws_home.extra_binds.is_empty());

            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn test_resolve_agent_mounts_auto_mounts_host_dot_agents() {
            let base =
                env::temp_dir().join(format!("gshell-agents-automount-{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let fake_home = base.join("home");
            let workdir = base.join("repo");
            let agents_dir = fake_home.join(".agents");
            let custom_dir = base.join("custom-agents");
            let dot_dir = base.join("dot-claude");
            fs::create_dir_all(&workdir).expect("mkdir workdir");
            fs::create_dir_all(&fake_home).expect("mkdir home");
            fs::create_dir_all(&custom_dir).expect("mkdir custom");
            fs::create_dir_all(&dot_dir).expect("mkdir dot");

            let base_opts = RunOptions {
                policy_path: PathBuf::from("/tmp/p.yaml"),
                policy_overlays: Vec::new(),
                no_overlays: false,
                workdir: workdir.clone(),
                mirror_workdir: false,
                git_parent_repo: None,
                agent: Some(AgentKind::Claude),
                agents_dir: base.join("agents"),
                agent_dot: Some((dot_dir.clone(), "/root/.claude".to_string())),
                mounts: Vec::new(),
                name: None,
                rootfs: base.join("rootfs"),
                rootfs_explicit: false,
                rootfs_mode: Some("host".to_string()),
                persist: None,
                orca_bot: false,
                standalone: false,
                dry_run: true,
                debug: false,
                extra_env: std::collections::BTreeMap::new(),
                command: vec!["claude".to_string()],
            };

            // 1. Missing ~/.agents adds no .agents mounts and does not create it.
            let absent = runner::resolve_sandbox_mounts_with_home(
                &PolicyManifest::default(),
                &base_opts,
                &workdir,
                EffectiveRootfsMode::Host,
                Some(&fake_home),
            )
            .expect("resolve without .agents");
            assert!(!agents_dir.exists(), "must not auto-create ~/.agents");
            assert!(
                absent
                    .host_binds
                    .iter()
                    .all(|b| !b.guest_path.ends_with("/.agents"))
            );

            // 2. Existing ~/.agents mounts RO at /root/.agents, /sandbox/.agents, and host mirror.
            fs::create_dir_all(&agents_dir).expect("mkdir .agents");
            let canon_agents = fs::canonicalize(&agents_dir).unwrap_or_else(|_| agents_dir.clone());
            let mirror = agents_dir.to_string_lossy().into_owned();
            let present = runner::resolve_sandbox_mounts_with_home(
                &PolicyManifest::default(),
                &base_opts,
                &workdir,
                EffectiveRootfsMode::Host,
                Some(&fake_home),
            )
            .expect("resolve with .agents");
            for dest in ["/root/.agents", "/sandbox/.agents", mirror.as_str()] {
                let bind = present
                    .host_binds
                    .iter()
                    .find(|b| b.guest_path == dest)
                    .unwrap_or_else(|| panic!("expected bind at {dest}: {:?}", present.host_binds));
                assert!(bind.read_only, "expected RO bind at {dest}");
                assert_eq!(bind.host_path, canon_agents);
            }

            // 3. Policy deny on /root/.agents skips /root/.agents cleanly while keeping others.
            let mut deny_policy = PolicyManifest::default();
            deny_policy
                .filesystem_policy
                .deny
                .push("/root/.agents".to_string());
            let denied = runner::resolve_sandbox_mounts_with_home(
                &deny_policy,
                &base_opts,
                &workdir,
                EffectiveRootfsMode::Host,
                Some(&fake_home),
            )
            .expect("resolve with denied /root/.agents");
            assert!(
                denied
                    .host_binds
                    .iter()
                    .all(|b| b.guest_path != "/root/.agents")
            );
            assert!(
                denied
                    .host_binds
                    .iter()
                    .any(|b| b.guest_path == "/sandbox/.agents")
            );

            // 4. Explicit CLI --mount overrides auto-mount.
            let mut cli_opts = base_opts.clone();
            cli_opts
                .mounts
                .push(penguin_sandbox_core::compiler::HostBindMount {
                    host_path: custom_dir.clone(),
                    guest_path: "/root/.agents".to_string(),
                    read_only: false,
                });
            let overridden = runner::resolve_sandbox_mounts_with_home(
                &PolicyManifest::default(),
                &cli_opts,
                &workdir,
                EffectiveRootfsMode::Host,
                Some(&fake_home),
            )
            .expect("resolve with cli override");
            let ov_bind = overridden
                .host_binds
                .iter()
                .find(|b| b.guest_path == "/root/.agents")
                .expect("overridden /root/.agents");
            assert!(!ov_bind.read_only);
            assert_eq!(
                ov_bind.host_path,
                fs::canonicalize(&custom_dir).unwrap_or(custom_dir)
            );

            // 5. Non-agent launches do not auto-mount ~/.agents.
            let mut no_agent_opts = base_opts;
            no_agent_opts.agent = None;
            let no_agent = runner::resolve_sandbox_mounts_with_home(
                &PolicyManifest::default(),
                &no_agent_opts,
                &workdir,
                EffectiveRootfsMode::Host,
                Some(&fake_home),
            )
            .expect("resolve without agent");
            assert!(
                no_agent
                    .host_binds
                    .iter()
                    .all(|b| !b.guest_path.ends_with("/.agents"))
            );

            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn test_mirror_workdir_mounts_repo_subdir_worktree_and_guards() {
            let base = env::temp_dir().join(format!("gshell-mirror-wd-test-{}", process::id()));
            let _ = fs::remove_dir_all(&base);
            let fake_home = base.join("home");
            let repo = fake_home.join("repo");
            let repo_sub = repo.join("sub").join("pkg");
            fs::create_dir_all(repo.join(".git/hooks")).expect("mkdir repo .git");
            fs::create_dir_all(&repo_sub).expect("mkdir repo sub");

            let mk_opts = |workdir: PathBuf, mirror_workdir: bool| RunOptions {
                policy_path: PathBuf::from("/tmp/p.yaml"),
                policy_overlays: Vec::new(),
                no_overlays: false,
                workdir,
                mirror_workdir,
                git_parent_repo: None,
                agent: None,
                agents_dir: base.join("agents"),
                agent_dot: None,
                mounts: Vec::new(),
                name: None,
                rootfs: base.join("rootfs"),
                rootfs_explicit: false,
                rootfs_mode: Some("host".to_string()),
                persist: None,
                orca_bot: false,
                standalone: false,
                dry_run: true,
                debug: false,
                extra_env: std::collections::BTreeMap::new(),
                command: vec!["/bin/true".to_string()],
            };

            // 1. Regular repo subdirectory mirrors repo root, keeps /workspace, and masks both hooks paths.
            let canon_repo = fs::canonicalize(&repo).unwrap_or_else(|_| repo.clone());
            let repo_str = canon_repo.to_string_lossy().into_owned();
            let mirrored = runner::resolve_sandbox_mounts_full(
                &PolicyManifest::default(),
                &mk_opts(repo_sub.clone(), true),
                &repo_sub,
                EffectiveRootfsMode::Host,
                Some(&fake_home),
                &[],
                true,
            )
            .expect("mirror repo subdir");
            assert!(
                mirrored
                    .host_binds
                    .iter()
                    .any(|b| b.guest_path == "/workspace"
                        && !b.read_only
                        && b.host_path == canon_repo)
            );
            assert!(
                mirrored
                    .host_binds
                    .iter()
                    .any(|b| b.guest_path == repo_str && !b.read_only && b.host_path == canon_repo)
            );
            assert_eq!(mirrored.workdir_guest, format!("{repo_str}/sub/pkg"));
            assert!(
                mirrored
                    .host_binds
                    .iter()
                    .any(|b| b.guest_path == "/workspace/.git/hooks" && b.read_only)
            );
            assert!(
                mirrored
                    .host_binds
                    .iter()
                    .any(|b| b.guest_path == format!("{repo_str}/.git/hooks") && b.read_only)
            );
            assert!(
                !mirrored
                    .extra_deny_paths
                    .contains(&"/workspace/.git/hooks".to_string())
            );
            assert!(
                !mirrored
                    .extra_deny_paths
                    .contains(&format!("{repo_str}/.git/hooks"))
            );

            // 2. Worktree subdirectory updates GIT_WORK_TREE and workdir_guest to mirrored path.
            let common_dir = fake_home.join("main-repo/.git");
            let wt_gitdir = common_dir.join("worktrees/wt1");
            let wt_root = fake_home.join("wt1");
            let wt_sub = wt_root.join("nested");
            fs::create_dir_all(&wt_gitdir).expect("mkdir wt gitdir");
            fs::create_dir_all(&wt_sub).expect("mkdir wt sub");
            fs::write(wt_gitdir.join("commondir"), "../..\n").expect("write commondir");
            fs::write(
                wt_root.join(".git"),
                format!("gitdir: {}\n", wt_gitdir.display()),
            )
            .expect("write wt .git");
            let canon_wt = fs::canonicalize(&wt_root).unwrap_or_else(|_| wt_root.clone());
            let wt_str = canon_wt.to_string_lossy().into_owned();
            let wt_res = runner::resolve_sandbox_mounts_full(
                &PolicyManifest::default(),
                &mk_opts(wt_sub.clone(), true),
                &wt_sub,
                EffectiveRootfsMode::Host,
                Some(&fake_home),
                &[],
                true,
            )
            .expect("mirror worktree subdir");
            assert_eq!(wt_res.workdir_guest, format!("{wt_str}/nested"));
            assert_eq!(
                wt_res.extra_env.get("GIT_WORK_TREE").map(String::as_str),
                Some(wt_str.as_str())
            );
            assert_eq!(
                wt_res.extra_env.get("GIT_DIR").map(String::as_str),
                Some("/workspace/.git-common/worktrees/wt1")
            );

            // 3. Refuses to mirror $HOME or a path overlapping an RO host bind.
            let home_res = runner::resolve_sandbox_mounts_full(
                &PolicyManifest::default(),
                &mk_opts(fake_home.clone(), true),
                &fake_home,
                EffectiveRootfsMode::Host,
                Some(&fake_home),
                &[],
                true,
            )
            .expect("home mirror fallback");
            assert_eq!(home_res.workdir_guest, "/workspace");
            assert!(
                home_res
                    .host_binds
                    .iter()
                    .all(|b| b.guest_path != fake_home.to_string_lossy())
            );

            let ro_binds = vec![penguin_sandbox_core::compiler::HostBindMount {
                host_path: repo_sub.clone(),
                guest_path: format!("{repo_str}/sub"),
                read_only: true,
            }];
            let overlap_res = runner::resolve_sandbox_mounts_full(
                &PolicyManifest::default(),
                &mk_opts(repo_sub.clone(), true),
                &repo_sub,
                EffectiveRootfsMode::Host,
                Some(&fake_home),
                &ro_binds,
                true,
            )
            .expect("ro overlap fallback");
            assert_eq!(overlap_res.workdir_guest, "/workspace/sub/pkg");
            assert!(
                overlap_res
                    .host_binds
                    .iter()
                    .all(|b| b.guest_path != repo_str)
            );

            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn test_sync_mcp_agent_configs_policy_upgrade_and_disable() {
            let base = env::temp_dir().join(format!("gshell-mcp-sync-test-{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let fake_home = base.join("home");
            let paf_bin = fake_home.join(".claude/mcp/phone-a-friend/.venv/bin/python3");
            fs::create_dir_all(paf_bin.parent().unwrap()).expect("mkdir paf bin");
            fs::write(&paf_bin, "#!/bin/sh\n").expect("write mock paf");
            fs::create_dir_all(fake_home.join(".codex")).expect("mkdir codex");
            fs::create_dir_all(fake_home.join(".gemini/config")).expect("mkdir gemini");
            fs::create_dir_all(fake_home.join(".config/opencode")).expect("mkdir opencode");

            // Pre-seed direct host command for phone-a-friend (should auto-upgrade even when force=false)
            // and a custom command for github (should be preserved when force=false).
            fs::write(
                fake_home.join(".claude.json"),
                serde_json::to_string_pretty(&json!({
                    "mcpServers": {
                        "phone-a-friend": {
                            "type": "stdio",
                            "command": paf_bin.to_string_lossy(),
                            "args": []
                        },
                        "github": {
                            "type": "stdio",
                            "command": "custom-gh",
                            "args": []
                        },
                        "old-srv": {
                            "type": "stdio",
                            "command": "gshell-mcp-bridge",
                            "args": ["--server", "old-srv"]
                        }
                    }
                }))
                .expect("json"),
            )
            .expect("write claude.json");
            fs::write(
            fake_home.join(".codex/config.toml"),
            format!(
                "[mcp_servers.phone-a-friend]\ncommand = \"{}\"\nargs = []\n\n[mcp_servers.old-srv]\ncommand = \"gshell-mcp-bridge\"\nargs = [\"--server\", \"old-srv\"]\n",
                paf_bin.display()
            ),
        )
        .expect("write codex config");

            let policy_yaml = r#"
version: 1
mcp_servers:
  github:
    transport: http
    url: https://api.githubcopilot.com/mcp/
  phone-a-friend:
    transport: stdio
    command: ~/.claude/mcp/phone-a-friend/.venv/bin/python3
    args:
      - ~/.claude/mcp/phone-a-friend/mcp-server.py
  missing-tool:
    transport: stdio
    command: ~/.claude/mcp/missing/bin/missing
  old-srv:
    transport: http
    url: https://old.example.com/mcp
    enabled: false
"#;
            let policy = PolicyManifest::from_yaml_str(policy_yaml).expect("parse policy");
            let report = sync_mcp_agent_configs(
                &policy,
                &[
                    AgentKind::Claude,
                    AgentKind::Codex,
                    AgentKind::Agy,
                    AgentKind::Opencode,
                ],
                Some(&fake_home),
                false,
                false,
                false,
            )
            .expect("sync mcp configs");
            assert_eq!(report["skipped_missing"], 1);
            assert!(report["updated"].as_u64().unwrap_or(0) >= 2);
            assert!(report["removed"].as_u64().unwrap_or(0) >= 2);

            let claude: serde_json::Value = serde_json::from_str(
                &fs::read_to_string(fake_home.join(".claude.json")).expect("read claude"),
            )
            .expect("parse claude");
            assert_eq!(
                claude["mcpServers"]["phone-a-friend"],
                json!({
                    "type": "stdio",
                    "command": "gshell-mcp-bridge",
                    "args": ["--server", "phone-a-friend"]
                })
            );
            assert_eq!(claude["mcpServers"]["github"]["command"], "custom-gh");
            assert!(claude["mcpServers"].get("old-srv").is_none());
            assert!(claude["mcpServers"].get("missing-tool").is_none());

            let codex =
                fs::read_to_string(fake_home.join(".codex/config.toml")).expect("read codex");
            assert!(codex.contains("[mcp_servers.phone-a-friend]\ncommand = \"gshell-mcp-bridge\"\nargs = [\"--server\", \"phone-a-friend\"]"));
            assert!(!codex.contains("[mcp_servers.old-srv]"));

            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn test_parse_mcp_isolate_and_override_preserves_enabled() {
            let parsed = parse_cli(vec![
                "mcp".into(),
                "isolate".into(),
                "ollama".into(),
                "--mode".into(),
                "os".into(),
                "--compatibility".into(),
                "hard_requirement".into(),
                "--fs-ro".into(),
                "~/code".into(),
                "--fs-rw".into(),
                "~/.cache/ollama".into(),
                "--allow-loopback".into(),
                "true".into(),
                "--allow-network".into(),
                "false".into(),
                "--allow-tcp-port".into(),
                "11434".into(),
                "--allow-tool".into(),
                "ollama_*".into(),
                "--deny-tool".into(),
                "ollama_delete*".into(),
                "--json".into(),
            ])
            .expect("parse isolate");
            match parsed {
                CliCommand::Mcp(McpCommand::Isolate {
                    name,
                    mode,
                    compatibility,
                    fs_ro,
                    fs_rw,
                    allow_loopback,
                    allow_network,
                    allow_tcp_ports,
                    allow_tools,
                    deny_tools,
                    reset,
                    json,
                }) => {
                    assert_eq!(name, "ollama");
                    assert_eq!(mode, Some(McpIsolationMode::Os));
                    assert_eq!(compatibility.as_deref(), Some("hard_requirement"));
                    assert_eq!(fs_ro, vec!["~/code"]);
                    assert_eq!(fs_rw, vec!["~/.cache/ollama"]);
                    assert_eq!(allow_loopback, Some(true));
                    assert_eq!(allow_network, Some(false));
                    assert_eq!(allow_tcp_ports, vec![11434]);
                    assert_eq!(allow_tools, vec!["ollama_*"]);
                    assert_eq!(deny_tools, vec!["ollama_delete*"]);
                    assert!(!reset);
                    assert!(json);
                }
                other => panic!("unexpected parse result: {other:?}"),
            }

            assert!(
                parse_cli(vec![
                    "mcp".into(),
                    "isolate".into(),
                    "ollama".into(),
                    "--mode".into(),
                    "gvisor".into(),
                ])
                .expect_err("must reject gvisor")
                .contains("gVisor is not supported")
            );

            assert!(parse_cli(vec!["mcp".into(), "isolate".into(), "ollama".into()]).is_err());

            let mut doc = json!({
                "mcp_servers": {
                    "ollama": {
                        "enabled": true,
                        "agents": ["claude"]
                    }
                }
            });
            apply_mcp_isolate_override(
                &mut doc,
                "ollama",
                Some(McpIsolationMode::Os),
                None,
                &["~/code".to_string()],
                &[],
                Some(true),
                Some(false),
                &[11434],
                &["ollama_*".to_string()],
                &[],
                false,
                "test",
            )
            .expect("apply isolate");
            assert_eq!(doc["mcp_servers"]["ollama"]["enabled"], true);
            assert_eq!(doc["mcp_servers"]["ollama"]["agents"], json!(["claude"]));
            assert_eq!(doc["mcp_servers"]["ollama"]["isolation"]["mode"], "os");
            assert_eq!(
                doc["mcp_servers"]["ollama"]["allow_tools"],
                json!(["ollama_*"])
            );

            apply_mcp_isolate_override(
                &mut doc,
                "ollama",
                None,
                None,
                &[],
                &[],
                None,
                None,
                &[],
                &[],
                &[],
                true,
                "test",
            )
            .expect("apply reset");
            assert_eq!(doc["mcp_servers"]["ollama"]["enabled"], true);
            assert!(doc["mcp_servers"]["ollama"].get("isolation").is_none());
            assert!(doc["mcp_servers"]["ollama"].get("allow_tools").is_none());
        }

        #[test]
        fn test_update_yaml_mcp_file_preserves_comments_upgrades_and_is_idempotent() {
            let base = env::temp_dir().join(format!(
                "gshell-yaml-mcp-test-{}-{}",
                std::process::id(),
                unique_nonce()
            ));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(&base).expect("mkdir");
            let agent = AgentKind::Custom("hermes".to_string());
            let entries = vec![
                McpSyncEntry {
                    key: "penguintech-safe-fetch".to_string(),
                    cmd: "gshell-safe-fetch-mcp".to_string(),
                    args: Vec::new(),
                    allowed_agents: Vec::new(),
                    direct_cmds: Vec::new(),
                },
                McpSyncEntry {
                    key: "phone-a-friend".to_string(),
                    cmd: "gshell-mcp-bridge".to_string(),
                    args: vec!["--server".to_string(), "phone-a-friend".to_string()],
                    allowed_agents: Vec::new(),
                    direct_cmds: vec!["/opt/paf/python3".to_string()],
                },
                McpSyncEntry {
                    key: "github".to_string(),
                    cmd: "gshell-mcp-bridge".to_string(),
                    args: vec!["--server".to_string(), "github".to_string()],
                    allowed_agents: Vec::new(),
                    direct_cmds: Vec::new(),
                },
            ];
            let disabled = vec!["old-srv".to_string()];

            // 1. Creates a new config.yaml cleanly when missing.
            let fresh_cfg = base.join("fresh/config.yaml");
            let mut c0 = McpSyncCounters::default();
            update_yaml_mcp_file(
                &fresh_cfg,
                "mcp_servers",
                &agent,
                &entries,
                &disabled,
                false,
                false,
                false,
                &mut c0,
            )
            .expect("create fresh yaml");
            assert_eq!(c0.registered, 3);
            let fresh_text = fs::read_to_string(&fresh_cfg).expect("read fresh");
            let fresh_doc =
                penguin_sandbox_core::yaml::parse_yaml(&fresh_text).expect("parse fresh");
            assert_eq!(
                fresh_doc["mcp_servers"]["penguintech-safe-fetch"]["command"],
                "gshell-safe-fetch-mcp"
            );

            // 2. Preserves model/terminal sections & comments, preserves custom user MCP,
            //    upgrades direct command, removes disabled bridged server, and leaves unrelated block intact.
            let cfg = base.join("existing/config.yaml");
            fs::create_dir_all(cfg.parent().unwrap()).expect("mkdir existing");
            fs::write(
                &cfg,
                r#"# Hermes config header
model:
  default: anthropic/claude-sonnet

mcp_servers:
  custom_user:
    command: uvx
    args: [mcp-server-time]
  github:
    command: custom-gh
    args: []
  phone-a-friend:
    command: /opt/paf/python3
    args: []
  old-srv:
    command: gshell-mcp-bridge
    args: [--server, old-srv]

# Terminal settings
terminal:
  backend: local
"#,
            )
            .expect("write existing");

            let mut c1 = McpSyncCounters::default();
            update_yaml_mcp_file(
                &cfg,
                "mcp_servers",
                &agent,
                &entries,
                &disabled,
                false,
                false,
                false,
                &mut c1,
            )
            .expect("update existing yaml");
            assert_eq!(c1.registered, 1);
            assert_eq!(c1.updated, 1);
            assert_eq!(c1.preserved, 1);
            assert_eq!(c1.removed, 1);
            let updated_raw = fs::read_to_string(&cfg).expect("read updated");
            assert!(updated_raw.contains("# Hermes config header"));
            assert!(updated_raw.contains("# Terminal settings"));
            assert!(updated_raw.contains("backend: local"));
            let doc = penguin_sandbox_core::yaml::parse_yaml(&updated_raw).expect("parse updated");
            assert_eq!(doc["model"]["default"], "anthropic/claude-sonnet");
            assert_eq!(doc["mcp_servers"]["custom_user"]["command"], "uvx");
            assert_eq!(doc["mcp_servers"]["github"]["command"], "custom-gh");
            assert_eq!(
                doc["mcp_servers"]["phone-a-friend"]["command"],
                "gshell-mcp-bridge"
            );
            assert!(doc["mcp_servers"].get("old-srv").is_none());

            // 3. Second run is strictly idempotent (registered=0, updated=0, removed=0).
            let mut c2 = McpSyncCounters::default();
            update_yaml_mcp_file(
                &cfg,
                "mcp_servers",
                &agent,
                &entries,
                &disabled,
                false,
                false,
                false,
                &mut c2,
            )
            .expect("idempotent run");
            assert_eq!(c2.registered, 0);
            assert_eq!(c2.updated, 0);
            assert_eq!(c2.removed, 0);
            assert_eq!(c2.preserved, 1);

            // 4. --force overwrites the preserved user entry for github.
            let mut c3 = McpSyncCounters::default();
            update_yaml_mcp_file(
                &cfg,
                "mcp_servers",
                &agent,
                &entries,
                &disabled,
                true,
                false,
                false,
                &mut c3,
            )
            .expect("force run");
            assert_eq!(c3.updated, 1);
            let forced = penguin_sandbox_core::yaml::parse_yaml(
                &fs::read_to_string(&cfg).expect("read forced"),
            )
            .expect("parse forced");
            assert_eq!(
                forced["mcp_servers"]["github"]["command"],
                "gshell-mcp-bridge"
            );

            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn test_parse_persist_and_session_subcommands() {
            match parse_cli(
                [
                    "run",
                    "--persist",
                    "Hermes-Dev_1",
                    "--agent",
                    "claude",
                    "--",
                    "echo",
                    "hi",
                ]
                .into_iter()
                .map(String::from),
            )
            .expect("parse persist run")
            {
                CliCommand::Run(opts) => {
                    assert_eq!(opts.persist.as_deref(), Some("hermes-dev_1"));
                    assert_eq!(opts.command, vec!["echo", "hi"]);
                }
                other => panic!("unexpected command: {other:?}"),
            }
            assert!(
                parse_cli(
                    ["run", "--persist", "s1", "--standalone", "--", "true"]
                        .into_iter()
                        .map(String::from)
                )
                .is_err()
            );
            assert!(
                parse_cli(
                    ["run", "--persist", "../bad", "--", "true"]
                        .into_iter()
                        .map(String::from)
                )
                .is_err()
            );

            assert_eq!(
                parse_cli(["session", "ls", "--json"].into_iter().map(String::from))
                    .expect("session ls"),
                CliCommand::Session(SessionCommand::List { json: true })
            );
            assert_eq!(
                parse_cli(
                    ["session", "stop", "hermes-1"]
                        .into_iter()
                        .map(String::from)
                )
                .expect("session stop"),
                CliCommand::Session(SessionCommand::Stop {
                    name: Some("hermes-1".to_string()),
                    all: false,
                    json: false,
                })
            );
            assert_eq!(
                parse_cli(["session", "stop", "--all"].into_iter().map(String::from))
                    .expect("session stop all"),
                CliCommand::Session(SessionCommand::Stop {
                    name: None,
                    all: true,
                    json: false,
                })
            );
            assert!(
                parse_cli(
                    ["session", "stop", "hermes-1", "--all"]
                        .into_iter()
                        .map(String::from)
                )
                .is_err()
            );
            assert_eq!(
                parse_cli(["session", "clean"].into_iter().map(String::from))
                    .expect("session clean"),
                CliCommand::Session(SessionCommand::Clean { json: false })
            );
            assert_eq!(
                parse_cli(["daemon", "reload"].into_iter().map(String::from))
                    .expect("daemon reload"),
                CliCommand::Daemon(DaemonAction::Reload)
            );
            assert_eq!(
                parse_cli(
                    ["session", "restart", "--outdated", "--json"]
                        .into_iter()
                        .map(String::from)
                )
                .expect("session restart outdated"),
                CliCommand::Session(SessionCommand::Restart {
                    name: None,
                    all: false,
                    outdated: true,
                    json: true,
                })
            );
            assert_eq!(
                parse_cli(
                    ["upgrade", "--restart-sessions", "--dry-run", "--json"]
                        .into_iter()
                        .map(String::from)
                )
                .expect("upgrade parse"),
                CliCommand::Upgrade(UpgradeOptions {
                    outdated: true,
                    all: false,
                    sandbox: None,
                    session: None,
                    restart_sessions: true,
                    stop_standalone: false,
                    dry_run: true,
                    json: true,
                })
            );
            assert!(
                parse_cli(
                    ["upgrade", "--outdated", "--all"]
                        .into_iter()
                        .map(String::from)
                )
                .is_err()
            );

            let base_sb = AiSandboxRecord {
                sandbox_id: "gs-1".to_string(),
                agent: "claude".to_string(),
                state: "running".to_string(),
                started_at: "2027-01-01T00:00:00Z".to_string(),
                pid: Some(123),
                pending_stop: false,
                owner_uid: Some(1000),
                boot_id: None,
                pid_seen: true,
                pid_started: None,
                name: None,
                workdir: Some("/tmp/proj".to_string()),
                orca: None,
                gshell_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                guest_fingerprint: Some("aaaa1111bbbb2222".to_string()),
                features: Vec::new(),
            };
            assert_eq!(
                evaluate_sandbox_outdated(&base_sb, Some("aaaa1111bbbb2222")),
                (false, None)
            );
            assert!(evaluate_sandbox_outdated(&base_sb, Some("9999888877776666")).0);
            let mut legacy_sb = base_sb.clone();
            legacy_sb.guest_fingerprint = None;
            assert!(evaluate_sandbox_outdated(&legacy_sb, Some("aaaa1111bbbb2222")).0);
            assert_eq!(
                resume_command_for_agent(Some("claude"), "/tmp/proj"),
                "gclaude --continue"
            );
            assert_eq!(
                resume_command_for_agent(Some("codex"), "/tmp/proj"),
                "gcodex resume --last"
            );
            assert_eq!(
                resume_command_for_agent(Some("hermes"), "/tmp/proj"),
                "ghermes --continue"
            );
            assert_eq!(resume_command_for_agent(Some("agy"), "/tmp/proj"), "gagy");
        }

        #[test]
        fn test_parse_kube_subcommands() {
            assert_eq!(
                parse_cli(["kube", "list", "--json"].into_iter().map(String::from))
                    .expect("kube list"),
                CliCommand::Kube(KubeCommand::List {
                    policy_path: default_policy_path(),
                    policy_overlays: Vec::new(),
                    no_overlays: false,
                    json: true,
                })
            );
            assert_eq!(
                parse_cli(["kube", "deny", "*gamma*"].into_iter().map(String::from)).expect("deny"),
                CliCommand::Kube(KubeCommand::Deny {
                    pattern: "*gamma*".to_string(),
                    json: false,
                })
            );
            assert_eq!(
                parse_cli(["kube", "readonly", "*beta*"].into_iter().map(String::from))
                    .expect("ro"),
                CliCommand::Kube(KubeCommand::ReadOnly {
                    pattern: "*beta*".to_string(),
                    json: false,
                })
            );
            assert_eq!(
                parse_cli(
                    ["kube", "allow", "dal2alpha", "--json"]
                        .into_iter()
                        .map(String::from)
                )
                .expect("allow"),
                CliCommand::Kube(KubeCommand::Allow {
                    pattern: "dal2alpha".to_string(),
                    json: true,
                })
            );
            assert_eq!(
                parse_cli(["kube", "reset"].into_iter().map(String::from)).expect("reset"),
                CliCommand::Kube(KubeCommand::Reset { json: false })
            );
            assert!(
                parse_cli(
                    ["kube", "deny", "bad pattern"]
                        .into_iter()
                        .map(String::from)
                )
                .is_err()
            );
        }

        #[test]
        fn test_parse_git_parent_repo_flag_aliases_and_errors() {
            use penguin_sandbox_core::policy::GitParentRepoMount;
            let cases = [
                ("rw", GitParentRepoMount::ReadWrite),
                ("read-write", GitParentRepoMount::ReadWrite),
                ("ro", GitParentRepoMount::ReadOnly),
                ("read-only", GitParentRepoMount::ReadOnly),
                ("none", GitParentRepoMount::None),
                ("not-mounted", GitParentRepoMount::None),
            ];
            for (raw, expected) in cases {
                let parsed = parse_cli(
                    ["run", "--git-parent-repo", raw, "--", "/bin/true"]
                        .into_iter()
                        .map(String::from),
                )
                .expect("parse --git-parent-repo");
                match parsed {
                    CliCommand::Run(opts) => assert_eq!(opts.git_parent_repo, Some(expected)),
                    other => panic!("expected Run, got {other:?}"),
                }
            }
            assert!(
                parse_cli(
                    ["run", "--git-parent-repo", "bogus", "--", "/bin/true"]
                        .into_iter()
                        .map(String::from)
                )
                .is_err()
            );
        }

        #[test]
        fn test_git_parent_repo_mount_modes_hooks_and_secret_masks() {
            use penguin_sandbox_core::policy::GitParentRepoMount;
            let base = env::temp_dir().join(format!("gshell-parent-repo-test-{}", process::id()));
            let _ = fs::remove_dir_all(&base);
            let fake_home = base.join("home");
            let parent_repo = fake_home.join("parent");
            let common_git = parent_repo.join(".git");
            let wt_gitdir = common_git.join("worktrees/active");
            let nested_wt = parent_repo.join(".worktrees/active");

            fs::create_dir_all(common_git.join("hooks")).expect("mkdir hooks");
            fs::create_dir_all(&wt_gitdir).expect("mkdir wt gitdir");
            fs::create_dir_all(&nested_wt).expect("mkdir nested wt");
            fs::create_dir_all(parent_repo.join("sub")).expect("mkdir sub");
            fs::create_dir_all(parent_repo.join("secrets")).expect("mkdir secrets");
            fs::write(wt_gitdir.join("commondir"), "../..\n").expect("write commondir");
            fs::write(
                nested_wt.join(".git"),
                format!("gitdir: {}\n", wt_gitdir.display()),
            )
            .expect("write nested .git");
            fs::write(parent_repo.join(".env"), "A=1\n").expect("write .env");
            fs::write(parent_repo.join(".env.local"), "B=2\n").expect("write .env.local");
            fs::write(parent_repo.join(".env.example"), "C=3\n").expect("write .env.example");
            fs::write(parent_repo.join("sub/.env.prod"), "D=4\n").expect("write .env.prod");
            fs::write(parent_repo.join("sub/tls.key"), "KEY\n").expect("write tls.key");
            fs::write(parent_repo.join("credentials.json"), "{}\n").expect("write creds");
            fs::write(parent_repo.join("secrets/tok.txt"), "TOK\n").expect("write secret");
            fs::write(nested_wt.join(".env"), "ACTIVE=1\n").expect("write active .env");

            let canon_parent =
                fs::canonicalize(&parent_repo).unwrap_or_else(|_| parent_repo.clone());
            let parent_str = canon_parent.to_string_lossy().into_owned();
            let canon_nested = fs::canonicalize(&nested_wt).unwrap_or_else(|_| nested_wt.clone());
            let nested_str = canon_nested.to_string_lossy().into_owned();

            let mk_opts =
                |workdir: PathBuf, mode: Option<GitParentRepoMount>, mirror: bool| RunOptions {
                    policy_path: PathBuf::from("/tmp/p.yaml"),
                    policy_overlays: Vec::new(),
                    no_overlays: false,
                    workdir,
                    mirror_workdir: mirror,
                    git_parent_repo: mode,
                    agent: None,
                    agents_dir: base.join("agents"),
                    agent_dot: None,
                    mounts: Vec::new(),
                    name: None,
                    rootfs: base.join("rootfs"),
                    rootfs_explicit: false,
                    rootfs_mode: Some("host".to_string()),
                    persist: None,
                    orca_bot: false,
                    standalone: false,
                    dry_run: true,
                    debug: false,
                    extra_env: std::collections::BTreeMap::new(),
                    command: vec!["/bin/true".to_string()],
                };

            // 1. Default (rw) mounts parent repo rw, hooks ro, masks secrets (not .env.example or active wt .env).
            let rw_res = runner::resolve_sandbox_mounts_full(
                &PolicyManifest::default(),
                &mk_opts(nested_wt.clone(), None, true),
                &nested_wt,
                EffectiveRootfsMode::Host,
                Some(&fake_home),
                &[],
                true,
            )
            .expect("resolve rw");
            assert!(rw_res.host_binds.iter().any(|b| b.guest_path == parent_str
                && !b.read_only
                && b.host_path == canon_parent));
            assert!(
                rw_res
                    .host_binds
                    .iter()
                    .any(|b| b.guest_path == format!("{parent_str}/.git/hooks") && b.read_only)
            );
            for must_mask in [
                format!("{parent_str}/.env"),
                format!("{parent_str}/.env.local"),
                format!("{parent_str}/sub/.env.prod"),
                format!("{parent_str}/sub/tls.key"),
                format!("{parent_str}/credentials.json"),
                format!("{parent_str}/secrets"),
            ] {
                assert!(
                    rw_res.extra_deny_paths.contains(&must_mask),
                    "expected secret mask {must_mask} in {:?}",
                    rw_res.extra_deny_paths
                );
            }
            assert!(
                !rw_res
                    .extra_deny_paths
                    .contains(&format!("{parent_str}/.env.example"))
            );
            assert!(
                !rw_res
                    .extra_deny_paths
                    .contains(&format!("{nested_str}/.env"))
            );

            // 2. Read-only mode mounts parent repo ro while nested mirrored active worktree stays rw.
            let ro_res = runner::resolve_sandbox_mounts_full(
                &PolicyManifest::default(),
                &mk_opts(nested_wt.clone(), Some(GitParentRepoMount::ReadOnly), true),
                &nested_wt,
                EffectiveRootfsMode::Host,
                Some(&fake_home),
                &[],
                true,
            )
            .expect("resolve ro");
            assert!(
                ro_res
                    .host_binds
                    .iter()
                    .any(|b| b.guest_path == parent_str && b.read_only)
            );
            assert!(
                ro_res
                    .host_binds
                    .iter()
                    .any(|b| b.guest_path == nested_str && !b.read_only)
            );
            assert!(
                ro_res
                    .host_binds
                    .iter()
                    .any(|b| b.guest_path == format!("{parent_str}/.git/hooks") && b.read_only)
            );

            // 3. None mode omits parent repo mount while keeping /workspace/.git-common.
            let none_res = runner::resolve_sandbox_mounts_full(
                &PolicyManifest::default(),
                &mk_opts(nested_wt.clone(), Some(GitParentRepoMount::None), false),
                &nested_wt,
                EffectiveRootfsMode::Host,
                Some(&fake_home),
                &[],
                true,
            )
            .expect("resolve none");
            assert!(
                none_res
                    .host_binds
                    .iter()
                    .all(|b| b.guest_path != parent_str)
            );
            assert!(
                none_res
                    .host_binds
                    .iter()
                    .any(|b| b.guest_path == "/workspace/.git-common" && !b.read_only)
            );

            // 4. Kill-switch disables parent repo mount even when CLI passes rw.
            let ks_res = runner::resolve_sandbox_mounts_full(
                &PolicyManifest::default(),
                &mk_opts(
                    nested_wt.clone(),
                    Some(GitParentRepoMount::ReadWrite),
                    false,
                ),
                &nested_wt,
                EffectiveRootfsMode::Host,
                Some(&fake_home),
                &[],
                false,
            )
            .expect("resolve kill-switch");
            assert!(ks_res.host_binds.iter().all(|b| b.guest_path != parent_str));

            // 5. Bare repo (foo.git) is never mounted as a parent repo working tree.
            let bare = base.join("bare.git");
            let bare_wt_gitdir = bare.join("worktrees/bwt");
            let bare_wt = base.join("bwt");
            fs::create_dir_all(&bare_wt_gitdir).expect("mkdir bare wt gitdir");
            fs::create_dir_all(&bare_wt).expect("mkdir bare wt");
            fs::write(bare_wt_gitdir.join("commondir"), "../..\n").expect("write bare commondir");
            fs::write(
                bare_wt.join(".git"),
                format!("gitdir: {}\n", bare_wt_gitdir.display()),
            )
            .expect("write bare .git");
            let bare_ws = runner::resolve_workspace_git(&bare_wt, Some(&fake_home), true)
                .expect("resolve bare wt");
            assert!(bare_ws.parent_repo_host_root.is_none());

            // 6. Parent repo at $HOME or inside forbidden ~/.config/gshell is never mounted.
            let home_git = fake_home.join(".git/worktrees/hw");
            let home_wt = base.join("hw");
            fs::create_dir_all(&home_git).expect("mkdir home wt gitdir");
            fs::create_dir_all(&home_wt).expect("mkdir home wt");
            fs::write(home_git.join("commondir"), "../..\n").expect("write home commondir");
            fs::write(
                home_wt.join(".git"),
                format!("gitdir: {}\n", home_git.display()),
            )
            .expect("write home .git");
            let home_res = runner::resolve_sandbox_mounts_full(
                &PolicyManifest::default(),
                &mk_opts(home_wt.clone(), Some(GitParentRepoMount::ReadWrite), false),
                &home_wt,
                EffectiveRootfsMode::Host,
                Some(&fake_home),
                &[],
                true,
            )
            .expect("resolve home parent");
            assert!(
                home_res
                    .host_binds
                    .iter()
                    .all(|b| b.guest_path != fake_home.to_string_lossy())
            );

            let secret_repo = fake_home.join(".config/gshell");
            let secret_git = secret_repo.join(".git/worktrees/sw");
            let secret_wt = base.join("sw");
            fs::create_dir_all(&secret_git).expect("mkdir secret wt gitdir");
            fs::create_dir_all(&secret_wt).expect("mkdir secret wt");
            fs::write(secret_git.join("commondir"), "../..\n").expect("write secret commondir");
            fs::write(
                secret_wt.join(".git"),
                format!("gitdir: {}\n", secret_git.display()),
            )
            .expect("write secret .git");
            let secret_res = runner::resolve_sandbox_mounts_full(
                &PolicyManifest::default(),
                &mk_opts(
                    secret_wt.clone(),
                    Some(GitParentRepoMount::ReadWrite),
                    false,
                ),
                &secret_wt,
                EffectiveRootfsMode::Host,
                Some(&fake_home),
                &[],
                true,
            )
            .expect("resolve secret parent");
            assert!(
                secret_res
                    .host_binds
                    .iter()
                    .all(|b| b.guest_path != secret_repo.to_string_lossy())
            );

            let _ = fs::remove_dir_all(&base);
        }
    }
}
