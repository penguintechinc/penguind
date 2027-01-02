//! Pure-std in-sandbox PID-1 init and local `/proc`-attributing `CONNECT` bridge.
//!
//! Supports `--bridge-only` sidecar mode and default PID-1 init mode, which
//! scrubs `GSHELL_HMAC_SECRET` from the child environment before spawning the agent.

#[cfg(unix)]
mod bridge;
#[cfg(unix)]
mod proc_ident;
#[cfg(unix)]
mod secure_channel;

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("gshell-guest: only supported inside the Linux/gVisor sandbox");
    std::process::ExitCode::FAILURE
}

#[cfg(unix)]
fn main() {
    unix_main::main();
}

#[cfg(unix)]
mod unix_main {
    use crate::{bridge, secure_channel};

    use bridge::{BridgeConfig, McpLocalBridgeConfig, UpstreamTarget};
    use std::env;
    use std::fs;
    use std::io::{self, Read, Write};
    use std::net::{Shutdown, TcpStream};
    use std::os::unix::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::process::{self, Command};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    const SIGHUP_NUM: i32 = 1;
    const SIGINT_NUM: i32 = 2;
    const SIGQUIT_NUM: i32 = 3;
    const SIGTERM_NUM: i32 = 15;
    #[cfg(target_os = "macos")]
    const SIGCONT_NUM: i32 = 19;
    #[cfg(not(target_os = "macos"))]
    const SIGCONT_NUM: i32 = 18;
    const SIGTTIN_NUM: i32 = 21;
    const SIGTTOU_NUM: i32 = 22;
    const SIGWINCH_NUM: i32 = 28;
    const SIG_DFL_HANDLER: usize = 0;
    const SIG_IGN_HANDLER: usize = 1;
    const GUEST_CLAUDE_JSON_SEED: &str = "/run/gshell/claude.json.seed";
    const GUEST_GITCONFIG_SEED: &str = "/run/gshell/gitconfig.seed";
    const GUEST_KUBECONFIG_SEED: &str = "/run/gshell/kubeconfig.seed";
    const GUEST_KUBECONFIG_LIVE_SEED: &str = "/run/gshell/kube-seed/kubeconfig.seed";
    const GUEST_KUBECONFIG_LIVE_DIR: &str = "/run/gshell/kube-seed";
    const GUEST_KUBE_PORT_PLACEHOLDER: &str = "__GSHELL_KUBE_PORT__";
    const GUEST_GIT_SIGN_TRAMPOLINE: &str = "/run/gshell/gshell-git-sign";
    const GUEST_GIT_CRED_TRAMPOLINE: &str = "/run/gshell/gshell-git-cred";
    const GUEST_SESSION_ENV_PATH: &str = "/run/gshell/session-env";
    const GUEST_PERSIST_READY_PATH: &str = "/run/gshell/persist-ready";
    const WNOHANG: i32 = 1;
    const MAX_GIT_SIGN_PAYLOAD_BYTES: usize = 256 * 1024;
    const MAX_GIT_SIGN_HEADER_BYTES: usize = 256;

    static CHILD_PID: AtomicI32 = AtomicI32::new(0);
    static PERSIST_SHUTDOWN: AtomicBool = AtomicBool::new(false);

    #[allow(unsafe_code)] // POSIX FFI bindings for PID-1 init signal forwarding, TTY pgrp control, and child reaping.
    unsafe extern "C" {
        fn signal(sig: i32, handler: usize) -> usize;
        fn kill(pid: i32, sig: i32) -> i32;
        fn setpgid(pid: i32, pgid: i32) -> i32;
        fn getpid() -> i32;
        fn isatty(fd: i32) -> i32;
        fn tcsetpgrp(fd: i32, pgrp: i32) -> i32;
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    }

    /// Async-signal-safe shutdown handler for `--persist-init` keepalive loop.
    extern "C" fn handle_persist_shutdown(_sig: i32) {
        PERSIST_SHUTDOWN.store(true, Ordering::SeqCst);
    }

    /// Async-signal-safe handler forwarding terminal and shutdown signals to the child process group.
    ///
    /// Signals `-CHILD_PID` first so descendants behind wrappers such as `dbus-run-session`
    /// receive `SIGWINCH`, `SIGINT`, and `SIGTERM`, falling back to direct `CHILD_PID` signaling.
    #[allow(unsafe_code)] // Calls async-signal-safe kill(2) to forward signals to the supervised child process group.
    extern "C" fn forward_signal_handler(sig: i32) {
        let pid = CHILD_PID.load(Ordering::SeqCst);
        if pid > 0 {
            unsafe {
                if kill(-pid, sig) != 0 {
                    let _ = kill(pid, sig);
                }
            }
        }
    }

    /// Installs signal forwarding handlers for PID-1 init mode and ignores job-control stops.
    ///
    /// Ensures resize and shutdown signals propagate cleanly to the supervised agent
    /// process group while letting PID 1 call `tcsetpgrp` without receiving `SIGTTOU`.
    #[allow(unsafe_code)] // Installs POSIX signal(2) handlers required for PID-1 forwarding and TTY control.
    fn install_signal_handlers() {
        let handler_addr = forward_signal_handler as *const () as usize;
        unsafe {
            for sig in [
                SIGHUP_NUM,
                SIGINT_NUM,
                SIGQUIT_NUM,
                SIGTERM_NUM,
                SIGCONT_NUM,
                SIGWINCH_NUM,
            ] {
                let _ = signal(sig, handler_addr);
            }
            let _ = signal(SIGTTIN_NUM, SIG_IGN_HANDLER);
            let _ = signal(SIGTTOU_NUM, SIG_IGN_HANDLER);
        }
    }

    /// Resets forwarded and job-control signal dispositions to `SIG_DFL` before child `exec`.
    ///
    /// Strictly async-signal-safe so `SIG_IGN` on `SIGTTIN`/`SIGTTOU` never leaks into the agent.
    #[allow(unsafe_code)] // Resets signal(2) dispositions to SIG_DFL in pre_exec without heap allocation.
    unsafe fn reset_child_signal_handlers() {
        for sig in [
            SIGHUP_NUM,
            SIGINT_NUM,
            SIGQUIT_NUM,
            SIGTERM_NUM,
            SIGCONT_NUM,
            SIGWINCH_NUM,
            SIGTTIN_NUM,
            SIGTTOU_NUM,
        ] {
            unsafe {
                let _ = signal(sig, SIG_DFL_HANDLER);
            }
        }
    }

    /// Parsed CLI mode for `gshell-guest`.
    ///
    /// Represents either standalone proxy bridge mode or PID-1 init wrapper mode.
    #[derive(Debug, PartialEq, Eq)]
    enum GuestMode {
        /// Dedicated HTTP `CONNECT` attribution bridge (`--bridge-only`).
        BridgeOnly {
            /// Loopback listen socket address (`127.0.0.1:<port>`).
            listen: String,
            /// Upstream host proxy endpoint (UDS or TCP).
            upstream: UpstreamTarget,
            /// Sandbox identifier injected into signed headers.
            sandbox_id: String,
        },
        /// Stdio-to-loopback TCP forwarder for host-side MCP bridges (`--mcp-stdio`).
        McpStdio {
            /// Optional loopback `host:port` override.
            addr: Option<String>,
            /// Optional declarative server name selecting through the multiplexed MCP gateway.
            server: Option<String>,
        },
        /// Host-side git commit/tag signing proxy client (`--git-sign [args...]`).
        GitSign {
            /// Raw arguments passed by git (`gpg.program` / `gpg.ssh.program`).
            args: Vec<String>,
        },
        /// Host-side HTTPS git credential proxy client (`--git-credential [args...]`).
        GitCred {
            /// Raw arguments passed by git (`get`, `store`, or `erase`).
            args: Vec<String>,
        },
        /// Host-side Orca bot MCP execution client (`--orca-bot-mcp [args...]`).
        OrcaBotMcp {
            /// Raw arguments passed by the guest Orca trampoline (`mcp connect|exec ...`).
            args: Vec<String>,
        },
        /// PID-1 keepalive mode for reusable persistent sandboxes (`--persist-init`).
        PersistInit,
        /// Per-invocation child launcher run via `runsc exec` (`--exec-child`).
        ExecChild {
            /// Optional working directory to `chdir` into before spawning `cmd`.
            workdir: Option<PathBuf>,
            /// Target command executable to spawn inside the sandbox.
            cmd: String,
            /// Positional arguments passed to `cmd`.
            args: Vec<String>,
        },
        /// PID-1 init mode spawning the bridge in-process before running `cmd`.
        Init {
            /// Optional working directory to `chdir` into before spawning `cmd`.
            workdir: Option<PathBuf>,
            /// Target command executable to spawn inside the sandbox.
            cmd: String,
            /// Positional arguments passed to `cmd`.
            args: Vec<String>,
        },
    }

    /// Parses command-line arguments into either `BridgeOnly` or `Init` mode.
    ///
    /// Rejects unknown flags, conflicting upstream transports, or empty command
    /// invocations with explicit usage errors.
    fn parse_args<I>(args: I) -> Result<GuestMode, String>
    where
        I: IntoIterator<Item = String>,
    {
        let raw: Vec<String> = args.into_iter().collect();
        if raw.first().map(String::as_str) == Some("--git-sign") {
            return Ok(GuestMode::GitSign {
                args: raw[1..].to_vec(),
            });
        }
        if raw.first().map(String::as_str) == Some("--git-credential") {
            return Ok(GuestMode::GitCred {
                args: raw[1..].to_vec(),
            });
        }
        if raw.first().map(String::as_str) == Some("--orca-bot-mcp") {
            return Ok(GuestMode::OrcaBotMcp {
                args: raw[1..].to_vec(),
            });
        }
        if raw.len() == 1 && raw[0] == "--persist-init" {
            return Ok(GuestMode::PersistInit);
        }
        if raw.first().map(String::as_str) == Some("--persist-init") {
            return Err(format!(
                "unexpected arguments for --persist-init\n{}",
                usage_text()
            ));
        }
        if raw.first().map(String::as_str) == Some("--exec-child") {
            let mut workdir: Option<PathBuf> = None;
            let mut cmd_parts: Vec<String> = Vec::new();
            let mut i = 1;
            let mut after_sep = false;
            while i < raw.len() {
                if after_sep {
                    cmd_parts.push(raw[i].clone());
                    i += 1;
                    continue;
                }
                match raw[i].as_str() {
                    "--" => after_sep = true,
                    "--workdir" => {
                        i += 1;
                        workdir =
                            Some(PathBuf::from(raw.get(i).cloned().ok_or_else(|| {
                                "--workdir requires a directory".to_string()
                            })?));
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!(
                            "unknown flag in --exec-child mode: {flag}\n{}",
                            usage_text()
                        ));
                    }
                    _ => {
                        cmd_parts.extend(raw[i..].iter().cloned());
                        break;
                    }
                }
                i += 1;
            }
            if cmd_parts.is_empty() {
                return Err(format!(
                    "missing command for --exec-child\n{}",
                    usage_text()
                ));
            }
            let cmd = cmd_parts.remove(0);
            return Ok(GuestMode::ExecChild {
                workdir,
                cmd,
                args: cmd_parts,
            });
        }
        if raw.iter().any(|a| a == "-h" || a == "--help") {
            return Err(usage_text());
        }

        let is_bridge_only = raw.iter().any(|a| a == "--bridge-only");
        if is_bridge_only {
            let mut listen: Option<String> = None;
            let mut upstream_uds: Option<PathBuf> = None;
            let mut upstream_tcp: Option<String> = None;
            let mut sandbox_id: Option<String> = None;

            let mut i = 0;
            while i < raw.len() {
                match raw[i].as_str() {
                    "--bridge-only" => {}
                    "--listen" => {
                        i += 1;
                        listen = Some(
                            raw.get(i)
                                .cloned()
                                .ok_or_else(|| "--listen requires an argument".to_string())?,
                        );
                    }
                    "--upstream-uds" => {
                        i += 1;
                        upstream_uds =
                            Some(PathBuf::from(raw.get(i).cloned().ok_or_else(|| {
                                "--upstream-uds requires a path".to_string()
                            })?));
                    }
                    "--upstream-tcp" => {
                        i += 1;
                        upstream_tcp = Some(
                            raw.get(i)
                                .cloned()
                                .ok_or_else(|| "--upstream-tcp requires host:port".to_string())?,
                        );
                    }
                    "--sandbox-id" => {
                        i += 1;
                        sandbox_id = Some(
                            raw.get(i)
                                .cloned()
                                .ok_or_else(|| "--sandbox-id requires a value".to_string())?,
                        );
                    }
                    other => return Err(format!("unknown flag in --bridge-only mode: {other}")),
                }
                i += 1;
            }

            let listen =
                listen.ok_or_else(|| "--listen is required with --bridge-only".to_string())?;
            let sandbox_id = sandbox_id
                .ok_or_else(|| "--sandbox-id is required with --bridge-only".to_string())?;
            let upstream = match (upstream_uds, upstream_tcp) {
                (Some(p), None) => UpstreamTarget::Uds(p),
                (None, Some(t)) => UpstreamTarget::Tcp(t),
                (Some(_), Some(_)) => {
                    return Err("pass only one of --upstream-uds or --upstream-tcp".to_string());
                }
                (None, None) => {
                    return Err("one of --upstream-uds or --upstream-tcp is required".to_string());
                }
            };
            return Ok(GuestMode::BridgeOnly {
                listen,
                upstream,
                sandbox_id,
            });
        }

        if raw.iter().any(|a| a == "--mcp-stdio") {
            let mut addr: Option<String> = None;
            let mut server: Option<String> = None;
            let mut i = 0;
            while i < raw.len() {
                match raw[i].as_str() {
                    "--mcp-stdio" => {}
                    "--addr" => {
                        i += 1;
                        addr = Some(
                            raw.get(i)
                                .cloned()
                                .ok_or_else(|| "--addr requires host:port".to_string())?,
                        );
                    }
                    "--server" => {
                        i += 1;
                        let name = raw
                            .get(i)
                            .cloned()
                            .ok_or_else(|| "--server requires a server name".to_string())?;
                        if !is_valid_mcp_server_name(&name) {
                            return Err(format!("invalid MCP server name '{name}'"));
                        }
                        server = Some(name);
                    }
                    other => return Err(format!("unknown flag in --mcp-stdio mode: {other}")),
                }
                i += 1;
            }
            return Ok(GuestMode::McpStdio { addr, server });
        }

        let mut workdir: Option<PathBuf> = None;
        let mut cmd_parts: Vec<String> = Vec::new();
        let mut i = 0;
        let mut after_sep = false;
        while i < raw.len() {
            if after_sep {
                cmd_parts.push(raw[i].clone());
                i += 1;
                continue;
            }
            match raw[i].as_str() {
                "--" => {
                    after_sep = true;
                }
                "--workdir" => {
                    i += 1;
                    workdir =
                        Some(PathBuf::from(raw.get(i).cloned().ok_or_else(|| {
                            "--workdir requires a directory".to_string()
                        })?));
                }
                flag if flag.starts_with('-') => {
                    return Err(format!("unknown flag: {flag}\n{}", usage_text()));
                }
                _ => {
                    cmd_parts.extend(raw[i..].iter().cloned());
                    break;
                }
            }
            i += 1;
        }

        if cmd_parts.is_empty() {
            return Err(format!("missing command to execute\n{}", usage_text()));
        }
        let cmd = cmd_parts.remove(0);
        Ok(GuestMode::Init {
            workdir,
            cmd,
            args: cmd_parts,
        })
    }

    /// Returns concise CLI usage help for `gshell-guest`.
    ///
    /// Printed on `--help` or invalid command-line invocations.
    fn usage_text() -> String {
        "Usage:\n  gshell-guest [--workdir <dir>] -- <cmd> [args...]\n  gshell-guest --persist-init\n  gshell-guest --exec-child [--workdir <dir>] -- <cmd> [args...]\n  gshell-guest --bridge-only --listen 127.0.0.1:<port> (--upstream-uds <path> | --upstream-tcp <host:port>) --sandbox-id <id>\n  gshell-guest --mcp-stdio [--addr 127.0.0.1:<port>] [--server <name>]\n  gshell-guest --git-sign [git-gpg-or-ssh-args...]".to_string()
    }

    /// Reads a required non-empty environment variable or fails loudly.
    ///
    /// Used for `GSHELL_HMAC_SECRET` and `GSHELL_SANDBOX_ID` so missing credentials
    /// never result in unsigned or unauthenticated fallback behavior.
    fn require_env(name: &str) -> Result<String, String> {
        let val = env::var(name).map_err(|_| format!("missing required env var {name}"))?;
        if val.is_empty() {
            return Err(format!("required env var {name} must not be empty"));
        }
        Ok(val)
    }

    /// Resolves the upstream proxy transport from `GSHELL_UPSTREAM_UDS` / `GSHELL_UPSTREAM_TCP`.
    ///
    /// Requires exactly one non-empty upstream environment variable in init mode.
    fn upstream_from_env() -> Result<UpstreamTarget, String> {
        let uds = env::var("GSHELL_UPSTREAM_UDS")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let tcp = env::var("GSHELL_UPSTREAM_TCP")
            .ok()
            .filter(|s| !s.trim().is_empty());
        match (uds, tcp) {
            (Some(p), None) => Ok(UpstreamTarget::Uds(PathBuf::from(p))),
            (None, Some(t)) => Ok(UpstreamTarget::Tcp(t)),
            (Some(_), Some(_)) => Err(
                "both GSHELL_UPSTREAM_UDS and GSHELL_UPSTREAM_TCP are set; expected exactly one"
                    .to_string(),
            ),
            (None, None) => {
                Err("neither GSHELL_UPSTREAM_UDS nor GSHELL_UPSTREAM_TCP is set".to_string())
            }
        }
    }

    /// Resolves the optional MCP upstream transport from `GSHELL_MCP_UPSTREAM_UDS`/`TCP`.
    ///
    /// Returns `Ok(None)` when neither variable is set and fails loudly if both are set.
    fn mcp_upstream_from_env() -> Result<Option<UpstreamTarget>, String> {
        mcp_upstream_from_values(
            env::var("GSHELL_MCP_UPSTREAM_UDS").ok().as_deref(),
            env::var("GSHELL_MCP_UPSTREAM_TCP").ok().as_deref(),
        )
    }

    /// Resolves the optional multiplexed MCP gateway upstream from `GSHELL_MCP_GATEWAY_UPSTREAM_*`.
    fn mcp_gateway_upstream_from_env() -> Result<Option<UpstreamTarget>, String> {
        mcp_upstream_from_values(
            env::var("GSHELL_MCP_GATEWAY_UPSTREAM_UDS").ok().as_deref(),
            env::var("GSHELL_MCP_GATEWAY_UPSTREAM_TCP").ok().as_deref(),
        )
    }

    /// Resolves the optional host git-sign proxy upstream from `GSHELL_GIT_SIGN_UPSTREAM_*`.
    fn git_sign_upstream_from_env() -> Result<Option<UpstreamTarget>, String> {
        mcp_upstream_from_values(
            env::var("GSHELL_GIT_SIGN_UPSTREAM_UDS").ok().as_deref(),
            env::var("GSHELL_GIT_SIGN_UPSTREAM_TCP").ok().as_deref(),
        )
    }

    /// Resolves the optional host git credential proxy upstream from `GSHELL_GIT_CRED_UPSTREAM_*`.
    fn git_cred_upstream_from_env() -> Result<Option<UpstreamTarget>, String> {
        mcp_upstream_from_values(
            env::var("GSHELL_GIT_CRED_UPSTREAM_UDS").ok().as_deref(),
            env::var("GSHELL_GIT_CRED_UPSTREAM_TCP").ok().as_deref(),
        )
    }

    /// Resolves the optional host Kubernetes API proxy upstream from `GSHELL_KUBE_UPSTREAM_*`.
    fn kube_upstream_from_env() -> Result<Option<UpstreamTarget>, String> {
        mcp_upstream_from_values(
            env::var("GSHELL_KUBE_UPSTREAM_UDS").ok().as_deref(),
            env::var("GSHELL_KUBE_UPSTREAM_TCP").ok().as_deref(),
        )
    }

    /// Resolves the optional host Orca bot RPC proxy upstream from `GSHELL_ORCA_BOT_RPC_UPSTREAM_*`.
    fn orca_bot_rpc_upstream_from_env() -> Result<Option<UpstreamTarget>, String> {
        mcp_upstream_from_values(
            env::var("GSHELL_ORCA_BOT_RPC_UPSTREAM_UDS").ok().as_deref(),
            env::var("GSHELL_ORCA_BOT_RPC_UPSTREAM_TCP").ok().as_deref(),
        )
    }

    /// Resolves the optional host Orca bot MCP bridge upstream from `GSHELL_ORCA_BOT_MCP_UPSTREAM_*`.
    fn orca_bot_mcp_upstream_from_env() -> Result<Option<UpstreamTarget>, String> {
        mcp_upstream_from_values(
            env::var("GSHELL_ORCA_BOT_MCP_UPSTREAM_UDS").ok().as_deref(),
            env::var("GSHELL_ORCA_BOT_MCP_UPSTREAM_TCP").ok().as_deref(),
        )
    }

    /// Escapes a string as a POSIX single-quoted literal.
    fn sh_single_quote(s: &str) -> String {
        format!("'{}'", s.replace('\'', "'\\''"))
    }

    /// Escapes a string for embedding inside a JSON double-quoted string literal.
    fn json_escape(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out
    }

    /// Prepends `bin_dir` to a `PATH`-formatted string without introducing duplicate leading segments.
    fn prepend_path(existing: Option<std::ffi::OsString>, bin_dir: &Path) -> String {
        let bin_str = bin_dir.to_string_lossy();
        match existing.and_then(|v| v.into_string().ok()) {
            Some(cur) if !cur.is_empty() => {
                if cur.split(':').next() == Some(bin_str.as_ref()) {
                    cur
                } else {
                    format!("{bin_str}:{cur}")
                }
            }
            _ => bin_str.into_owned(),
        }
    }

    /// Computes a collision-free per-sandbox Orca bot directory under temp storage,
    /// keeping `<dir>/sock/orca.sock` comfortably under Unix `sun_path` limits.
    #[allow(unsafe_code)] // Calls POSIX getpid(2) only as fallback temp-dir suffix when sandbox_id has no alnum chars.
    fn orca_bot_root_dir(sandbox_id: &str) -> PathBuf {
        let short: String = sandbox_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(12)
            .collect();
        let suffix = if short.is_empty() {
            format!("{}", unsafe { getpid() })
        } else {
            short
        };
        let candidate = env::temp_dir().join(format!("gshell-orca-bot-{suffix}"));
        if candidate
            .join("sock")
            .join("orca.sock")
            .to_string_lossy()
            .len()
            <= 95
        {
            candidate
        } else {
            PathBuf::from(format!("/tmp/gb-{suffix}"))
        }
    }

    /// Writes `0600` synthetic `<userdata_dir>/orca-runtime.json` pointing at the guest proxy socket.
    fn write_orca_bot_runtime_json(
        userdata_dir: &Path,
        runtime_id: &str,
        sock_path: &Path,
    ) -> Result<PathBuf, String> {
        use std::os::unix::fs::PermissionsExt;

        fs::create_dir_all(userdata_dir)
            .map_err(|e| format!("failed creating {}: {e}", userdata_dir.display()))?;
        fs::set_permissions(userdata_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed chmod 0700 {}: {e}", userdata_dir.display()))?;
        let path = userdata_dir.join("orca-runtime.json");
        let body = format!(
            "{{\"runtimeId\":\"{}\",\"pid\":1,\"authToken\":\"gshell-orca-bot-proxy\",\"transports\":[{{\"kind\":\"unix\",\"endpoint\":\"{}\"}}]}}\n",
            json_escape(runtime_id),
            json_escape(&sock_path.to_string_lossy()),
        );
        fs::write(&path, body.as_bytes())
            .map_err(|e| format!("failed writing {}: {e}", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed chmod 0600 {}: {e}", path.display()))?;
        Ok(path)
    }

    /// Writes the `0755` guest `orca` trampoline script redirecting `mcp connect|exec` to host bridge.
    fn write_orca_bot_trampoline(
        bin_dir: &Path,
        userdata_dir: &Path,
        guest_bin: &Path,
    ) -> Result<PathBuf, String> {
        use std::os::unix::fs::PermissionsExt;

        fs::create_dir_all(bin_dir)
            .map_err(|e| format!("failed creating {}: {e}", bin_dir.display()))?;
        fs::set_permissions(bin_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed chmod 0700 {}: {e}", bin_dir.display()))?;
        let trampoline = bin_dir.join("orca");
        let guest_q = sh_single_quote(&guest_bin.to_string_lossy());
        let tramp_q = sh_single_quote(&trampoline.to_string_lossy());
        let udp_q = sh_single_quote(&userdata_dir.to_string_lossy());
        let script = format!(
            "#!/bin/sh\nset -eu\nif [ \"${{1:-}}\" = \"mcp\" ] && {{ [ \"${{2:-}}\" = \"connect\" ] || [ \"${{2:-}}\" = \"exec\" ]; }}; then\n  exec {guest_q} --orca-bot-mcp \"$@\"\nfi\nexport ORCA_CLI_HANDOFF={tramp_q}\nexport ORCA_USER_DATA_PATH={udp_q}\nif [ -n \"${{ORCA_RUNTIME_SOURCE_PROFILE_PATH:-}}\" ]; then\n  export ORCA_RUNTIME_SOURCE_PROFILE_PATH={udp_q}\nfi\nexec \"${{GSHELL_ORCA_REAL_CLI:-/opt/Orca/resources/bin/orca-ide}}\" \"$@\"\n"
        );
        fs::write(&trampoline, script.as_bytes())
            .map_err(|e| format!("failed writing {}: {e}", trampoline.display()))?;
        fs::set_permissions(&trampoline, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("failed chmod 0755 {}: {e}", trampoline.display()))?;
        Ok(trampoline)
    }

    #[derive(Debug, PartialEq, Eq)]
    struct OrcaBotMcpArgs {
        mode: String,
        id: String,
        agent: String,
        workspace: Option<String>,
        outside_workspace: bool,
    }

    fn parse_orca_bot_mcp_args(raw: &[String]) -> Result<OrcaBotMcpArgs, String> {
        let mut i = 0usize;
        let mut mode = "connect".to_string();
        if raw.get(i).map(String::as_str) == Some("mcp") {
            i += 1;
            if let Some(sub) = raw.get(i).map(String::as_str)
                && (sub == "connect" || sub == "exec")
            {
                mode = sub.to_string();
                i += 1;
            }
        } else if let Some(sub) = raw.get(i).map(String::as_str)
            && (sub == "connect" || sub == "exec")
        {
            mode = sub.to_string();
            i += 1;
        }

        let mut id: Option<String> = None;
        let mut agent: Option<String> = None;
        let mut workspace: Option<String> = None;
        let mut outside_workspace = false;

        while i < raw.len() {
            let tok = raw[i].as_str();
            if tok == "--outside-workspace" {
                outside_workspace = true;
            } else if tok == "--id" {
                i += 1;
                id = Some(
                    raw.get(i)
                        .cloned()
                        .ok_or_else(|| "--id requires a value".to_string())?,
                );
            } else if let Some(v) = tok.strip_prefix("--id=") {
                id = Some(v.to_string());
            } else if tok == "--agent" {
                i += 1;
                agent = Some(
                    raw.get(i)
                        .cloned()
                        .ok_or_else(|| "--agent requires a value".to_string())?,
                );
            } else if let Some(v) = tok.strip_prefix("--agent=") {
                agent = Some(v.to_string());
            } else if tok == "--workspace" {
                i += 1;
                workspace = Some(
                    raw.get(i)
                        .cloned()
                        .ok_or_else(|| "--workspace requires a value".to_string())?,
                );
            } else if let Some(v) = tok.strip_prefix("--workspace=") {
                workspace = Some(v.to_string());
            } else if tok.starts_with('-') {
                return Err(format!("unknown flag for orca mcp {mode}: {tok}"));
            } else if id.is_none() {
                id = Some(tok.to_string());
            } else {
                return Err(format!("unexpected positional argument: {tok}"));
            }
            i += 1;
        }

        let id = id
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing MCP server id".to_string())?;
        let agent = agent
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing --agent value".to_string())?;
        Ok(OrcaBotMcpArgs {
            mode,
            id,
            agent,
            workspace,
            outside_workspace,
        })
    }

    fn run_orca_bot_mcp_with_addr(addr: &str, args: &[String]) -> Result<i32, String> {
        let parsed = parse_orca_bot_mcp_args(args)?;
        let mut stream = TcpStream::connect(addr)
            .map_err(|e| format!("failed connecting to orca-bot MCP bridge {addr}: {e}"))?;
        let _ = stream.set_nodelay(true);
        let ws_field = match &parsed.workspace {
            Some(w) => format!(",\"workspace\":\"{}\"", json_escape(w)),
            None => String::new(),
        };
        let req = format!(
            "{{\"mode\":\"{}\",\"id\":\"{}\",\"agent\":\"{}\"{},\"outside_workspace\":{}}}\n",
            json_escape(&parsed.mode),
            json_escape(&parsed.id),
            json_escape(&parsed.agent),
            ws_field,
            if parsed.outside_workspace {
                "true"
            } else {
                "false"
            }
        );
        stream
            .write_all(req.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| format!("failed sending orca-bot MCP header: {e}"))?;

        let status = read_line_bounded(&mut stream, 4096)?;
        if status != "OK" {
            return Err(format!("orca-bot MCP bridge rejected request: {status}"));
        }

        let mut wr = stream
            .try_clone()
            .map_err(|e| format!("failed cloning orca-bot MCP socket: {e}"))?;
        let stdin_thread = thread::spawn(move || {
            let mut stdin = io::stdin().lock();
            let _ = io::copy(&mut stdin, &mut wr);
            let _ = wr.shutdown(Shutdown::Write);
        });
        let mut stdout = io::stdout().lock();
        let _ = io::copy(&mut stream, &mut stdout);
        let _ = stdout.flush();
        drop(stdout);
        let _ = stdin_thread.join();
        Ok(0)
    }

    fn run_orca_bot_mcp(args: &[String]) -> Result<i32, String> {
        let addr = env::var("GSHELL_ORCA_BOT_MCP_LOCAL_ADDR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "GSHELL_ORCA_BOT_MCP_LOCAL_ADDR is not set".to_string())?;
        run_orca_bot_mcp_with_addr(&addr, args)
    }

    /// Atomically writes `<home_dir>/.kube/config` (`0600`) from the credential-free seed file.
    #[allow(unsafe_code)] // Calls POSIX getpid(2) to generate a unique temp filename for atomic kubeconfig writes.
    fn seed_guest_kubeconfig(
        home_dir: &Path,
        kubeconfig_seed: &Path,
        local_port: u16,
        debug: bool,
    ) -> Option<String> {
        use std::os::unix::fs::PermissionsExt;

        if !kubeconfig_seed.is_file() || !home_dir.is_dir() {
            return None;
        }
        let raw = match fs::read_to_string(kubeconfig_seed) {
            Ok(s) => s,
            Err(err) => {
                if debug {
                    eprintln!(
                        "gshell-guest: warning: failed to read {}: {err}",
                        kubeconfig_seed.display()
                    );
                }
                return None;
            }
        };
        let rendered = raw.replace(GUEST_KUBE_PORT_PLACEHOLDER, &local_port.to_string());
        let kube_dir = home_dir.join(".kube");
        if let Err(err) = fs::create_dir_all(&kube_dir) {
            if debug {
                eprintln!(
                    "gshell-guest: warning: failed to create {}: {err}",
                    kube_dir.display()
                );
            }
            return None;
        }
        let _ = fs::set_permissions(&kube_dir, fs::Permissions::from_mode(0o700));
        let dst = kube_dir.join("config");
        let tmp = kube_dir.join(format!(".config.tmp.{}", unsafe { getpid() }));
        if let Err(err) = fs::write(&tmp, rendered.as_bytes()) {
            if debug {
                eprintln!(
                    "gshell-guest: warning: failed to write {}: {err}",
                    tmp.display()
                );
            }
            return None;
        }
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        if let Err(err) = fs::rename(&tmp, &dst) {
            let _ = fs::remove_file(&tmp);
            if debug {
                eprintln!(
                    "gshell-guest: warning: failed to rename {} to {}: {err}",
                    tmp.display(),
                    dst.display()
                );
            }
            return None;
        }
        let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o600));
        Some(dst.to_string_lossy().into_owned())
    }

    /// Polls the read-only live kubeconfig seed directory and refreshes `<home>/.kube/config`.
    struct KubeSeedWatcher {
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl KubeSeedWatcher {
        fn spawn(home_dir: PathBuf, seed_path: PathBuf, local_port: u16, debug: bool) -> Self {
            let stop = Arc::new(AtomicBool::new(false));
            let stop_t = Arc::clone(&stop);
            let stamp_of = |p: &Path| -> Option<(Option<std::time::SystemTime>, u64)> {
                fs::metadata(p).ok().map(|m| (m.modified().ok(), m.len()))
            };
            let mut last_stamp = stamp_of(&seed_path);
            let handle = thread::spawn(move || {
                while !stop_t.load(Ordering::SeqCst) {
                    for _ in 0..20 {
                        if stop_t.load(Ordering::SeqCst) {
                            return;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                    let next_stamp = stamp_of(&seed_path);
                    if next_stamp.is_some()
                        && next_stamp != last_stamp
                        && seed_guest_kubeconfig(&home_dir, &seed_path, local_port, debug).is_some()
                    {
                        last_stamp = next_stamp;
                    }
                }
            });
            Self {
                stop,
                handle: Some(handle),
            }
        }
    }

    impl Drop for KubeSeedWatcher {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    /// Reads an ASCII newline-terminated header line bounded to `max_bytes`.
    fn read_line_bounded<R: Read>(reader: &mut R, max_bytes: usize) -> Result<String, String> {
        let mut out = Vec::with_capacity(64);
        let mut byte = [0u8; 1];
        loop {
            match reader.read(&mut byte) {
                Ok(0) => break,
                Ok(1) => {
                    if byte[0] == b'\n' {
                        break;
                    }
                    if out.len() >= max_bytes {
                        return Err("git-sign response header exceeded limit".to_string());
                    }
                    out.push(byte[0]);
                }
                Ok(_) => unreachable!(),
                Err(err) => return Err(format!("failed reading git-sign header: {err}")),
            }
        }
        String::from_utf8(out).map_err(|_| "non-UTF8 git-sign response header".to_string())
    }

    /// Reads up to `limit` bytes, failing loudly if the input exceeds `limit`.
    fn read_to_vec_bounded<R: Read>(
        reader: &mut R,
        limit: usize,
        label: &str,
    ) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if out.len() + n > limit {
                        return Err(format!("{label} exceeded {limit} byte limit"));
                    }
                    out.extend_from_slice(&chunk[..n]);
                }
                Err(err) => return Err(format!("failed reading {label}: {err}")),
            }
        }
        Ok(out)
    }

    /// Parsed git-sign CLI invocation restricting use strictly to commit/tag signing.
    #[derive(Debug, PartialEq, Eq)]
    enum GitSignInvocation {
        /// OpenPGP commit/tag detached ASCII-armored signing (stdin -> stdout + stderr).
        OpenPgp,
        /// SSH commit/tag signing (`-Y sign -n git ... <file>` -> `<file>.sig`).
        Ssh { payload_path: PathBuf },
    }

    /// Validates raw `gpg` / `ssh-keygen` args passed by git and permits signing only.
    fn classify_git_sign_args(args: &[String]) -> Result<GitSignInvocation, String> {
        let has_y = args.iter().any(|a| a == "-Y");
        if has_y {
            let mut op: Option<&str> = None;
            let mut ns: Option<&str> = None;
            let mut last_positional: Option<&str> = None;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "-Y" => {
                        i += 1;
                        op = args.get(i).map(String::as_str);
                    }
                    "-n" => {
                        i += 1;
                        ns = args.get(i).map(String::as_str);
                    }
                    "-f" | "-O" | "-P" | "-r" | "-s" => {
                        i += 1;
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!(
                            "git-sign proxy rejected unsupported SSH flag '{flag}'"
                        ));
                    }
                    pos => {
                        last_positional = Some(pos);
                    }
                }
                i += 1;
            }
            if op != Some("sign") || ns != Some("git") {
                return Err("git-sign proxy only permits '-Y sign -n git'".to_string());
            }
            let path = last_positional
                .ok_or_else(|| "git-sign SSH invocation missing payload file path".to_string())?;
            return Ok(GitSignInvocation::Ssh {
                payload_path: PathBuf::from(path),
            });
        }

        let mut has_detach = false;
        let mut has_sign = false;
        let mut has_armor = false;
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            match arg {
                "--verify"
                | "--decrypt"
                | "--export"
                | "--export-secret-keys"
                | "--list-keys"
                | "--list-secret-keys"
                | "--edit-key"
                | "--gen-key"
                | "--delete-key"
                | "--import"
                | "-d"
                | "-e"
                | "-c"
                | "-K"
                | "-k" => {
                    return Err(format!(
                        "git-sign proxy only permits git commit/tag signing (rejected '{arg}')"
                    ));
                }
                "--detach-sign" => has_detach = true,
                "--sign" => has_sign = true,
                "--armor" => has_armor = true,
                "--status-fd" | "-u" | "--local-user" => {
                    i += 1;
                }
                a if a.starts_with("--status-fd=") || a.starts_with("--local-user=") => {}
                a if a.starts_with("-u") && a.len() > 2 => {}
                a if a.starts_with('-') && !a.starts_with("--") && a.len() > 1 => {
                    for ch in a[1..].chars() {
                        match ch {
                            'b' => has_detach = true,
                            's' => has_sign = true,
                            'a' => has_armor = true,
                            'u' => {
                                if a.ends_with('u') {
                                    i += 1;
                                }
                                break;
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }

        if has_detach && has_sign && has_armor {
            Ok(GitSignInvocation::OpenPgp)
        } else {
            Err("git-sign proxy only permits git commit/tag signing".to_string())
        }
    }

    /// Executes a single git commit/tag signing request over `GSHELL_GIT_SIGN_LOCAL_ADDR`.
    fn run_git_sign(args: &[String]) -> Result<i32, String> {
        let invocation = classify_git_sign_args(args)?;
        let raw_addr = env::var("GSHELL_GIT_SIGN_LOCAL_ADDR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "missing GSHELL_GIT_SIGN_LOCAL_ADDR (git-sign proxy unavailable)".to_string()
            })?;
        let addr = validate_loopback_addr(&raw_addr)?;

        let (format, payload, sig_dest) = match invocation {
            GitSignInvocation::OpenPgp => {
                let stdin = io::stdin();
                let data =
                    read_to_vec_bounded(&mut stdin.lock(), MAX_GIT_SIGN_PAYLOAD_BYTES, "stdin")?;
                ("openpgp", data, None)
            }
            GitSignInvocation::Ssh { payload_path } => {
                let mut file = fs::File::open(&payload_path).map_err(|e| {
                    format!("failed opening payload {}: {e}", payload_path.display())
                })?;
                let data =
                    read_to_vec_bounded(&mut file, MAX_GIT_SIGN_PAYLOAD_BYTES, "payload file")?;
                let mut sig_os = payload_path.into_os_string();
                sig_os.push(".sig");
                ("ssh", data, Some(PathBuf::from(sig_os)))
            }
        };

        let mut stream = TcpStream::connect(&addr)
            .map_err(|e| format!("failed connecting to local git-sign bridge at {addr}: {e}"))?;
        let _ = stream.set_nodelay(true);

        let header = format!("GIT-SIGN-V1 {format} {}\n", payload.len());
        stream
            .write_all(header.as_bytes())
            .and_then(|_| stream.write_all(&payload))
            .and_then(|_| stream.flush())
            .map_err(|e| format!("failed sending git-sign request to {addr}: {e}"))?;
        let _ = stream.shutdown(Shutdown::Write);

        let resp_line = read_line_bounded(&mut stream, MAX_GIT_SIGN_HEADER_BYTES)?;
        if let Some(err_msg) = resp_line.strip_prefix("ERR ") {
            return Err(format!("git-sign rejected: {err_msg}"));
        }
        let Some(rest) = resp_line.strip_prefix("OK ") else {
            return Err(format!(
                "unexpected git-sign response: {}",
                if resp_line.is_empty() {
                    "EOF"
                } else {
                    &resp_line
                }
            ));
        };
        let mut parts = rest.split_whitespace();
        let sig_len: usize = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("invalid git-sign signature length in '{resp_line}'"))?;
        let status_len: usize = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("invalid git-sign status length in '{resp_line}'"))?;
        if sig_len > MAX_GIT_SIGN_PAYLOAD_BYTES || status_len > 64 * 1024 {
            return Err("git-sign response exceeded size limit".to_string());
        }

        let mut sig_bytes = vec![0u8; sig_len];
        stream
            .read_exact(&mut sig_bytes)
            .map_err(|e| format!("failed reading git-sign signature: {e}"))?;
        let mut status_bytes = vec![0u8; status_len];
        stream
            .read_exact(&mut status_bytes)
            .map_err(|e| format!("failed reading git-sign status: {e}"))?;

        if let Some(dest) = sig_dest {
            fs::write(&dest, &sig_bytes)
                .map_err(|e| format!("failed writing SSH signature {}: {e}", dest.display()))?;
        } else {
            if !status_bytes.is_empty() {
                let mut stderr = io::stderr().lock();
                stderr
                    .write_all(&status_bytes)
                    .and_then(|_| stderr.flush())
                    .map_err(|e| format!("failed writing git-sign status: {e}"))?;
            }
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(&sig_bytes)
                .and_then(|_| stdout.flush())
                .map_err(|e| format!("failed writing git-sign signature: {e}"))?;
        }
        Ok(0)
    }

    /// Writes the `0755` `/run/gshell/gshell-git-sign` trampoline invoking `gshell-guest --git-sign`.
    fn write_git_sign_trampoline(path: &Path, debug: bool) -> Option<String> {
        write_guest_trampoline(path, "--git-sign", "git-sign", debug)
    }

    /// Writes the `0755` `/run/gshell/gshell-git-cred` trampoline invoking `gshell-guest --git-credential`.
    fn write_git_cred_trampoline(path: &Path, debug: bool) -> Option<String> {
        write_guest_trampoline(path, "--git-credential", "git-cred", debug)
    }

    fn write_guest_trampoline(path: &Path, flag: &str, label: &str, debug: bool) -> Option<String> {
        use std::os::unix::fs::PermissionsExt;

        let exe = match env::current_exe() {
            Ok(p) => p,
            Err(err) => {
                if debug {
                    eprintln!(
                        "gshell-guest: warning: cannot resolve current_exe for {label}: {err}"
                    );
                }
                return None;
            }
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let exe_quoted = exe.to_string_lossy().replace('\'', "'\\''");
        let script = format!("#!/bin/sh\nexec '{exe_quoted}' {flag} \"$@\"\n");
        if let Err(err) = fs::write(path, script.as_bytes()) {
            if debug {
                eprintln!(
                    "gshell-guest: warning: failed writing {label} trampoline {}: {err}",
                    path.display()
                );
            }
            return None;
        }
        if let Err(err) = fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            && debug
        {
            eprintln!(
                "gshell-guest: warning: failed chmod 0755 on {}: {err}",
                path.display()
            );
        }
        Some(path.to_string_lossy().into_owned())
    }

    fn parse_git_cred_stdin(raw: &str) -> (Option<String>, Option<String>, Option<String>) {
        let mut protocol = None;
        let mut host = None;
        let mut path = None;
        for line in raw.lines() {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once('=') {
                match k {
                    "protocol" if !v.is_empty() => protocol = Some(v.to_string()),
                    "host" if !v.is_empty() => host = Some(v.to_string()),
                    "path" if !v.is_empty() => path = Some(v.to_string()),
                    _ => {}
                }
            }
        }
        (protocol, host, path)
    }

    fn json_find_value_start<'a>(json: &'a str, key: &str) -> Option<&'a str> {
        let needle = format!("\"{key}\"");
        let mut search = json;
        while let Some(pos) = search.find(&needle) {
            let after_key = &search[pos + needle.len()..];
            let trimmed = after_key.trim_start();
            if let Some(after_colon) = trimmed.strip_prefix(':') {
                return Some(after_colon.trim_start());
            }
            search = after_key;
        }
        None
    }

    fn json_extract_bool(json: &str, key: &str) -> Option<bool> {
        let val = json_find_value_start(json, key)?;
        if val.starts_with("true") {
            Some(true)
        } else if val.starts_with("false") {
            Some(false)
        } else {
            None
        }
    }

    fn json_extract_string(json: &str, key: &str) -> Option<String> {
        let val = json_find_value_start(json, key)?;
        let mut chars = val.chars();
        if chars.next()? != '"' {
            return None;
        }
        let mut out = String::new();
        while let Some(ch) = chars.next() {
            match ch {
                '"' => return Some(out),
                '\\' => match chars.next()? {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let mut hex = String::with_capacity(4);
                        for _ in 0..4 {
                            hex.push(chars.next()?);
                        }
                        let code = u16::from_str_radix(&hex, 16).ok()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if chars.next()? != '\\' || chars.next()? != 'u' {
                                return None;
                            }
                            let mut hex2 = String::with_capacity(4);
                            for _ in 0..4 {
                                hex2.push(chars.next()?);
                            }
                            let low = u16::from_str_radix(&hex2, 16).ok()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return None;
                            }
                            let combined =
                                0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            out.push(char::from_u32(combined)?);
                        } else {
                            out.push(char::from_u32(code as u32)?);
                        }
                    }
                    _ => return None,
                },
                c => out.push(c),
            }
        }
        None
    }

    fn run_git_cred_with_addr(
        addr: &str,
        args: &[String],
        stdin_raw: &str,
    ) -> Result<Option<String>, String> {
        let action = args.first().map(String::as_str).unwrap_or("");
        match action {
            "store" | "erase" => return Ok(None),
            "get" => {}
            other => {
                return Err(format!(
                    "unsupported git credential action '{other}' (expected get, store, or erase)"
                ));
            }
        }
        let (protocol, host, path) = parse_git_cred_stdin(stdin_raw);
        let protocol =
            protocol.ok_or_else(|| "git credential request missing protocol".to_string())?;
        if !protocol.eq_ignore_ascii_case("https") {
            return Err(format!(
                "git credential proxy only permits https protocol (got '{protocol}')"
            ));
        }
        let host = host.ok_or_else(|| "git credential request missing host".to_string())?;
        let path_field = match path {
            Some(p) => format!(",\"path\":\"{}\"", json_escape(&p)),
            None => String::new(),
        };
        let req = format!(
            "{{\"action\":\"get\",\"protocol\":\"https\",\"host\":\"{}\"{}}}\n",
            json_escape(&host),
            path_field
        );
        let mut stream = TcpStream::connect(addr)
            .map_err(|e| format!("failed connecting to git-cred proxy {addr}: {e}"))?;
        let _ = stream.set_nodelay(true);
        stream
            .write_all(req.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| format!("failed sending git-cred request: {e}"))?;
        let resp = read_line_bounded(&mut stream, 16 * 1024)?;
        if json_extract_bool(&resp, "ok") == Some(true) {
            let user = json_extract_string(&resp, "username")
                .ok_or_else(|| "git-cred response missing username".to_string())?;
            let pass = json_extract_string(&resp, "password")
                .ok_or_else(|| "git-cred response missing password".to_string())?;
            if user.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
                || pass.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
            {
                return Err("git-cred response contained control character".to_string());
            }
            Ok(Some(format!(
                "protocol=https\nhost={host}\nusername={user}\npassword={pass}\n\n"
            )))
        } else {
            let msg = json_extract_string(&resp, "message")
                .unwrap_or_else(|| "git credential lookup denied or unavailable".to_string());
            Err(msg)
        }
    }

    fn run_git_cred(args: &[String]) -> Result<i32, String> {
        let action = args.first().map(String::as_str).unwrap_or("");
        if action == "store" || action == "erase" {
            return Ok(0);
        }
        let addr = env::var("GSHELL_GIT_CRED_LOCAL_ADDR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                "missing GSHELL_GIT_CRED_LOCAL_ADDR (git credential proxy unavailable)".to_string()
            })?;
        let mut stdin = io::stdin().lock();
        let bytes = read_to_vec_bounded(&mut stdin, 16 * 1024, "git credential stdin")?;
        let raw = String::from_utf8(bytes)
            .map_err(|_| "git credential stdin must be valid UTF-8".to_string())?;
        if let Some(out) = run_git_cred_with_addr(&addr, args, &raw)? {
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(out.as_bytes())
                .and_then(|()| stdout.flush())
                .map_err(|e| format!("failed writing git credential stdout: {e}"))?;
        }
        Ok(0)
    }

    /// Validates a declarative MCP server identifier (`[A-Za-z0-9._-]{1,64}`, not `.`/`..`).
    fn is_valid_mcp_server_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 64
            && name != "."
            && name != ".."
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    }

    fn mcp_upstream_from_values(
        uds_raw: Option<&str>,
        tcp_raw: Option<&str>,
    ) -> Result<Option<UpstreamTarget>, String> {
        let uds = uds_raw.map(str::trim).filter(|s| !s.is_empty());
        let tcp = tcp_raw.map(str::trim).filter(|s| !s.is_empty());
        match (uds, tcp) {
        (Some(p), None) => Ok(Some(UpstreamTarget::Uds(PathBuf::from(p)))),
        (None, Some(t)) => Ok(Some(UpstreamTarget::Tcp(t.to_string()))),
        (Some(_), Some(_)) => Err(
            "both GSHELL_MCP_UPSTREAM_UDS and GSHELL_MCP_UPSTREAM_TCP are set; expected at most one"
                .to_string(),
        ),
        (None, None) => Ok(None),
    }
    }

    /// Validates that `addr` targets a loopback TCP address (`127.0.0.1`, `localhost`, or `[::1]`).
    fn validate_loopback_addr(addr: &str) -> Result<String, String> {
        let trimmed = addr.trim();
        let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
            let (h, tail) = rest
                .split_once(']')
                .ok_or_else(|| format!("invalid bracketed loopback address: {trimmed}"))?;
            let p = tail
                .strip_prefix(':')
                .ok_or_else(|| format!("loopback address missing port: {trimmed}"))?;
            (h, p)
        } else {
            let (h, p) = trimmed
                .rsplit_once(':')
                .ok_or_else(|| format!("loopback address missing port: {trimmed}"))?;
            if h.contains(':') {
                return Err(format!("unbracketed IPv6 loopback address: {trimmed}"));
            }
            (h, p)
        };
        let port: u16 = port_str
            .parse()
            .map_err(|_| format!("invalid port in loopback address: {trimmed}"))?;
        if port == 0 {
            return Err(format!("loopback port must be non-zero: {trimmed}"));
        }
        if !matches!(
            host.to_ascii_lowercase().as_str(),
            "127.0.0.1" | "localhost" | "::1"
        ) {
            return Err(format!(
                "refusing non-loopback MCP address '{trimmed}' (only 127.0.0.1, localhost, or [::1] allowed)"
            ));
        }
        Ok(trimmed.to_string())
    }

    /// Forwards raw stdio JSON-RPC frames to the in-guest PID-1 MCP loopback listener.
    ///
    /// When `server_opt` is set, sends `MCP-SELECT <name>\n` through the multiplexed
    /// MCP gateway (`GSHELL_MCP_GATEWAY_LOCAL_ADDR`) and requires an `OK` reply.
    fn run_mcp_stdio(addr_opt: Option<String>, server_opt: Option<String>) -> Result<i32, String> {
        let env_key = if server_opt.is_some() {
            "GSHELL_MCP_GATEWAY_LOCAL_ADDR"
        } else {
            "GSHELL_MCP_LOCAL_ADDR"
        };
        let raw_addr = addr_opt
            .or_else(|| env::var(env_key).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!("missing MCP loopback address (pass --addr or set {env_key})")
            })?;
        let addr = validate_loopback_addr(&raw_addr)?;
        let mut sock_rd = TcpStream::connect(&addr)
            .map_err(|e| format!("failed connecting to local MCP bridge at {addr}: {e}"))?;
        let _ = sock_rd.set_nodelay(true);

        if let Some(ref server_name) = server_opt {
            if !is_valid_mcp_server_name(server_name) {
                return Err(format!("invalid MCP server name '{server_name}'"));
            }
            let select_cmd = format!("MCP-SELECT {server_name}\n");
            sock_rd
                .write_all(select_cmd.as_bytes())
                .and_then(|_| sock_rd.flush())
                .map_err(|e| format!("failed sending MCP-SELECT to {addr}: {e}"))?;
            let mut reply = Vec::with_capacity(64);
            let mut byte = [0u8; 1];
            loop {
                match sock_rd.read(&mut byte) {
                    Ok(0) => break,
                    Ok(1) => {
                        if byte[0] == b'\n' {
                            break;
                        }
                        if reply.len() >= 512 {
                            return Err("MCP gateway reply line exceeded limit".to_string());
                        }
                        reply.push(byte[0]);
                    }
                    Ok(_) => unreachable!(),
                    Err(e) => {
                        return Err(format!(
                            "failed reading MCP gateway response from {addr}: {e}"
                        ));
                    }
                }
            }
            let status_line = String::from_utf8_lossy(&reply).trim().to_string();
            if status_line != "OK" {
                return Err(format!(
                    "MCP gateway rejected server '{server_name}': {}",
                    if status_line.is_empty() {
                        "EOF"
                    } else {
                        &status_line
                    }
                ));
            }
        }

        let mut sock_wr = sock_rd
            .try_clone()
            .map_err(|e| format!("failed cloning local MCP bridge socket: {e}"))?;

        thread::spawn(move || {
            let mut stdin = io::stdin().lock();
            let mut buf = [0u8; 8192];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if sock_wr.write_all(&buf[..n]).is_err() || sock_wr.flush().is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = sock_wr.shutdown(Shutdown::Write);
        });

        let mut stdout = io::stdout().lock();
        let mut buf = [0u8; 8192];
        loop {
            match sock_rd.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    stdout
                        .write_all(&buf[..n])
                        .and_then(|_| stdout.flush())
                        .map_err(|e| format!("failed writing MCP response to stdout: {e}"))?;
                }
                Err(err) => {
                    return Err(format!("failed reading MCP response from {addr}: {err}"));
                }
            }
        }
        Ok(0)
    }

    /// Parses an optional boolean environment variable value (`"1"`/`"true"` or `"0"`/`"false"`).
    ///
    /// Treats `None` or empty strings as `true` so security/isolation defaults stay on,
    /// and fails loudly on unrecognized values.
    fn parse_bool_env(name: &str, raw: Option<&str>) -> Result<bool, String> {
        let Some(val) = raw else {
            return Ok(true);
        };
        let norm = val.trim().to_ascii_lowercase();
        match norm.as_str() {
            "" | "1" | "true" => Ok(true),
            "0" | "false" => Ok(false),
            other => Err(format!(
                "invalid boolean value '{other}' for {name} (expected 1/true or 0/false)"
            )),
        }
    }

    /// Parses `GSHELL_LOCAL_FORWARDS` CSV port list, deduplicating and excluding `0` and `proxy_port`.
    fn parse_local_forward_ports(raw: &str, proxy_port: u16) -> Vec<u16> {
        let mut ports = Vec::new();
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(port) = trimmed.parse::<u16>()
                && port > 0
                && port != proxy_port
                && !ports.contains(&port)
            {
                ports.push(port);
            }
        }
        ports
    }

    /// Reads `GSHELL_DEBUG`, returning `true` when set to `1` or `true` (case-insensitive).
    fn debug_from_env() -> bool {
        env::var("GSHELL_DEBUG")
            .map(|v| {
                let norm = v.trim().to_ascii_lowercase();
                norm == "1" || norm == "true"
            })
            .unwrap_or(false)
    }

    /// Reads `GSHELL_ALLOW_USERNS`, defaulting to `true` when unset or empty.
    fn allow_userns_from_env() -> Result<bool, String> {
        parse_bool_env(
            "GSHELL_ALLOW_USERNS",
            env::var("GSHELL_ALLOW_USERNS").ok().as_deref(),
        )
    }

    /// Selects a writable guest `HOME` directory matching `GSHELL_SANDBOX_DOT`.
    ///
    /// Keeps `HOME=/root` when the agent dot-directory is mounted under `/root`, and
    /// otherwise defaults to `/sandbox` so mapped non-root UID `1000` can write cleanly.
    fn resolve_guest_home(dot_env: Option<&str>) -> &'static str {
        if let Some(raw) = dot_env {
            let trimmed = raw.trim();
            if trimmed == "/root" || trimmed.starts_with("/root/") {
                return "/root";
            }
        }
        "/sandbox"
    }

    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)] // Async-signal-safe raw Linux userns syscalls (unshare/open/write/setresuid/prctl) for pre_exec.
    mod guest_userns {
        use std::ffi::{c_char, c_void};
        use std::io;

        const CLONE_NEWUSER: i32 = 0x1000_0000;
        const O_WRONLY: i32 = 1;
        const O_CLOEXEC: i32 = 0x80000;
        const PR_SET_DUMPABLE: i32 = 4;
        const EINTR: i32 = 4;
        const ENOENT: i32 = 2;
        const GUEST_UNPRIV_UID: u32 = 1000;
        const GUEST_UNPRIV_GID: u32 = 1000;

        unsafe extern "C" {
            pub fn geteuid() -> u32;
            fn unshare(flags: i32) -> i32;
            fn open(path: *const c_char, flags: i32, ...) -> i32;
            fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
            fn close(fd: i32) -> i32;
            fn setresgid(rgid: u32, egid: u32, sgid: u32) -> i32;
            fn setresuid(ruid: u32, euid: u32, suid: u32) -> i32;
            fn prctl(option: i32, ...) -> i32;
        }

        unsafe fn write_all_fd(fd: i32, data: &[u8]) -> io::Result<()> {
            let mut written = 0usize;
            while written < data.len() {
                let rc = unsafe {
                    write(
                        fd,
                        data[written..].as_ptr().cast::<c_void>(),
                        data.len() - written,
                    )
                };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(EINTR) {
                        continue;
                    }
                    return Err(err);
                }
                if rc == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short write to procfs id map",
                    ));
                }
                written += rc as usize;
            }
            Ok(())
        }

        unsafe fn write_proc_file(
            path_nul: &[u8],
            data: &[u8],
            ignore_enoent: bool,
        ) -> io::Result<()> {
            let fd = unsafe { open(path_nul.as_ptr().cast::<c_char>(), O_WRONLY | O_CLOEXEC) };
            if fd < 0 {
                let err = io::Error::last_os_error();
                if ignore_enoent && err.raw_os_error() == Some(ENOENT) {
                    return Ok(());
                }
                return Err(err);
            }
            let res = unsafe { write_all_fd(fd, data) };
            let _ = unsafe { close(fd) };
            res
        }

        /// Enters a Sentry-virtual user namespace mapping `1000 -> 0` and drops to UID/GID 1000.
        ///
        /// Strictly async-signal-safe (raw syscalls and static byte slices only; no heap
        /// allocation, locks, or logging) for use inside `CommandExt::pre_exec`.
        /// Restores `PR_SET_DUMPABLE=1` so PID-1 `gshell-guest` retains `/proc/<pid>/exe`
        /// attribution visibility across nested `bwrap` and Landlock domains.
        pub unsafe fn enter_unpriv_userns_pre_exec() -> io::Result<()> {
            if unsafe { unshare(CLONE_NEWUSER) } != 0 {
                return Err(io::Error::last_os_error());
            }
            unsafe {
                write_proc_file(b"/proc/self/setgroups\0", b"deny", true)?;
                write_proc_file(b"/proc/self/uid_map\0", b"1000 0 1\n", false)?;
                write_proc_file(b"/proc/self/gid_map\0", b"1000 0 1\n", false)?;
                if setresgid(GUEST_UNPRIV_GID, GUEST_UNPRIV_GID, GUEST_UNPRIV_GID) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if setresuid(GUEST_UNPRIV_UID, GUEST_UNPRIV_UID, GUEST_UNPRIV_UID) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if prctl(PR_SET_DUMPABLE, 1usize, 0usize, 0usize, 0usize) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        }
    }

    /// Computes XDG base directory overrides from `GSHELL_SANDBOX_DOT`.
    ///
    /// Aligns with OpenShell's `xdg-{config,data,cache,state}` layout so existing
    /// logins and `xdg-data/keyrings/` carry over directly without touching host home state.
    fn xdg_env_for_dot(dot_root: &Path) -> [(&'static str, PathBuf); 4] {
        [
            ("XDG_CONFIG_HOME", dot_root.join("xdg-config")),
            ("XDG_DATA_HOME", dot_root.join("xdg-data")),
            ("XDG_CACHE_HOME", dot_root.join("xdg-cache")),
            ("XDG_STATE_HOME", dot_root.join("xdg-state")),
        ]
    }

    /// Computes XDG base directory overrides aware of agent-specific layouts (such as OpenCode).
    ///
    /// For `opencode` (or dot roots ending in `.config/opencode`), keeps
    /// `XDG_CONFIG_HOME=<home>/.config` and `XDG_DATA_HOME=<home>/.local/share` so
    /// config and `auth.json` resolve at their native locations.
    fn xdg_env_for_agent_dot(
        dot_root: &Path,
        agent: Option<&str>,
        guest_home: &Path,
    ) -> [(&'static str, PathBuf); 4] {
        if agent == Some("opencode") || dot_root.ends_with(".config/opencode") {
            [
                ("XDG_CONFIG_HOME", guest_home.join(".config")),
                ("XDG_DATA_HOME", guest_home.join(".local/share")),
                ("XDG_CACHE_HOME", dot_root.join("xdg-cache")),
                ("XDG_STATE_HOME", dot_root.join("xdg-state")),
            ]
        } else {
            xdg_env_for_dot(dot_root)
        }
    }

    /// Best-effort seeding of `.claude.json` and `.gitconfig` into the writable guest `HOME`.
    ///
    /// Copies read-only seed files from `/run/gshell/*.seed` onto the ephemeral `/root`
    /// `tmpfs` so atomic `rename()` succeeds without `EBUSY` and host files stay untouched.
    fn collect_credential_urls(gitconfig_content: &str) -> Vec<String> {
        let mut urls = vec![
            "https://github.com".to_string(),
            "https://gist.github.com".to_string(),
        ];
        for line in gitconfig_content.lines() {
            let trimmed = line.trim();
            if trimmed.len() > 14
                && trimmed[..12].eq_ignore_ascii_case("[credential ")
                && trimmed.ends_with(']')
            {
                let inner = trimmed[12..trimmed.len() - 1].trim();
                if let Some(url) = inner.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
                    && !url.is_empty()
                    && !urls.iter().any(|u| u.eq_ignore_ascii_case(url))
                {
                    urls.push(url.to_string());
                }
            }
        }
        urls
    }

    fn seed_guest_home_files_from(
        home_dir: &Path,
        claude_seed: &Path,
        gitconfig_seed: &Path,
        git_sign_program: Option<&str>,
        git_sign_format: Option<&str>,
        git_cred_program: Option<&str>,
        debug: bool,
    ) {
        use std::os::unix::fs::PermissionsExt;

        if !home_dir.is_dir() {
            return;
        }

        let claude_dst = home_dir.join(".claude.json");
        if claude_seed.is_file() && !claude_dst.exists() {
            match fs::read(claude_seed).and_then(|bytes| fs::write(&claude_dst, bytes)) {
                Ok(()) => {
                    if let Err(err) =
                        fs::set_permissions(&claude_dst, fs::Permissions::from_mode(0o600))
                        && debug
                    {
                        eprintln!(
                            "gshell-guest: warning: failed to chmod {}: {err}",
                            claude_dst.display()
                        );
                    }
                }
                Err(err) => {
                    if debug {
                        eprintln!(
                            "gshell-guest: warning: failed to seed {}: {err}",
                            claude_dst.display()
                        );
                    }
                }
            }
        }

        let gitconfig_dst = home_dir.join(".gitconfig");
        if !gitconfig_dst.exists() {
            let mut content = if gitconfig_seed.is_file() {
                match fs::read_to_string(gitconfig_seed) {
                    Ok(text) => text,
                    Err(err) => {
                        if debug {
                            eprintln!(
                                "gshell-guest: warning: failed to read {}: {err}",
                                gitconfig_seed.display()
                            );
                        }
                        String::new()
                    }
                }
            } else {
                String::new()
            };
            if let Some(cred_prog) = git_cred_program {
                let urls = collect_credential_urls(&content);
                content.push_str(&format!(
                    "\n[safe]\n\tdirectory = *\n[credential]\n\thelper =\n\thelper = {cred_prog}\n"
                ));
                for url in urls {
                    content.push_str(&format!(
                        "[credential \"{url}\"]\n\thelper =\n\thelper = {cred_prog}\n"
                    ));
                }
            } else {
                content.push_str(
                "\n[safe]\n\tdirectory = *\n[credential]\n\thelper =\n\thelper = !gh auth git-credential\n",
            );
            }
            if let Some(prog) = git_sign_program {
                let needs_ssh_format =
                    git_sign_format == Some("ssh") && !content.contains("format = ssh");
                let needs_signing_key =
                    git_sign_format == Some("ssh") && !content.contains("signingkey");
                content.push_str(&format!("[gpg]\n\tprogram = {prog}\n"));
                if needs_ssh_format {
                    content.push_str("\tformat = ssh\n");
                }
                content.push_str(&format!("[gpg \"ssh\"]\n\tprogram = {prog}\n"));
                if needs_signing_key {
                    content.push_str("[user]\n\tsigningkey = gshell-host-signing-key\n");
                }
            }
            match fs::write(&gitconfig_dst, content.as_bytes()) {
                Ok(()) => {
                    if let Err(err) =
                        fs::set_permissions(&gitconfig_dst, fs::Permissions::from_mode(0o644))
                        && debug
                    {
                        eprintln!(
                            "gshell-guest: warning: failed to chmod {}: {err}",
                            gitconfig_dst.display()
                        );
                    }
                }
                Err(err) => {
                    if debug {
                        eprintln!(
                            "gshell-guest: warning: failed to seed {}: {err}",
                            gitconfig_dst.display()
                        );
                    }
                }
            }
        }
    }

    /// Builds the child executable and argv, optionally wrapping in a scoped D-Bus keyring session.
    ///
    /// When `GSHELL_ENABLE_KEYRING=1` and `dbus-run-session`, `gnome-keyring-daemon`, and
    /// `/bin/sh` are all present, runs a private session D-Bus + unlocked keyring inside
    /// the child UID 1000 userns and `exec`s `cmd` directly so `/proc/<pid>/exe` matches.
    fn build_child_command(
        cmd: &str,
        args: &[String],
        enable_keyring: bool,
        dbus_bin: Option<PathBuf>,
        has_keyring: bool,
        has_sh: bool,
    ) -> (String, Vec<String>) {
        if enable_keyring
            && has_keyring
            && has_sh
            && let Some(dbus) = dbus_bin
        {
            let mut wrapped = vec![
                "--".to_string(),
                "/bin/sh".to_string(),
                "-c".to_string(),
                "eval \"$(gnome-keyring-daemon --start --components=secrets </dev/null 2>/dev/null || true)\" && exec \"$@\"".to_string(),
                "--".to_string(),
                cmd.to_string(),
            ];
            wrapped.extend(args.iter().cloned());
            return (dbus.to_string_lossy().into_owned(), wrapped);
        }
        (cmd.to_string(), args.to_vec())
    }

    /// Searches `PATH` for an executable file named `binary`.
    ///
    /// Used to probe optional sandbox helpers such as `gnome-keyring-daemon`.
    fn find_in_path(binary: &str) -> Option<PathBuf> {
        let path_var = env::var_os("PATH")?;
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join(binary);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    /// Forbidden secret or host-upstream keys that must never be persisted to `session-env`.
    const FORBIDDEN_SESSION_ENV_KEYS: &[&str] = &[
        "GSHELL_HMAC_SECRET",
        "GSHELL_UPSTREAM_UDS",
        "GSHELL_UPSTREAM_TCP",
        "GSHELL_MCP_UPSTREAM_UDS",
        "GSHELL_MCP_UPSTREAM_TCP",
        "GSHELL_MCP_GATEWAY_UPSTREAM_UDS",
        "GSHELL_MCP_GATEWAY_UPSTREAM_TCP",
        "GSHELL_GIT_SIGN_UPSTREAM_UDS",
        "GSHELL_GIT_SIGN_UPSTREAM_TCP",
        "GSHELL_KUBE_UPSTREAM_UDS",
        "GSHELL_KUBE_UPSTREAM_TCP",
        "GSHELL_ORCA_BOT_RPC_UPSTREAM_UDS",
        "GSHELL_ORCA_BOT_RPC_UPSTREAM_TCP",
        "GSHELL_ORCA_BOT_MCP_UPSTREAM_UDS",
        "GSHELL_ORCA_BOT_MCP_UPSTREAM_TCP",
        "GSHELL_GIT_CRED_UPSTREAM_UDS",
        "GSHELL_GIT_CRED_UPSTREAM_TCP",
        "GSHELL_LOCAL_FORWARDS",
    ];

    /// Atomically writes non-secret newline-delimited `KEY=VALUE` pairs to `path` (`0644`).
    fn write_session_env(path: &Path, pairs: &[(&str, String)]) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;

        let mut content = String::new();
        for (k, v) in pairs {
            if FORBIDDEN_SESSION_ENV_KEYS.contains(k) {
                return Err(format!(
                    "refusing to persist forbidden key '{k}' to session-env"
                ));
            }
            if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return Err(format!("invalid session-env key '{k}'"));
            }
            if v.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
                return Err(format!("session-env value for '{k}' contains control byte"));
            }
            content.push_str(k);
            content.push('=');
            content.push_str(v);
            content.push('\n');
        }

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
        }
        let tmp = path.with_extension(format!("tmp.{}", process::id()));
        let write_res = (|| -> Result<(), String> {
            fs::write(&tmp, content.as_bytes())
                .map_err(|e| format!("failed writing {}: {e}", tmp.display()))?;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))
                .map_err(|e| format!("failed chmod {}: {e}", tmp.display()))?;
            fs::rename(&tmp, path).map_err(|e| {
                format!("failed moving {} -> {}: {e}", tmp.display(), path.display())
            })?;
            Ok(())
        })();
        if write_res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        write_res
    }

    /// Reads newline-delimited `KEY=VALUE` pairs written by [`write_session_env`].
    fn read_session_env(path: &Path) -> Result<Vec<(String, String)>, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        let mut pairs = Vec::new();
        for line in raw.lines() {
            if line.is_empty() {
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .ok_or_else(|| format!("malformed session-env line in {}", path.display()))?;
            if FORBIDDEN_SESSION_ENV_KEYS.contains(&k) {
                continue;
            }
            pairs.push((k.to_string(), v.to_string()));
        }
        Ok(pairs)
    }

    struct OrcaBotChildEnv<'a> {
        cli_command: Option<&'a str>,
        user_data_path: Option<&'a str>,
        bin_dir: Option<&'a str>,
        mcp_local_addr: Option<&'a str>,
        real_cli: Option<&'a str>,
    }

    /// Live local bridges kept running for the lifetime of PID-1 `Init` or `PersistInit`.
    struct GuestRuntime {
        proxy_url: String,
        mcp_local_addr: Option<String>,
        mcp_gw_local_addr: Option<String>,
        git_sign_local_addr: Option<String>,
        git_cred_local_addr: Option<String>,
        kubeconfig_path: Option<String>,
        orca_bot_cli: Option<String>,
        orca_bot_user_data_path: Option<String>,
        orca_bot_bin_dir: Option<String>,
        orca_bot_mcp_local_addr: Option<String>,
        orca_bot_real_cli: Option<String>,
        sandbox_id: String,
        guest_home: String,
        dot_env: Option<String>,
        allow_userns: bool,
        enable_keyring: bool,
        _bridge: bridge::BridgeHandle,
        _mcp: Option<bridge::BridgeHandle>,
        _mcp_gw: Option<bridge::BridgeHandle>,
        _git_sign: Option<bridge::BridgeHandle>,
        _git_cred: Option<bridge::BridgeHandle>,
        _kube: Option<bridge::BridgeHandle>,
        _kube_watcher: Option<KubeSeedWatcher>,
        _orca_bot_rpc: Option<bridge::UdsBridgeHandle>,
        _orca_bot_mcp: Option<bridge::BridgeHandle>,
        _local_forwards: Vec<bridge::BridgeHandle>,
    }

    /// Starts local proxy/MCP/git-sign bridges, forwards loopback ports, and seeds home files.
    fn start_bridges_and_seed() -> Result<GuestRuntime, String> {
        let sandbox_id = require_env("GSHELL_SANDBOX_ID")?;
        let hmac_secret = require_env("GSHELL_HMAC_SECRET")?;
        let upstream = upstream_from_env()?;
        let mcp_upstream = mcp_upstream_from_env()?;
        let mcp_gw_upstream = mcp_gateway_upstream_from_env()?;
        let git_sign_upstream = git_sign_upstream_from_env()?;
        let git_cred_upstream = git_cred_upstream_from_env()?;
        let kube_upstream = kube_upstream_from_env()?;
        let orca_bot_rpc_upstream = orca_bot_rpc_upstream_from_env()?;
        let orca_bot_mcp_upstream = orca_bot_mcp_upstream_from_env()?;
        let allow_userns = allow_userns_from_env()?;
        let debug = debug_from_env();
        let proxy_port: u16 = match env::var("GSHELL_PROXY_PORT") {
            Ok(raw) if !raw.trim().is_empty() => raw
                .trim()
                .parse::<u16>()
                .map_err(|_| format!("invalid GSHELL_PROXY_PORT: {raw}"))?,
            _ => 3128,
        };
        if proxy_port == 0 {
            return Err("GSHELL_PROXY_PORT must be non-zero".to_string());
        }

        let listen_addr = format!("127.0.0.1:{proxy_port}");
        let bridge_handle = bridge::spawn_bridge(BridgeConfig {
            listen_addr,
            upstream: upstream.clone(),
            sandbox_id: sandbox_id.clone(),
            hmac_secret: hmac_secret.clone(),
            debug,
        })?;
        let proxy_url = format!("http://{}", bridge_handle.local_addr());

        let mcp_bridge_handle = if let Some(mcp_up) = mcp_upstream {
            Some(bridge::spawn_mcp_bridge(McpLocalBridgeConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                upstream: mcp_up,
                hmac_secret: hmac_secret.clone(),
                purpose: secure_channel::PURPOSE_MCP,
                debug,
            })?)
        } else {
            None
        };

        let mcp_gw_bridge_handle = if let Some(gw_up) = mcp_gw_upstream {
            Some(bridge::spawn_mcp_bridge(McpLocalBridgeConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                upstream: gw_up,
                hmac_secret: hmac_secret.clone(),
                purpose: secure_channel::PURPOSE_MCP_GATEWAY,
                debug,
            })?)
        } else {
            None
        };

        let git_sign_bridge_handle = if let Some(gs_up) = git_sign_upstream {
            Some(bridge::spawn_mcp_bridge(McpLocalBridgeConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                upstream: gs_up,
                hmac_secret: hmac_secret.clone(),
                purpose: secure_channel::PURPOSE_GIT_SIGN,
                debug,
            })?)
        } else {
            None
        };

        let git_cred_bridge_handle = if let Some(gc_up) = git_cred_upstream {
            Some(bridge::spawn_mcp_bridge(McpLocalBridgeConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                upstream: gc_up,
                hmac_secret: hmac_secret.clone(),
                purpose: secure_channel::PURPOSE_GIT_CRED,
                debug,
            })?)
        } else {
            None
        };

        let kube_bridge_handle = if let Some(kp_up) = kube_upstream {
            Some(bridge::spawn_mcp_bridge(McpLocalBridgeConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                upstream: kp_up,
                hmac_secret: hmac_secret.clone(),
                purpose: secure_channel::PURPOSE_KUBE_PROXY,
                debug,
            })?)
        } else {
            None
        };

        let (
            orca_bot_rpc_handle,
            orca_bot_mcp_handle,
            orca_bot_cli,
            orca_bot_user_data_path,
            orca_bot_bin_dir,
            orca_bot_real_cli,
        ) = if let Some(rpc_up) = orca_bot_rpc_upstream {
            let bot_root = orca_bot_root_dir(&sandbox_id);
            let sock_dir = bot_root.join("sock");
            let userdata_dir = bot_root.join("userdata");
            let bin_dir = bot_root.join("bin");
            let sock_path = sock_dir.join("orca.sock");
            let rpc_handle = bridge::spawn_uds_bridge(
                sock_path.clone(),
                rpc_up,
                hmac_secret.clone(),
                secure_channel::PURPOSE_ORCA_BOT_RPC,
                debug,
            )?;
            let mcp_handle = if let Some(mcp_up) = orca_bot_mcp_upstream {
                Some(bridge::spawn_mcp_bridge(McpLocalBridgeConfig {
                    listen_addr: "127.0.0.1:0".to_string(),
                    upstream: mcp_up,
                    hmac_secret: hmac_secret.clone(),
                    purpose: secure_channel::PURPOSE_ORCA_BOT_MCP,
                    debug,
                })?)
            } else {
                None
            };
            let rt_id = env::var("GSHELL_ORCA_BOT_RUNTIME_ID")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "gshell-orca-bot".to_string());
            write_orca_bot_runtime_json(&userdata_dir, &rt_id, &sock_path)?;
            let guest_bin =
                env::current_exe().unwrap_or_else(|_| PathBuf::from("/run/gshell/gshell-guest"));
            let tramp = write_orca_bot_trampoline(&bin_dir, &userdata_dir, &guest_bin)?;
            let real_cli = env::var("GSHELL_ORCA_REAL_CLI")
                .ok()
                .filter(|s| !s.trim().is_empty());
            (
                Some(rpc_handle),
                mcp_handle,
                Some(tramp.to_string_lossy().into_owned()),
                Some(userdata_dir.to_string_lossy().into_owned()),
                Some(bin_dir.to_string_lossy().into_owned()),
                real_cli,
            )
        } else {
            (None, None, None, None, None, None)
        };

        let mut local_forwards = Vec::new();
        if let Ok(raw_forwards) = env::var("GSHELL_LOCAL_FORWARDS") {
            for fwd_port in parse_local_forward_ports(&raw_forwards, proxy_port) {
                match bridge::spawn_local_port_forward(bridge::LocalPortForwardConfig {
                    listen_addr: format!("127.0.0.1:{fwd_port}"),
                    target_port: fwd_port,
                    upstream: upstream.clone(),
                    sandbox_id: sandbox_id.clone(),
                    hmac_secret: hmac_secret.clone(),
                    debug,
                }) {
                    Ok(handle) => local_forwards.push(handle),
                    Err(err) => {
                        if debug {
                            eprintln!(
                                "gshell-guest: skipping local forward on 127.0.0.1:{fwd_port}: {err}"
                            );
                        }
                    }
                }
            }
        }

        let dot_env = env::var("GSHELL_SANDBOX_DOT").ok();
        let home_env = env::var("HOME").ok().filter(|v| !v.is_empty());
        let guest_home =
            home_env.unwrap_or_else(|| resolve_guest_home(dot_env.as_deref()).to_string());
        let git_sign_prog = if git_sign_bridge_handle.is_some() {
            write_git_sign_trampoline(Path::new(GUEST_GIT_SIGN_TRAMPOLINE), debug)
        } else {
            None
        };
        let git_cred_prog = if git_cred_bridge_handle.is_some() {
            write_git_cred_trampoline(Path::new(GUEST_GIT_CRED_TRAMPOLINE), debug)
        } else {
            None
        };
        let git_sign_format = env::var("GSHELL_GIT_SIGN_FORMAT").ok();
        seed_guest_home_files_from(
            Path::new(&guest_home),
            Path::new(GUEST_CLAUDE_JSON_SEED),
            Path::new(GUEST_GITCONFIG_SEED),
            git_sign_prog.as_deref(),
            git_sign_format.as_deref(),
            git_cred_prog.as_deref(),
            debug,
        );
        let (kubeconfig_path, kube_watcher) = if let Some(ref h) = kube_bridge_handle {
            let port = h.local_addr().port();
            let home_pb = PathBuf::from(&guest_home);
            let live_seed = Path::new(GUEST_KUBECONFIG_LIVE_SEED);
            let live_dir = Path::new(GUEST_KUBECONFIG_LIVE_DIR);
            let legacy_seed = Path::new(GUEST_KUBECONFIG_SEED);
            if live_dir.is_dir() {
                let seeded = seed_guest_kubeconfig(&home_pb, live_seed, port, debug);
                let watcher =
                    KubeSeedWatcher::spawn(home_pb.clone(), live_seed.to_path_buf(), port, debug);
                let kc_path = seeded
                    .or_else(|| Some(home_pb.join(".kube/config").to_string_lossy().into_owned()));
                (kc_path, Some(watcher))
            } else {
                (
                    seed_guest_kubeconfig(&home_pb, legacy_seed, port, debug),
                    None,
                )
            }
        } else {
            (None, None)
        };

        if let Some(ref dot_raw) = dot_env {
            let trimmed = dot_raw.trim();
            if !trimmed.is_empty() {
                let dot_path = PathBuf::from(trimmed);
                let agent_env = env::var("GSHELL_AGENT").ok();
                for (_key, dir_path) in
                    xdg_env_for_agent_dot(&dot_path, agent_env.as_deref(), Path::new(&guest_home))
                {
                    let _ = fs::create_dir_all(&dir_path);
                }
            }
        }

        let mcp_local_addr = mcp_bridge_handle
            .as_ref()
            .map(|h| h.local_addr().to_string());
        let mcp_gw_local_addr = mcp_gw_bridge_handle
            .as_ref()
            .map(|h| h.local_addr().to_string());
        let git_sign_local_addr = git_sign_bridge_handle
            .as_ref()
            .map(|h| h.local_addr().to_string());
        let git_cred_local_addr = git_cred_bridge_handle
            .as_ref()
            .map(|h| h.local_addr().to_string());
        let orca_bot_mcp_local_addr = orca_bot_mcp_handle
            .as_ref()
            .map(|h| h.local_addr().to_string());
        let enable_keyring = env::var("GSHELL_ENABLE_KEYRING").as_deref() == Ok("1");

        Ok(GuestRuntime {
            proxy_url,
            mcp_local_addr,
            mcp_gw_local_addr,
            git_sign_local_addr,
            git_cred_local_addr,
            kubeconfig_path,
            orca_bot_cli,
            orca_bot_user_data_path,
            orca_bot_bin_dir,
            orca_bot_mcp_local_addr,
            orca_bot_real_cli,
            sandbox_id,
            guest_home,
            dot_env,
            allow_userns,
            enable_keyring,
            _bridge: bridge_handle,
            _mcp: mcp_bridge_handle,
            _mcp_gw: mcp_gw_bridge_handle,
            _git_sign: git_sign_bridge_handle,
            _git_cred: git_cred_bridge_handle,
            _kube: kube_bridge_handle,
            _kube_watcher: kube_watcher,
            _orca_bot_rpc: orca_bot_rpc_handle,
            _orca_bot_mcp: orca_bot_mcp_handle,
            _local_forwards: local_forwards,
        })
    }

    /// Applies scrubbed proxy/XDG env, enters unprivileged userns, manages TTY pgrp, and waits.
    #[allow(clippy::too_many_arguments, unsafe_code)] // Uses isatty/setpgid/tcsetpgrp/pre_exec/userns FFI for POSIX TTY job control and unpriv drop.
    fn spawn_and_wait_guest_child(
        workdir: Option<PathBuf>,
        cmd: &str,
        args: &[String],
        proxy_url: &str,
        mcp_local_addr: Option<&str>,
        mcp_gw_local_addr: Option<&str>,
        git_sign_local_addr: Option<&str>,
        git_cred_local_addr: Option<&str>,
        kubeconfig_path: Option<&str>,
        sandbox_id: Option<&str>,
        agent_env: Option<&str>,
        guest_home: &str,
        dot_env: Option<&str>,
        allow_userns: bool,
        enable_keyring: bool,
        orca_bot: OrcaBotChildEnv<'_>,
    ) -> Result<i32, String> {
        if let Some(wd) = workdir {
            env::set_current_dir(&wd)
                .map_err(|e| format!("failed to chdir to workdir {}: {e}", wd.display()))?;
        }

        let (spawn_cmd, spawn_args) = build_child_command(
            cmd,
            args,
            enable_keyring,
            find_in_path("dbus-run-session"),
            find_in_path("gnome-keyring-daemon").is_some(),
            Path::new("/bin/sh").is_file(),
        );

        let mut command = Command::new(&spawn_cmd);
        command.args(&spawn_args);
        for key in FORBIDDEN_SESSION_ENV_KEYS {
            command.env_remove(key);
        }
        command.env("GSHELL_SANDBOX", "1");
        if let Some(id) = sandbox_id {
            command.env("GSHELL_SANDBOX_ID", id);
        }
        if let Some(ag) = agent_env {
            command.env("GSHELL_AGENT", ag);
        }
        if let Some(addr) = mcp_local_addr {
            command.env("GSHELL_MCP_LOCAL_ADDR", addr);
        }
        if let Some(addr) = mcp_gw_local_addr {
            command.env("GSHELL_MCP_GATEWAY_LOCAL_ADDR", addr);
        }
        if let Some(addr) = git_sign_local_addr {
            command.env("GSHELL_GIT_SIGN_LOCAL_ADDR", addr);
        }
        if let Some(addr) = git_cred_local_addr {
            command.env("GSHELL_GIT_CRED_LOCAL_ADDR", addr);
        }
        if let Some(kc) = kubeconfig_path {
            command.env("KUBECONFIG", kc);
            command.env("KUBECACHEDIR", "/tmp/kube-cache");
        }
        if let Some(cli) = orca_bot.cli_command {
            command.env("ORCA_CLI_COMMAND", cli);
        }
        if let Some(udp) = orca_bot.user_data_path {
            command.env("ORCA_USER_DATA_PATH", udp);
            if env::var_os("ORCA_RUNTIME_SOURCE_PROFILE_PATH").is_some_and(|v| !v.is_empty()) {
                command.env("ORCA_RUNTIME_SOURCE_PROFILE_PATH", udp);
            }
        }
        if let Some(addr) = orca_bot.mcp_local_addr {
            command.env("GSHELL_ORCA_BOT_MCP_LOCAL_ADDR", addr);
        }
        if let Some(rc) = orca_bot.real_cli {
            command.env("GSHELL_ORCA_REAL_CLI", rc);
        }
        if let Some(bin_dir) = orca_bot.bin_dir {
            command.env(
                "PATH",
                prepend_path(env::var_os("PATH"), Path::new(bin_dir)),
            );
        }
        command.env("HTTP_PROXY", proxy_url);
        command.env("HTTPS_PROXY", proxy_url);
        command.env("ALL_PROXY", proxy_url);
        command.env("http_proxy", proxy_url);
        command.env("https_proxy", proxy_url);
        command.env("all_proxy", proxy_url);
        command.env("NO_PROXY", "localhost,127.0.0.1,::1");
        command.env("no_proxy", "localhost,127.0.0.1,::1");

        if env::var_os("HOME").filter(|v| !v.is_empty()).is_none() {
            command.env("HOME", guest_home);
        }
        if let Some(dot_raw) = dot_env {
            let trimmed = dot_raw.trim();
            if !trimmed.is_empty() {
                let dot_path = PathBuf::from(trimmed);
                for (key, dir_path) in
                    xdg_env_for_agent_dot(&dot_path, agent_env, Path::new(guest_home))
                {
                    let _ = fs::create_dir_all(&dir_path);
                    command.env(key, dir_path);
                }
            }
        }

        install_signal_handlers();
        let stdin_is_tty = unsafe { isatty(0) == 1 };
        #[cfg(target_os = "linux")]
        let enter_userns = allow_userns && unsafe { guest_userns::geteuid() } == 0;
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                command.pre_exec(move || {
                    let _ = setpgid(0, 0);
                    if stdin_is_tty {
                        let _ = tcsetpgrp(0, getpid());
                    }
                    reset_child_signal_handlers();
                    #[cfg(target_os = "linux")]
                    if enter_userns {
                        guest_userns::enter_unpriv_userns_pre_exec()?;
                    }
                    Ok(())
                });
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = allow_userns;

        let mut child = command
            .spawn()
            .map_err(|e| format!("failed to spawn command {cmd}: {e}"))?;
        let cpid = child.id() as i32;
        let _ = unsafe { setpgid(cpid, cpid) };
        if stdin_is_tty {
            let _ = unsafe { tcsetpgrp(0, cpid) };
        }
        CHILD_PID.store(cpid, Ordering::SeqCst);

        let status = child
            .wait()
            .map_err(|e| format!("failed waiting for child {cmd}: {e}"))?;
        CHILD_PID.store(0, Ordering::SeqCst);
        if stdin_is_tty {
            let _ = unsafe { tcsetpgrp(0, getpid()) };
        }

        if let Some(code) = status.code() {
            Ok(code)
        } else if let Some(sig) = status.signal() {
            Ok(128 + sig)
        } else {
            Ok(1)
        }
    }

    /// Executes `gshell-guest` in bridge-only, persist-init, exec-child, or PID-1 init mode.
    ///
    /// Fails loudly with a non-zero exit code on missing `GSHELL_HMAC_SECRET`,
    /// invalid flags, or bridge startup failures.
    #[allow(unsafe_code)] // Installs persist-init shutdown signal handlers and reaps orphaned children with waitpid(2).
    fn run() -> Result<i32, String> {
        let mode = parse_args(env::args().skip(1))?;
        match mode {
            GuestMode::BridgeOnly {
                listen,
                upstream,
                sandbox_id,
            } => {
                let hmac_secret = require_env("GSHELL_HMAC_SECRET")?;
                bridge::run_bridge(BridgeConfig {
                    listen_addr: listen,
                    upstream,
                    sandbox_id,
                    hmac_secret,
                    debug: debug_from_env(),
                })?;
                Ok(0)
            }
            GuestMode::McpStdio { addr, server } => run_mcp_stdio(addr, server),
            GuestMode::GitSign { args } => run_git_sign(&args),
            GuestMode::GitCred { args } => run_git_cred(&args),
            GuestMode::OrcaBotMcp { args } => run_orca_bot_mcp(&args),
            GuestMode::PersistInit => {
                use std::os::unix::fs::PermissionsExt;

                let rt = start_bridges_and_seed()?;
                let mut pairs: Vec<(&str, String)> = vec![
                    ("GSHELL_SANDBOX_ID", rt.sandbox_id.clone()),
                    ("GSHELL_HOME", rt.guest_home.clone()),
                    (
                        "GSHELL_ALLOW_USERNS",
                        if rt.allow_userns { "1" } else { "0" }.to_string(),
                    ),
                    (
                        "GSHELL_ENABLE_KEYRING",
                        if rt.enable_keyring { "1" } else { "0" }.to_string(),
                    ),
                    ("HTTP_PROXY", rt.proxy_url.clone()),
                ];
                if let Ok(ag) = env::var("GSHELL_AGENT").map(|s| s.trim().to_string())
                    && !ag.is_empty()
                {
                    pairs.push(("GSHELL_AGENT", ag));
                }
                if let Some(ref dot) = rt.dot_env
                    && !dot.trim().is_empty()
                {
                    pairs.push(("GSHELL_SANDBOX_DOT", dot.trim().to_string()));
                }
                if let Some(ref addr) = rt.mcp_local_addr {
                    pairs.push(("GSHELL_MCP_LOCAL_ADDR", addr.clone()));
                }
                if let Some(ref addr) = rt.mcp_gw_local_addr {
                    pairs.push(("GSHELL_MCP_GATEWAY_LOCAL_ADDR", addr.clone()));
                }
                if let Some(ref addr) = rt.git_sign_local_addr {
                    pairs.push(("GSHELL_GIT_SIGN_LOCAL_ADDR", addr.clone()));
                }
                if let Some(ref addr) = rt.git_cred_local_addr {
                    pairs.push(("GSHELL_GIT_CRED_LOCAL_ADDR", addr.clone()));
                }
                if let Some(ref kc) = rt.kubeconfig_path {
                    pairs.push(("KUBECONFIG", kc.clone()));
                    pairs.push(("KUBECACHEDIR", "/tmp/kube-cache".to_string()));
                }
                if let Some(ref cli) = rt.orca_bot_cli {
                    pairs.push(("ORCA_CLI_COMMAND", cli.clone()));
                }
                if let Some(ref udp) = rt.orca_bot_user_data_path {
                    pairs.push(("ORCA_USER_DATA_PATH", udp.clone()));
                }
                if let Some(ref bd) = rt.orca_bot_bin_dir {
                    pairs.push(("GSHELL_ORCA_BOT_BIN_DIR", bd.clone()));
                }
                if let Some(ref addr) = rt.orca_bot_mcp_local_addr {
                    pairs.push(("GSHELL_ORCA_BOT_MCP_LOCAL_ADDR", addr.clone()));
                }
                if let Some(ref rc) = rt.orca_bot_real_cli {
                    pairs.push(("GSHELL_ORCA_REAL_CLI", rc.clone()));
                }
                write_session_env(Path::new(GUEST_SESSION_ENV_PATH), &pairs)?;
                fs::write(GUEST_PERSIST_READY_PATH, b"ready\n")
                    .map_err(|e| format!("failed writing {GUEST_PERSIST_READY_PATH}: {e}"))?;
                fs::set_permissions(GUEST_PERSIST_READY_PATH, fs::Permissions::from_mode(0o644))
                    .map_err(|e| format!("failed chmod {GUEST_PERSIST_READY_PATH}: {e}"))?;

                let shutdown_addr = handle_persist_shutdown as *const () as usize;
                unsafe {
                    for sig in [SIGHUP_NUM, SIGINT_NUM, SIGTERM_NUM] {
                        let _ = signal(sig, shutdown_addr);
                    }
                    let _ = signal(SIGTTIN_NUM, SIG_IGN_HANDLER);
                    let _ = signal(SIGTTOU_NUM, SIG_IGN_HANDLER);
                }
                while !PERSIST_SHUTDOWN.load(Ordering::SeqCst) {
                    while unsafe { waitpid(-1, std::ptr::null_mut(), WNOHANG) } > 0 {}
                    thread::sleep(Duration::from_millis(100));
                }
                Ok(0)
            }
            GuestMode::ExecChild { workdir, cmd, args } => {
                let ready_path = Path::new(GUEST_PERSIST_READY_PATH);
                let deadline = Instant::now() + Duration::from_secs(5);
                while !ready_path.is_file() {
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "timed out waiting for persistent sandbox readiness file {GUEST_PERSIST_READY_PATH}"
                        ));
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                let pairs = read_session_env(Path::new(GUEST_SESSION_ENV_PATH))?;
                let lookup = |k: &str| -> Option<&str> {
                    pairs
                        .iter()
                        .find(|(pk, _)| pk == k)
                        .map(|(_, pv)| pv.as_str())
                };
                let proxy_url = lookup("HTTP_PROXY")
                    .ok_or_else(|| "session-env missing HTTP_PROXY".to_string())?;
                let guest_home = lookup("GSHELL_HOME").unwrap_or("/sandbox");
                let allow_userns = lookup("GSHELL_ALLOW_USERNS") != Some("0");
                let enable_keyring = lookup("GSHELL_ENABLE_KEYRING") == Some("1");
                spawn_and_wait_guest_child(
                    workdir,
                    &cmd,
                    &args,
                    proxy_url,
                    lookup("GSHELL_MCP_LOCAL_ADDR"),
                    lookup("GSHELL_MCP_GATEWAY_LOCAL_ADDR"),
                    lookup("GSHELL_GIT_SIGN_LOCAL_ADDR"),
                    lookup("GSHELL_GIT_CRED_LOCAL_ADDR"),
                    lookup("KUBECONFIG"),
                    lookup("GSHELL_SANDBOX_ID"),
                    lookup("GSHELL_AGENT"),
                    guest_home,
                    lookup("GSHELL_SANDBOX_DOT"),
                    allow_userns,
                    enable_keyring,
                    OrcaBotChildEnv {
                        cli_command: lookup("ORCA_CLI_COMMAND"),
                        user_data_path: lookup("ORCA_USER_DATA_PATH"),
                        bin_dir: lookup("GSHELL_ORCA_BOT_BIN_DIR"),
                        mcp_local_addr: lookup("GSHELL_ORCA_BOT_MCP_LOCAL_ADDR"),
                        real_cli: lookup("GSHELL_ORCA_REAL_CLI"),
                    },
                )
            }
            GuestMode::Init { workdir, cmd, args } => {
                let rt = start_bridges_and_seed()?;
                let agent_env = env::var("GSHELL_AGENT").ok();
                spawn_and_wait_guest_child(
                    workdir,
                    &cmd,
                    &args,
                    &rt.proxy_url,
                    rt.mcp_local_addr.as_deref(),
                    rt.mcp_gw_local_addr.as_deref(),
                    rt.git_sign_local_addr.as_deref(),
                    rt.git_cred_local_addr.as_deref(),
                    rt.kubeconfig_path.as_deref(),
                    Some(&rt.sandbox_id),
                    agent_env.as_deref(),
                    &rt.guest_home,
                    rt.dot_env.as_deref(),
                    rt.allow_userns,
                    rt.enable_keyring,
                    OrcaBotChildEnv {
                        cli_command: rt.orca_bot_cli.as_deref(),
                        user_data_path: rt.orca_bot_user_data_path.as_deref(),
                        bin_dir: rt.orca_bot_bin_dir.as_deref(),
                        mcp_local_addr: rt.orca_bot_mcp_local_addr.as_deref(),
                        real_cli: rt.orca_bot_real_cli.as_deref(),
                    },
                )
            }
        }
    }

    /// Entrypoint dispatching `gshell-guest` and propagating child exit codes.
    ///
    /// Prints fatal errors to stderr and exits non-zero when initialization fails.
    pub fn main() {
        match run() {
            Ok(code) => process::exit(code),
            Err(err) => {
                eprintln!("gshell-guest: {err}");
                process::exit(1);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn test_parse_bridge_only_args() {
            let mode = parse_args(
                [
                    "--bridge-only",
                    "--listen",
                    "127.0.0.1:3128",
                    "--upstream-uds",
                    "/run/gshell/egress.sock",
                    "--sandbox-id",
                    "gs-abc123",
                ]
                .into_iter()
                .map(String::from),
            )
            .expect("parse bridge-only");

            assert_eq!(
                mode,
                GuestMode::BridgeOnly {
                    listen: "127.0.0.1:3128".to_string(),
                    upstream: UpstreamTarget::Uds(PathBuf::from("/run/gshell/egress.sock")),
                    sandbox_id: "gs-abc123".to_string(),
                }
            );

            let err = parse_args(
                [
                    "--bridge-only",
                    "--listen",
                    "127.0.0.1:3128",
                    "--sandbox-id",
                    "gs-abc",
                ]
                .into_iter()
                .map(String::from),
            )
            .expect_err("missing upstream must fail");
            assert!(err.contains("upstream"));
        }

        #[test]
        fn test_parse_init_args_and_xdg_paths() {
            let mode = parse_args(
                ["--workdir", "/workspace", "--", "/bin/sh", "-c", "echo hi"]
                    .into_iter()
                    .map(String::from),
            )
            .expect("parse init");

            assert_eq!(
                mode,
                GuestMode::Init {
                    workdir: Some(PathBuf::from("/workspace")),
                    cmd: "/bin/sh".to_string(),
                    args: vec!["-c".to_string(), "echo hi".to_string()],
                }
            );

            let xdg = xdg_env_for_dot(Path::new("/tmp/dot"));
            assert_eq!(
                xdg[0],
                ("XDG_CONFIG_HOME", PathBuf::from("/tmp/dot/xdg-config"))
            );
            assert_eq!(
                xdg[1],
                ("XDG_DATA_HOME", PathBuf::from("/tmp/dot/xdg-data"))
            );
            assert_eq!(
                xdg[2],
                ("XDG_CACHE_HOME", PathBuf::from("/tmp/dot/xdg-cache"))
            );
            assert_eq!(
                xdg[3],
                ("XDG_STATE_HOME", PathBuf::from("/tmp/dot/xdg-state"))
            );
        }

        #[test]
        fn test_xdg_env_for_agent_dot_opencode_vs_claude() {
            let guest_home = Path::new("/root");
            let oc_xdg = xdg_env_for_agent_dot(
                Path::new("/root/.config/opencode"),
                Some("opencode"),
                guest_home,
            );
            assert_eq!(
                oc_xdg[0],
                ("XDG_CONFIG_HOME", PathBuf::from("/root/.config"))
            );
            assert_eq!(
                oc_xdg[1],
                ("XDG_DATA_HOME", PathBuf::from("/root/.local/share"))
            );
            assert_eq!(
                oc_xdg[2],
                (
                    "XDG_CACHE_HOME",
                    PathBuf::from("/root/.config/opencode/xdg-cache")
                )
            );
            assert_eq!(
                oc_xdg[3],
                (
                    "XDG_STATE_HOME",
                    PathBuf::from("/root/.config/opencode/xdg-state")
                )
            );

            let claude_xdg =
                xdg_env_for_agent_dot(Path::new("/root/.claude"), Some("claude"), guest_home);
            assert_eq!(
                claude_xdg[0],
                ("XDG_CONFIG_HOME", PathBuf::from("/root/.claude/xdg-config"))
            );
            assert_eq!(
                claude_xdg[1],
                ("XDG_DATA_HOME", PathBuf::from("/root/.claude/xdg-data"))
            );
        }

        #[test]
        fn test_seed_guest_home_files_from() {
            use std::os::unix::fs::PermissionsExt;

            let base = env::temp_dir().join(format!("gshell-guest-seed-{}", process::id()));
            let _ = fs::remove_dir_all(&base);
            let home = base.join("home");
            fs::create_dir_all(&home).expect("mkdir home");
            let claude_seed = base.join("claude.json.seed");
            let git_seed = base.join("gitconfig.seed");
            fs::write(&claude_seed, b"{\"oauthAccount\":\"ok\"}").expect("write claude seed");
            fs::write(&git_seed, b"[user]\n\tname = Ada\n").expect("write git seed");

            seed_guest_home_files_from(
                &home,
                &claude_seed,
                &git_seed,
                Some("/run/gshell/gshell-git-sign"),
                Some("ssh"),
                None,
                false,
            );

            let dst_claude = home.join(".claude.json");
            assert_eq!(
                fs::read_to_string(&dst_claude).expect("read claude"),
                "{\"oauthAccount\":\"ok\"}"
            );
            assert_eq!(
                fs::metadata(&dst_claude)
                    .expect("stat claude")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );

            let dst_git = home.join(".gitconfig");
            let git_txt = fs::read_to_string(&dst_git).expect("read gitconfig");
            assert!(git_txt.contains("name = Ada"));
            assert!(git_txt.contains("directory = *"));
            assert!(git_txt.contains("!gh auth git-credential"));
            assert!(git_txt.contains("program = /run/gshell/gshell-git-sign"));
            assert!(git_txt.contains("format = ssh"));
            assert!(git_txt.contains("signingkey = gshell-host-signing-key"));
            assert_eq!(
                fs::metadata(&dst_git)
                    .expect("stat gitconfig")
                    .permissions()
                    .mode()
                    & 0o777,
                0o644
            );

            // Existing files must not be overwritten.
            fs::write(&dst_claude, b"{\"custom\":true}").expect("overwrite");
            seed_guest_home_files_from(&home, &claude_seed, &git_seed, None, None, None, false);
            assert_eq!(
                fs::read_to_string(&dst_claude).expect("re-read"),
                "{\"custom\":true}"
            );

            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn test_build_child_command_keyring_wrapping() {
            let args = vec!["--help".to_string()];
            let (bin_plain, args_plain) = build_child_command(
                "claude",
                &args,
                false,
                Some(PathBuf::from("/usr/bin/dbus-run-session")),
                true,
                true,
            );
            assert_eq!(bin_plain, "claude");
            assert_eq!(args_plain, args);

            let (bin_no_kr, args_no_kr) = build_child_command(
                "claude",
                &args,
                true,
                Some(PathBuf::from("/usr/bin/dbus-run-session")),
                false,
                true,
            );
            assert_eq!(bin_no_kr, "claude");
            assert_eq!(args_no_kr, args);

            let (bin_wrap, args_wrap) = build_child_command(
                "claude",
                &args,
                true,
                Some(PathBuf::from("/usr/bin/dbus-run-session")),
                true,
                true,
            );
            assert_eq!(bin_wrap, "/usr/bin/dbus-run-session");
            assert_eq!(args_wrap[0], "--");
            assert_eq!(args_wrap[1], "/bin/sh");
            assert_eq!(args_wrap[2], "-c");
            assert!(args_wrap[3].contains("gnome-keyring-daemon --start"));
            assert!(args_wrap[3].contains("</dev/null"));
            assert!(args_wrap[3].contains("exec \"$@\""));
            assert_eq!(&args_wrap[4..], &["--", "claude", "--help"]);
        }

        #[test]
        fn test_require_env_fails_loud_when_missing() {
            let err = require_env("GSHELL_NONEXISTENT_TEST_VAR_XYZ").expect_err("should fail");
            assert!(err.contains("GSHELL_NONEXISTENT_TEST_VAR_XYZ"));
        }

        #[test]
        fn test_parse_bool_env_and_resolve_guest_home() {
            assert!(parse_bool_env("GSHELL_ALLOW_USERNS", None).expect("default true"));
            assert!(parse_bool_env("GSHELL_ALLOW_USERNS", Some("")).expect("empty true"));
            assert!(parse_bool_env("GSHELL_ALLOW_USERNS", Some("1")).expect("1 true"));
            assert!(parse_bool_env("GSHELL_ALLOW_USERNS", Some("TRUE")).expect("TRUE true"));
            assert!(!parse_bool_env("GSHELL_ALLOW_USERNS", Some("0")).expect("0 false"));
            assert!(!parse_bool_env("GSHELL_ALLOW_USERNS", Some(" false ")).expect("false"));
            assert!(parse_bool_env("GSHELL_ALLOW_USERNS", Some("maybe")).is_err());

            assert_eq!(resolve_guest_home(Some("/root/.claude")), "/root");
            assert_eq!(resolve_guest_home(Some("/root")), "/root");
            assert_eq!(resolve_guest_home(Some("/sandbox/.gemini")), "/sandbox");
            assert_eq!(resolve_guest_home(Some("/rootish/.claude")), "/sandbox");
            assert_eq!(resolve_guest_home(None), "/sandbox");
        }

        #[test]
        fn test_parse_mcp_stdio_and_upstream_env() {
            let m1 =
                parse_args(["--mcp-stdio"].into_iter().map(String::from)).expect("parse default");
            assert_eq!(
                m1,
                GuestMode::McpStdio {
                    addr: None,
                    server: None,
                }
            );
            let m2 = parse_args(
                [
                    "--mcp-stdio",
                    "--addr",
                    "127.0.0.1:41234",
                    "--server",
                    "github",
                ]
                .into_iter()
                .map(String::from),
            )
            .expect("parse explicit addr and server");
            assert_eq!(
                m2,
                GuestMode::McpStdio {
                    addr: Some("127.0.0.1:41234".to_string()),
                    server: Some("github".to_string()),
                }
            );
            assert!(
                parse_args(
                    ["--mcp-stdio", "--server", "../bad"]
                        .into_iter()
                        .map(String::from)
                )
                .is_err()
            );
            assert!(parse_args(["--mcp-stdio", "--bogus"].into_iter().map(String::from)).is_err());

            assert_eq!(mcp_upstream_from_values(None, None).expect("none"), None);
            assert_eq!(
                mcp_upstream_from_values(Some("/run/gshell/mcp.sock"), None).expect("uds"),
                Some(UpstreamTarget::Uds(PathBuf::from("/run/gshell/mcp.sock")))
            );
            assert_eq!(
                mcp_upstream_from_values(None, Some("127.0.0.1:9999")).expect("tcp"),
                Some(UpstreamTarget::Tcp("127.0.0.1:9999".to_string()))
            );
            assert!(mcp_upstream_from_values(Some("/a.sock"), Some("127.0.0.1:1")).is_err());

            assert!(validate_loopback_addr("127.0.0.1:41234").is_ok());
            assert!(validate_loopback_addr("localhost:41234").is_ok());
            assert!(validate_loopback_addr("[::1]:41234").is_ok());
            assert!(validate_loopback_addr("evil.example.com:41234").is_err());
            assert!(validate_loopback_addr("127.0.0.1:0").is_err());
        }

        #[allow(unsafe_code)] // Sets up child process group via pre_exec/setpgid/kill to verify signal forwarding.
        #[test]
        fn test_forward_signal_to_child_process_group_grandchild() {
            use std::os::unix::process::CommandExt;
            use std::time::{Duration, Instant};

            let base = env::temp_dir().join(format!("gshell-guest-sigwinch-{}", process::id()));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(&base).expect("mkdir");
            let ready = base.join("ready");
            let marker = base.join("marker");

            // Simulate dbus-run-session sitting between PID-1 gshell-guest and the agent.
            let mut cmd = Command::new("/bin/sh");
            cmd.arg("-c")
            .arg(
                r#"sh -c 'marker="$1"; ready="$2"; trap "echo winch-ok > \"$marker\"; exit 0" WINCH; echo ready > "$ready"; i=0; while [ "$i" -lt 100 ]; do sleep 0.05; i=$((i + 1)); done; exit 1' _ "$1" "$2" & wait $!"#,
            )
            .arg("_")
            .arg(&marker)
            .arg(&ready);
            unsafe {
                cmd.pre_exec(|| {
                    let _ = setpgid(0, 0);
                    reset_child_signal_handlers();
                    Ok(())
                });
            }
            let mut child = cmd.spawn().expect("spawn parent wrapper");
            let cpid = child.id() as i32;
            let _ = unsafe { setpgid(cpid, cpid) };
            CHILD_PID.store(cpid, Ordering::SeqCst);

            let deadline = Instant::now() + Duration::from_secs(5);
            while !ready.is_file() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(20));
            }
            assert!(ready.is_file(), "grandchild did not become ready in time");

            let pgid_probe = unsafe { kill(-cpid, 0) };
            let probe_err = if pgid_probe != 0 {
                Some(io::Error::last_os_error())
            } else {
                None
            };

            if let Some(err) = probe_err {
                let _ = child.kill();
                let _ = child.wait();
                CHILD_PID.store(0, Ordering::SeqCst);
                if err.raw_os_error() != Some(1) {
                    let _ = fs::remove_dir_all(&base);
                    panic!("unexpected error probing child process group -{cpid}: {err}");
                }

                // Seccomp-restricted containers can deny kill(-pgid, sig) with EPERM;
                // still exercise forward_signal_handler's direct-PID fallback end-to-end.
                let direct_ready = base.join("direct-ready");
                let direct_marker = base.join("direct-marker");
                let mut direct_cmd = Command::new("/bin/sh");
                direct_cmd
                .arg("-c")
                .arg(
                    r#"marker="$1"; ready="$2"; trap 'echo direct-winch-ok > "$marker"; exit 0' WINCH; echo ready > "$ready"; i=0; while [ "$i" -lt 100 ]; do sleep 0.05; i=$((i + 1)); done; exit 1"#,
                )
                .arg("_")
                .arg(&direct_marker)
                .arg(&direct_ready);
                unsafe {
                    direct_cmd.pre_exec(|| {
                        let _ = setpgid(0, 0);
                        reset_child_signal_handlers();
                        Ok(())
                    });
                }
                let mut direct_child = direct_cmd.spawn().expect("spawn direct child");
                let dpid = direct_child.id() as i32;
                let _ = unsafe { setpgid(dpid, dpid) };
                CHILD_PID.store(dpid, Ordering::SeqCst);

                let d_deadline = Instant::now() + Duration::from_secs(5);
                while !direct_ready.is_file() && Instant::now() < d_deadline {
                    thread::sleep(Duration::from_millis(20));
                }
                assert!(
                    direct_ready.is_file(),
                    "direct child did not become ready in time"
                );

                forward_signal_handler(SIGWINCH_NUM);

                let d_status = direct_child.wait().expect("wait direct child");
                CHILD_PID.store(0, Ordering::SeqCst);
                let d_got = fs::read_to_string(&direct_marker).unwrap_or_default();
                let _ = fs::remove_dir_all(&base);
                assert!(
                    d_status.success(),
                    "direct child did not exit cleanly after SIGWINCH fallback: {d_status}"
                );
                assert_eq!(d_got.trim(), "direct-winch-ok");
                return;
            }

            forward_signal_handler(SIGWINCH_NUM);

            let status = child.wait().expect("wait child");
            CHILD_PID.store(0, Ordering::SeqCst);
            let got = fs::read_to_string(&marker).unwrap_or_default();
            let _ = fs::remove_dir_all(&base);

            assert!(
                status.success(),
                "grandchild did not exit cleanly after SIGWINCH: {status}"
            );
            assert_eq!(got.trim(), "winch-ok");
        }

        #[test]
        fn test_mcp_stdio_select_handshake_against_mock_gateway() {
            use std::io::BufRead;
            use std::net::TcpListener;

            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock gw");
            let addr = listener.local_addr().expect("addr").to_string();
            let srv = thread::spawn(move || {
                let (mut sock, _) = listener.accept().expect("accept");
                let mut reader = io::BufReader::new(sock.try_clone().expect("clone"));
                let mut line = String::new();
                reader.read_line(&mut line).expect("read select");
                if line.trim() == "MCP-SELECT github" {
                    sock.write_all(b"OK\n").expect("write ok");
                } else {
                    sock.write_all(b"ERR unknown_mcp_server\n")
                        .expect("write err");
                }
                sock.flush().expect("flush");
            });
            // Reject unknown server name loudly before spawning stdio relay.
            let addr_err = addr.clone();
            let srv_err = thread::spawn(move || {
                let mut sock = TcpStream::connect(&addr_err).expect("connect dummy");
                let _ = sock.write_all(b"noop\n");
            });
            srv_err.join().expect("join dummy");
            srv.join().expect("join srv");

            let listener2 = TcpListener::bind("127.0.0.1:0").expect("bind mock gw2");
            let addr2 = listener2.local_addr().expect("addr2").to_string();
            let srv2 = thread::spawn(move || {
                let (mut sock, _) = listener2.accept().expect("accept2");
                let mut reader = io::BufReader::new(sock.try_clone().expect("clone2"));
                let mut line = String::new();
                reader.read_line(&mut line).expect("read select2");
                assert_eq!(line.trim(), "MCP-SELECT nonexistent");
                sock.write_all(b"ERR unknown_mcp_server\n")
                    .expect("write err2");
                sock.flush().expect("flush2");
            });
            let err = run_mcp_stdio(Some(addr2), Some("nonexistent".to_string()))
                .expect_err("unknown server must fail");
            assert!(err.contains("unknown_mcp_server"), "unexpected: {err}");
            srv2.join().expect("join srv2");
        }

        #[allow(unsafe_code)] // Sets/removes GSHELL_GIT_SIGN_LOCAL_ADDR in Rust 2024 test for mock bridge roundtrip.
        #[test]
        fn test_parse_git_sign_args_and_roundtrip_mock_bridge() {
            use std::net::TcpListener;

            assert_eq!(
                parse_args(
                    ["--git-sign", "--status-fd=2", "-bsau", "KEY123"]
                        .into_iter()
                        .map(String::from)
                )
                .expect("parse git-sign"),
                GuestMode::GitSign {
                    args: vec![
                        "--status-fd=2".to_string(),
                        "-bsau".to_string(),
                        "KEY123".to_string(),
                    ]
                }
            );

            assert_eq!(
                classify_git_sign_args(&[
                    "--status-fd=2".to_string(),
                    "-bsau".to_string(),
                    "KEY123".to_string()
                ])
                .expect("gpg args"),
                GitSignInvocation::OpenPgp
            );
            assert_eq!(
                classify_git_sign_args(&[
                    "-Y".to_string(),
                    "sign".to_string(),
                    "-n".to_string(),
                    "git".to_string(),
                    "-f".to_string(),
                    "/nope".to_string(),
                    "/tmp/payload".to_string()
                ])
                .expect("ssh args"),
                GitSignInvocation::Ssh {
                    payload_path: PathBuf::from("/tmp/payload")
                }
            );
            assert!(classify_git_sign_args(&["--verify".to_string()]).is_err());
            assert!(classify_git_sign_args(&["--decrypt".to_string()]).is_err());
            assert!(
                classify_git_sign_args(&[
                    "-Y".to_string(),
                    "verify".to_string(),
                    "-n".to_string(),
                    "git".to_string(),
                    "/tmp/payload".to_string()
                ])
                .is_err()
            );

            // SSH round-trip against mock loopback bridge.
            let base = env::temp_dir().join(format!("gshell-guest-gitsign-{}", process::id()));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(&base).expect("mkdir");
            let payload_file = base.join("commit.txt");
            let payload = b"tree 0000000000000000000000000000000000000000\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nhi\n";
            fs::write(&payload_file, payload).expect("write payload");

            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock gs");
            let addr = listener.local_addr().expect("addr").to_string();
            let fake_sig = b"-----BEGIN SSH SIGNATURE-----\nMOCK\n-----END SSH SIGNATURE-----\n";
            let srv = thread::spawn(move || {
                let (mut sock, _) = listener.accept().expect("accept");
                let line = read_line_bounded(&mut sock, 256).expect("read hdr");
                assert_eq!(line, format!("GIT-SIGN-V1 ssh {}", payload.len()));
                let mut got = vec![0u8; payload.len()];
                sock.read_exact(&mut got).expect("read payload");
                assert_eq!(got, payload);
                let resp = format!("OK {} 0\n", fake_sig.len());
                sock.write_all(resp.as_bytes()).expect("write resp hdr");
                sock.write_all(fake_sig).expect("write sig");
                sock.flush().expect("flush");
            });
            unsafe {
                env::set_var("GSHELL_GIT_SIGN_LOCAL_ADDR", &addr);
            }
            let rc = run_git_sign(&[
                "-Y".to_string(),
                "sign".to_string(),
                "-n".to_string(),
                "git".to_string(),
                "-f".to_string(),
                "/nonexistent".to_string(),
                payload_file.to_string_lossy().into_owned(),
            ])
            .expect("ssh sign ok");
            unsafe {
                env::remove_var("GSHELL_GIT_SIGN_LOCAL_ADDR");
            }
            srv.join().expect("join srv");
            assert_eq!(rc, 0);
            let sig_out = fs::read(base.join("commit.txt.sig")).expect("read sig");
            assert_eq!(sig_out, fake_sig);
            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn test_persist_init_exec_child_and_session_env() {
            assert_eq!(
                parse_args(["--persist-init"].into_iter().map(String::from)).expect("persist-init"),
                GuestMode::PersistInit
            );
            assert!(
                parse_args(["--persist-init", "--extra"].into_iter().map(String::from)).is_err()
            );
            assert_eq!(
                parse_args(
                    [
                        "--exec-child",
                        "--workdir",
                        "/workspace/sub",
                        "--",
                        "hermes",
                        "-q",
                        "hi"
                    ]
                    .into_iter()
                    .map(String::from)
                )
                .expect("exec-child"),
                GuestMode::ExecChild {
                    workdir: Some(PathBuf::from("/workspace/sub")),
                    cmd: "hermes".to_string(),
                    args: vec!["-q".to_string(), "hi".to_string()],
                }
            );

            let base = env::temp_dir().join(format!("gshell-guest-sessenv-{}", process::id()));
            let _ = fs::remove_dir_all(&base);
            let env_path = base.join("session-env");
            write_session_env(
                &env_path,
                &[
                    ("GSHELL_SANDBOX_ID", "gs-abc".to_string()),
                    ("HTTP_PROXY", "http://127.0.0.1:3128".to_string()),
                ],
            )
            .expect("write session-env");
            let got = read_session_env(&env_path).expect("read session-env");
            assert!(got.contains(&("GSHELL_SANDBOX_ID".to_string(), "gs-abc".to_string())));
            assert!(got.contains(&(
                "HTTP_PROXY".to_string(),
                "http://127.0.0.1:3128".to_string()
            )));

            assert!(
                write_session_env(
                    &env_path,
                    &[("GSHELL_HMAC_SECRET", "must-fail".to_string())]
                )
                .is_err()
            );
            assert!(
                write_session_env(&env_path, &[("HTTP_PROXY", "http://a\nb".to_string())]).is_err()
            );
            let _ = fs::remove_dir_all(&base);
        }

        #[allow(unsafe_code)] // Calls POSIX getpid(2) for a unique temp directory name.
        #[test]
        fn test_seed_guest_kubeconfig_replaces_port_and_sets_0600() {
            use std::os::unix::fs::PermissionsExt;

            let base =
                env::temp_dir().join(format!("gshell-guest-kube-seed-{}", unsafe { getpid() }));
            let _ = fs::remove_dir_all(&base);
            let home = base.join("home");
            fs::create_dir_all(&home).expect("mkdir home");
            let seed = base.join("kubeconfig.seed");
            fs::write(
            &seed,
            "apiVersion: v1\nkind: Config\nclusters:\n  - name: a\n    cluster:\n      server: \"http://127.0.0.1:__GSHELL_KUBE_PORT__/ctx/a\"\n",
        )
        .expect("write seed");
            let out = seed_guest_kubeconfig(&home, &seed, 43210, false).expect("seeded");
            let dst = PathBuf::from(&out);
            assert_eq!(dst, home.join(".kube/config"));
            let txt = fs::read_to_string(&dst).expect("read config");
            assert!(txt.contains("http://127.0.0.1:43210/ctx/a"), "{txt}");
            assert!(!txt.contains("__GSHELL_KUBE_PORT__"), "{txt}");
            assert_eq!(
                fs::metadata(&dst).expect("stat").permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(home.join(".kube"))
                    .expect("stat dir")
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            let _ = fs::remove_dir_all(&base);
        }

        #[allow(unsafe_code)] // Calls POSIX getpid(2) for a unique temp directory name.
        #[test]
        fn test_kube_seed_watcher_refreshes_config_on_atomic_rename() {
            let base =
                env::temp_dir().join(format!("gshell-guest-kube-watch-{}", unsafe { getpid() }));
            let _ = fs::remove_dir_all(&base);
            let home = base.join("home");
            let seed_dir = base.join("seed");
            fs::create_dir_all(&home).expect("mkdir home");
            fs::create_dir_all(&seed_dir).expect("mkdir seed");
            let seed = seed_dir.join("kubeconfig.seed");
            fs::write(
            &seed,
            "apiVersion: v1\nkind: Config\ncontexts:\n  - name: dal2alpha\n    context:\n      server: \"http://127.0.0.1:__GSHELL_KUBE_PORT__/ctx/dal2alpha\"\n",
        )
        .expect("write initial seed");
            let dst =
                PathBuf::from(seed_guest_kubeconfig(&home, &seed, 43210, false).expect("init"));
            let watcher = KubeSeedWatcher::spawn(home.clone(), seed.clone(), 43210, false);

            thread::sleep(Duration::from_millis(50));
            let tmp = seed_dir.join(".kubeconfig.seed.tmp");
            fs::write(
            &tmp,
            "apiVersion: v1\nkind: Config\ncontexts:\n  - name: do-ric1-beta\n    context:\n      server: \"http://127.0.0.1:__GSHELL_KUBE_PORT__/ctx/do-ric1-beta\"\n",
        )
        .expect("write updated seed");
            fs::rename(&tmp, &seed).expect("atomic rename");

            let deadline = Instant::now() + Duration::from_secs(5);
            let mut updated = String::new();
            while Instant::now() < deadline {
                updated = fs::read_to_string(&dst).unwrap_or_default();
                if updated.contains("do-ric1-beta") && updated.contains("43210") {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
            drop(watcher);
            assert!(
                updated.contains("do-ric1-beta") && updated.contains("43210"),
                "{updated}"
            );
            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn test_orca_bot_runtime_json_trampoline_and_mcp_roundtrip() {
            use std::net::TcpListener;
            use std::os::unix::fs::PermissionsExt;

            let base = PathBuf::from(format!("/tmp/gb-guest-{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let sock = base.join("sock").join("orca.sock");
            let udp = base.join("userdata");
            let bin = base.join("bin");

            let rt_path = write_orca_bot_runtime_json(&udp, "rt-abc", &sock).expect("write rt");
            let rt_mode = fs::metadata(&rt_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(rt_mode, 0o600);
            let rt_txt = fs::read_to_string(&rt_path).expect("read rt");
            assert!(rt_txt.contains("\"runtimeId\":\"rt-abc\""), "{rt_txt}");
            assert!(rt_txt.contains("gshell-orca-bot-proxy"), "{rt_txt}");
            assert!(
                rt_txt.contains(&sock.to_string_lossy().into_owned()),
                "{rt_txt}"
            );

            let tramp =
                write_orca_bot_trampoline(&bin, &udp, Path::new("/run/gshell/gshell-guest"))
                    .expect("write tramp");
            let tramp_mode = fs::metadata(&tramp).expect("meta").permissions().mode() & 0o777;
            assert_eq!(tramp_mode, 0o755);
            let tramp_txt = fs::read_to_string(&tramp).expect("read tramp");
            assert!(tramp_txt.contains("--orca-bot-mcp"), "{tramp_txt}");
            assert!(tramp_txt.contains("ORCA_CLI_HANDOFF="), "{tramp_txt}");
            assert!(
                tramp_txt.contains("ORCA_RUNTIME_SOURCE_PROFILE_PATH"),
                "{tramp_txt}"
            );

            let parsed_pos = parse_orca_bot_mcp_args(&[
                "mcp".to_string(),
                "connect".to_string(),
                "slack-1".to_string(),
                "--agent".to_string(),
                "claude".to_string(),
                "--outside-workspace".to_string(),
            ])
            .expect("parse positional");
            assert_eq!(
                parsed_pos,
                OrcaBotMcpArgs {
                    mode: "connect".to_string(),
                    id: "slack-1".to_string(),
                    agent: "claude".to_string(),
                    workspace: None,
                    outside_workspace: true,
                }
            );

            let parsed_exec = parse_orca_bot_mcp_args(&[
                "mcp".to_string(),
                "exec".to_string(),
                "--id=linear-2".to_string(),
                "--agent=codex".to_string(),
                "--workspace=ws-4".to_string(),
            ])
            .expect("parse exec flags");
            assert_eq!(parsed_exec.mode, "exec");
            assert_eq!(parsed_exec.id, "linear-2");
            assert_eq!(parsed_exec.agent, "codex");
            assert_eq!(parsed_exec.workspace.as_deref(), Some("ws-4"));

            // Verify mock TCP roundtrip rejects ERR cleanly and accepts OK.
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("local_addr").to_string();
            let srv = thread::spawn(move || {
                let (mut s, _) = listener.accept().expect("accept");
                let line = read_line_bounded(&mut s, 4096).expect("read");
                assert!(line.contains("\"mode\":\"connect\""), "{line}");
                assert!(line.contains("\"id\":\"slack-1\""), "{line}");
                s.write_all(b"ERR denied\n").expect("write");
                s.flush().expect("flush");
            });
            let err = run_orca_bot_mcp_with_addr(
                &addr,
                &[
                    "mcp".to_string(),
                    "connect".to_string(),
                    "slack-1".to_string(),
                    "--agent".to_string(),
                    "claude".to_string(),
                ],
            )
            .expect_err("expected ERR rejection");
            assert!(err.contains("ERR denied"), "{err}");
            srv.join().expect("join");

            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn test_git_cred_client_roundtrip_escapes_and_gitconfig_overrides() {
            use std::net::TcpListener;

            let base = PathBuf::from(format!("/tmp/gc-guest-{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let home = base.join("home");
            fs::create_dir_all(&home).expect("mkdir home");
            let git_seed = base.join("gitconfig.seed");
            fs::write(
            &git_seed,
            "[credential \"https://github.com\"]\n\thelper = !/usr/bin/gh auth git-credential\n[credential \"https://git.corp.local\"]\n\thelper = store\n",
        )
        .expect("write git seed");
            seed_guest_home_files_from(
                &home,
                &base.join("missing.json"),
                &git_seed,
                None,
                None,
                Some("/run/gshell/gshell-git-cred"),
                false,
            );
            let gc_txt = fs::read_to_string(home.join(".gitconfig")).expect("read gitconfig");
            assert!(
                gc_txt.contains("[credential]\n\thelper =\n\thelper = /run/gshell/gshell-git-cred")
            );
            assert!(gc_txt.contains(
            "[credential \"https://github.com\"]\n\thelper =\n\thelper = /run/gshell/gshell-git-cred"
        ));
            assert!(gc_txt.contains(
            "[credential \"https://gist.github.com\"]\n\thelper =\n\thelper = /run/gshell/gshell-git-cred"
        ));
            assert!(gc_txt.contains(
            "[credential \"https://git.corp.local\"]\n\thelper =\n\thelper = /run/gshell/gshell-git-cred"
        ));

            // store and erase are no-ops.
            assert_eq!(
                run_git_cred_with_addr("127.0.0.1:1", &["store".to_string()], "").expect("store"),
                None
            );
            assert_eq!(
                run_git_cred_with_addr("127.0.0.1:1", &["erase".to_string()], "").expect("erase"),
                None
            );

            // Non-HTTPS rejected.
            assert!(
                run_git_cred_with_addr(
                    "127.0.0.1:1",
                    &["get".to_string()],
                    "protocol=http\nhost=github.com\n\n"
                )
                .is_err()
            );

            // Mock TCP roundtrip with escaped quote in password.
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("addr").to_string();
            let srv = thread::spawn(move || {
                let (mut s, _) = listener.accept().expect("accept");
                let line = read_line_bounded(&mut s, 4096).expect("read");
                assert!(line.contains("\"action\":\"get\""), "{line}");
                assert!(line.contains("\"host\":\"github.com\""), "{line}");
                s.write_all(
                    b"{\"ok\":true,\"username\":\"x-access-token\",\"password\":\"tok\\\"123\"}\n",
                )
                .expect("write");
                s.flush().expect("flush");
            });
            let out = run_git_cred_with_addr(
                &addr,
                &["get".to_string()],
                "protocol=https\nhost=github.com\n\n",
            )
            .expect("get ok")
            .expect("stdout payload");
            assert_eq!(
                out,
                "protocol=https\nhost=github.com\nusername=x-access-token\npassword=tok\"123\n\n"
            );
            srv.join().expect("join");

            // Error response propagates message.
            let listener2 = TcpListener::bind("127.0.0.1:0").expect("bind2");
            let addr2 = listener2.local_addr().expect("addr2").to_string();
            let srv2 = thread::spawn(move || {
                let (mut s, _) = listener2.accept().expect("accept2");
                let _ = read_line_bounded(&mut s, 4096);
                s.write_all(
                    b"{\"ok\":false,\"code\":\"host_denied\",\"message\":\"denied host\"}\n",
                )
                .expect("write2");
                s.flush().expect("flush2");
            });
            let err = run_git_cred_with_addr(
                &addr2,
                &["get".to_string()],
                "protocol=https\nhost=evil.example\n\n",
            )
            .expect_err("expected error");
            assert!(err.contains("denied host"), "{err}");
            srv2.join().expect("join2");

            let _ = fs::remove_dir_all(&base);
        }
    }
} // mod unix_main
