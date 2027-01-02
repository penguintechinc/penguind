//! Optional OS-native confinement planner and JSON-RPC tool matcher for MCP servers.
//!
//! Compiles per-MCP Linux Landlock (`ABI v1..v4`) and macOS Seatbelt SBPL plans
//! when `mcp_servers.<name>.isolation.mode` is set to `os` (Option 2). Option 1
//! (`host`, default) runs directly on the host without OS confinement. `gvisor`
//! is intentionally excluded for MCP servers.

use crate::flags::FeatureFlags;
use crate::landlock::{LandlockMode, LandlockPathRule, LandlockPlan};
use crate::policy::{
    FORBIDDEN_MCP_HOME_PREFIXES, McpIsolationMode, McpServerRule, expand_mcp_tilde_path,
    validate_mcp_isolation_path,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

/// System directories mounted read-only for OS-confined MCP server processes.
const SYSTEM_RO_DIRS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/etc",
    "/opt/homebrew",
    "/usr/local",
    "/nix/store",
    "/run/systemd/resolve",
    "/proc",
    "/sys",
];

/// Device and scratch paths granted read-write access to OS-confined MCP servers.
const SYSTEM_RW_PATHS: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/tmp",
];

/// Compiled OS-native confinement plan for spawning a host MCP server target.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpOsIsolationPlan {
    /// Requested isolation tier (`host` or `os`).
    pub mode: McpIsolationMode,
    /// Whether OS confinement is active after applying feature flag kill-switches.
    pub effective_enforced: bool,
    /// Linux Landlock filesystem + optional ABI v4 TCP port plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux_landlock: Option<LandlockPlan>,
    /// macOS Seatbelt SBPL profile passed to `/usr/bin/sandbox-exec -p`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_seatbelt_profile: Option<String>,
}

/// Inserts a Landlock path rule where read-write (`false`) overrides read-only (`true`).
fn insert_rule(map: &mut BTreeMap<PathBuf, bool>, path: PathBuf, read_only: bool) {
    if path.as_os_str().is_empty() {
        return;
    }
    map.entry(path)
        .and_modify(|existing_ro| *existing_ro = *existing_ro && read_only)
        .or_insert(read_only);
}

/// Escapes a string literal for inclusion inside a macOS Seatbelt SBPL profile.
fn escape_sbpl_str(s: &str) -> Result<String, String> {
    if s.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(format!(
            "MCP Seatbelt path contains forbidden control character: {s:?}"
        ));
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    Ok(out)
}

/// Returns `path` plus its macOS `/private` symlink alias when applicable.
fn sbpl_path_variants(path: &Path) -> Vec<PathBuf> {
    let mut out = vec![path.to_path_buf()];
    let raw = path.to_string_lossy();
    let alt = if raw == "/tmp"
        || raw.starts_with("/tmp/")
        || raw == "/var"
        || raw.starts_with("/var/")
        || raw == "/etc"
        || raw.starts_with("/etc/")
    {
        Some(PathBuf::from(format!("/private{raw}")))
    } else if let Some(stripped) = raw.strip_prefix("/private") {
        if stripped == "/tmp"
            || stripped.starts_with("/tmp/")
            || stripped == "/var"
            || stripped.starts_with("/var/")
            || stripped == "/etc"
            || stripped.starts_with("/etc/")
        {
            Some(PathBuf::from(stripped))
        } else {
            None
        }
    } else {
        None
    };
    if let Some(candidate) = alt
        && !out.contains(&candidate)
    {
        out.push(candidate);
    }
    out
}

/// Appends `(action_op (subpath "<variant>"))` lines for all macOS path variants.
fn push_sbpl_subpath_rules(sb: &mut String, action_op: &str, path: &Path) -> Result<(), String> {
    for variant in sbpl_path_variants(path) {
        let escaped = escape_sbpl_str(&variant.to_string_lossy())?;
        sb.push_str(&format!("({action_op} (subpath \"{escaped}\"))\n"));
    }
    Ok(())
}

/// Collects safe read-only parent/venv runtime directories for an MCP executable path.
fn collect_cmd_runtime_dirs(exe: &Path, out: &mut Vec<PathBuf>) {
    let Some(parent) = exe.parent() else {
        return;
    };
    let mut push_if_safe = |candidate: &Path| {
        let s = candidate.to_string_lossy();
        if validate_mcp_isolation_path(&s, "mcp command dir").is_ok()
            && !out.iter().any(|existing| existing == candidate)
        {
            out.push(candidate.to_path_buf());
        }
    };
    push_if_safe(parent);
    if parent.file_name() == Some(OsStr::new("bin"))
        && let Some(grandparent) = parent.parent()
    {
        push_if_safe(grandparent);
    }
}

/// Resolves the optional read-only host `keys.env` path for OS-isolated HTTP MCP bridges.
fn resolve_http_keys_file() -> Option<PathBuf> {
    if let Some(explicit) = env::var_os("GSHELL_KEYS_FILE").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(explicit));
    }
    env::var_os("GSHELL_CONFIG_DIR")
        .filter(|v| !v.is_empty())
        .map(|d| PathBuf::from(d).join("keys.env"))
}

/// Builds a macOS Seatbelt SBPL profile string for an OS-isolated MCP server.
fn compile_mcp_seatbelt_profile(
    rule: &McpServerRule,
    cmd_ro_dirs: &[PathBuf],
    fs_ro: &[PathBuf],
    fs_rw: &[PathBuf],
    home_dir: Option<&Path>,
    tmp_dir: &Path,
) -> Result<String, String> {
    let mut sb = String::from("(version 1)\n(allow default)\n");

    let mut ports = rule.isolation.allow_tcp_ports.clone();
    ports.sort_unstable();
    ports.dedup();
    ports.retain(|&p| p > 0);

    // 1. Network confinement.
    if !rule.isolation.allow_network && !rule.isolation.allow_loopback {
        sb.push_str("(deny network-outbound)\n");
        sb.push_str("(deny network-inbound)\n");
    } else if !rule.isolation.allow_network && rule.isolation.allow_loopback {
        sb.push_str("(deny network-outbound)\n");
        sb.push_str("(allow network-outbound (local unix))\n");
        if ports.is_empty() {
            sb.push_str("(allow network-outbound (remote ip \"localhost:*\"))\n");
        } else {
            for port in &ports {
                sb.push_str(&format!(
                    "(allow network-outbound (remote tcp \"localhost:{port}\"))\n"
                ));
            }
        }
    } else if !ports.is_empty() {
        sb.push_str("(deny network-outbound)\n");
        sb.push_str("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))\n");
        sb.push_str("(allow network-outbound (remote udp \"*:53\"))\n");
        for port in &ports {
            sb.push_str(&format!(
                "(allow network-outbound (remote tcp \"*:{port}\"))\n"
            ));
        }
    }

    // 2. Write confinement.
    sb.push_str("(deny file-write*)\n");
    for dev_lit in [
        "/dev/null",
        "/dev/zero",
        "/dev/random",
        "/dev/urandom",
        "/dev/tty",
        "/dev/dtracehelper",
    ] {
        sb.push_str(&format!("(allow file-write* (literal \"{dev_lit}\"))\n"));
    }
    push_sbpl_subpath_rules(&mut sb, "allow file-write*", Path::new("/tmp"))?;
    push_sbpl_subpath_rules(&mut sb, "allow file-write*", tmp_dir)?;
    for p in fs_rw {
        push_sbpl_subpath_rules(&mut sb, "allow file-write*", p)?;
    }

    // 3. Home read confinement.
    if let Some(home) = home_dir {
        push_sbpl_subpath_rules(&mut sb, "deny file-read-data", home)?;
        for p in cmd_ro_dirs {
            push_sbpl_subpath_rules(&mut sb, "allow file-read-data", p)?;
        }
        for p in fs_ro {
            push_sbpl_subpath_rules(&mut sb, "allow file-read-data", p)?;
        }
        for p in fs_rw {
            push_sbpl_subpath_rules(&mut sb, "allow file-read-data", p)?;
        }

        // 4. Final explicit denies (SBPL last-match precedence).
        for chain in FORBIDDEN_MCP_HOME_PREFIXES {
            let mut target = home.to_path_buf();
            for seg in *chain {
                target = target.join(seg);
            }
            push_sbpl_subpath_rules(&mut sb, "deny file-read* file-write*", &target)?;
        }
    }

    Ok(sb)
}

/// Compiles Linux Landlock and macOS Seatbelt plans for an MCP server rule.
///
/// Returns `effective_enforced: false` when `isolation.mode == Host` or when
/// the `gshell.disable-mcp-isolation` kill-switch is active.
pub fn compile_mcp_os_isolation_plan(
    rule: &McpServerRule,
    expanded_cmd: &Path,
    home_dir: Option<&Path>,
    tmp_dir: &Path,
    flags: &FeatureFlags,
) -> Result<McpOsIsolationPlan, String> {
    if rule.isolation.mode == McpIsolationMode::Host {
        return Ok(McpOsIsolationPlan {
            mode: McpIsolationMode::Host,
            effective_enforced: false,
            linux_landlock: None,
            macos_seatbelt_profile: None,
        });
    }
    if !flags.mcp_isolation_enabled() {
        tracing::warn!("MCP OS isolation disabled via gshell.disable-mcp-isolation flag");
        return Ok(McpOsIsolationPlan {
            mode: McpIsolationMode::Os,
            effective_enforced: false,
            linux_landlock: None,
            macos_seatbelt_profile: None,
        });
    }

    let mut cmd_ro_dirs: Vec<PathBuf> = Vec::new();
    collect_cmd_runtime_dirs(expanded_cmd, &mut cmd_ro_dirs);
    if let Ok(canon) = fs::canonicalize(expanded_cmd)
        && canon != expanded_cmd
    {
        collect_cmd_runtime_dirs(&canon, &mut cmd_ro_dirs);
    }

    let mut fs_ro: Vec<PathBuf> = rule
        .isolation
        .fs_ro
        .iter()
        .map(|p| expand_mcp_tilde_path(p, home_dir))
        .collect();
    if rule.transport == "http"
        && rule.auth.mode != "none"
        && let Some(keys_file) = resolve_http_keys_file()
        && !fs_ro.iter().any(|existing| existing == &keys_file)
    {
        fs_ro.push(keys_file);
    }
    let fs_rw: Vec<PathBuf> = rule
        .isolation
        .fs_rw
        .iter()
        .map(|p| expand_mcp_tilde_path(p, home_dir))
        .collect();

    let ll_mode = if !flags.landlock_enabled() {
        tracing::warn!("MCP Linux Landlock disabled via gshell.disable-landlock flag");
        LandlockMode::Disabled
    } else if rule.isolation.compatibility == "hard_requirement" {
        LandlockMode::HardRequirement
    } else {
        LandlockMode::BestEffort
    };

    let mut ll_map: BTreeMap<PathBuf, bool> = BTreeMap::new();
    for dir in SYSTEM_RO_DIRS {
        insert_rule(&mut ll_map, PathBuf::from(dir), true);
    }
    for path in SYSTEM_RW_PATHS {
        insert_rule(&mut ll_map, PathBuf::from(path), false);
    }
    insert_rule(&mut ll_map, tmp_dir.to_path_buf(), false);
    for dir in &cmd_ro_dirs {
        insert_rule(&mut ll_map, dir.clone(), true);
    }
    for p in &fs_ro {
        insert_rule(&mut ll_map, p.clone(), true);
    }
    for p in &fs_rw {
        insert_rule(&mut ll_map, p.clone(), false);
    }

    let net_tcp_connect_ports = if !rule.isolation.allow_network && !rule.isolation.allow_loopback {
        Some(Vec::new())
    } else if !rule.isolation.allow_tcp_ports.is_empty() {
        let mut ports = rule.isolation.allow_tcp_ports.clone();
        ports.sort_unstable();
        ports.dedup();
        ports.retain(|&p| p > 0);
        Some(ports)
    } else {
        if rule.isolation.allow_loopback && !rule.isolation.allow_network {
            tracing::debug!(
                "MCP allow_loopback=true with empty allow_tcp_ports: Linux Landlock filters TCP by port rather than IP"
            );
        }
        None
    };

    let linux_landlock = Some(LandlockPlan {
        mode: ll_mode,
        rules: ll_map
            .into_iter()
            .map(|(path, read_only)| LandlockPathRule { path, read_only })
            .collect(),
        net_tcp_connect_ports,
    });

    let macos_seatbelt_profile = if flags.seatbelt_enabled() {
        Some(compile_mcp_seatbelt_profile(
            rule,
            &cmd_ro_dirs,
            &fs_ro,
            &fs_rw,
            home_dir,
            tmp_dir,
        )?)
    } else {
        tracing::warn!("MCP macOS Seatbelt disabled via gshell.disable-seatbelt flag");
        None
    };

    Ok(McpOsIsolationPlan {
        mode: McpIsolationMode::Os,
        effective_enforced: true,
        linux_landlock,
        macos_seatbelt_profile,
    })
}

/// Iterative wildcard matcher supporting `*` (0..n chars) and `?` (1 char).
fn glob_match(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == '?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Evaluates whether an MCP tool name is permitted by `allow_tools` and `deny_tools`.
///
/// `deny_tools` takes precedence over `allow_tools`. An empty `allow_tools` list
/// permits all tools not matched by `deny_tools`.
pub fn mcp_tool_allowed(tool_name: &str, allow_tools: &[String], deny_tools: &[String]) -> bool {
    if deny_tools.iter().any(|pat| glob_match(pat, tool_name)) {
        return false;
    }
    if allow_tools.is_empty() {
        return true;
    }
    allow_tools.iter().any(|pat| glob_match(pat, tool_name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flags::FLAG_DISABLE_MCP_ISOLATION;
    use crate::policy::{McpAuthConfig, McpIsolationConfig};

    fn sample_os_rule() -> McpServerRule {
        McpServerRule {
            transport: "stdio".to_string(),
            enabled: true,
            url: None,
            command: Some("~/.claude/mcp/coderag/.venv/bin/python3".to_string()),
            args: Vec::new(),
            headers: BTreeMap::new(),
            auth: McpAuthConfig::default(),
            allow_private: false,
            readonly: false,
            agents: Vec::new(),
            env_pass_through: Vec::new(),
            isolation: McpIsolationConfig {
                mode: McpIsolationMode::Os,
                compatibility: "hard_requirement".to_string(),
                fs_ro: vec!["~/code".to_string()],
                fs_rw: vec!["~/.coderag".to_string()],
                allow_loopback: true,
                allow_network: false,
                allow_tcp_ports: vec![11434, 11434],
            },
            allow_tools: Vec::new(),
            deny_tools: Vec::new(),
        }
    }

    #[test]
    fn test_host_mode_and_kill_switch_skip_confinement() {
        let flags = FeatureFlags::default();
        let mut rule = sample_os_rule();
        rule.isolation.mode = McpIsolationMode::Host;
        let host_plan = compile_mcp_os_isolation_plan(
            &rule,
            Path::new("/home/alice/.claude/mcp/coderag/.venv/bin/python3"),
            Some(Path::new("/home/alice")),
            Path::new("/tmp"),
            &flags,
        )
        .expect("compile host");
        assert!(!host_plan.effective_enforced);
        assert!(host_plan.linux_landlock.is_none());
        assert!(host_plan.macos_seatbelt_profile.is_none());

        let mut off_flags = FeatureFlags::default();
        off_flags
            .flags
            .insert(FLAG_DISABLE_MCP_ISOLATION.to_string(), true);
        rule.isolation.mode = McpIsolationMode::Os;
        let off_plan = compile_mcp_os_isolation_plan(
            &rule,
            Path::new("/home/alice/.claude/mcp/coderag/.venv/bin/python3"),
            Some(Path::new("/home/alice")),
            Path::new("/tmp"),
            &off_flags,
        )
        .expect("compile killed");
        assert!(!off_plan.effective_enforced);
        assert!(off_plan.linux_landlock.is_none());
        assert!(off_plan.macos_seatbelt_profile.is_none());
    }

    #[test]
    fn test_os_plan_linux_landlock_and_macos_seatbelt() {
        let flags = FeatureFlags::default();
        let rule = sample_os_rule();
        let home = Path::new("/home/alice");
        let cmd = Path::new("/home/alice/.claude/mcp/coderag/.venv/bin/python3");
        let plan = compile_mcp_os_isolation_plan(&rule, cmd, Some(home), Path::new("/tmp"), &flags)
            .expect("compile os");
        assert!(plan.effective_enforced);

        let ll = plan.linux_landlock.expect("landlock plan");
        assert_eq!(ll.mode, LandlockMode::HardRequirement);
        assert_eq!(ll.net_tcp_connect_ports, Some(vec![11434]));
        assert!(
            ll.rules
                .iter()
                .any(|r| r.path == home.join(".claude/mcp/coderag/.venv") && r.read_only)
        );
        assert!(
            ll.rules
                .iter()
                .any(|r| r.path == home.join("code") && r.read_only)
        );
        assert!(
            ll.rules
                .iter()
                .any(|r| r.path == home.join(".coderag") && !r.read_only)
        );

        let sb = plan.macos_seatbelt_profile.expect("seatbelt profile");
        assert!(sb.contains("(deny network-outbound)"));
        assert!(sb.contains("(allow network-outbound (remote tcp \"localhost:11434\"))"));
        assert!(sb.contains("(deny file-read-data (subpath \"/home/alice\"))"));
        assert!(sb.contains("(allow file-write* (subpath \"/home/alice/.coderag\"))"));
        assert!(sb.contains("(deny file-read* file-write* (subpath \"/home/alice/.ssh\"))"));
        assert!(
            sb.contains("(deny file-read* file-write* (subpath \"/home/alice/.config/gshell\"))")
        );

        let mut net_off = sample_os_rule();
        net_off.isolation.allow_loopback = false;
        net_off.isolation.allow_network = false;
        net_off.isolation.allow_tcp_ports.clear();
        let off =
            compile_mcp_os_isolation_plan(&net_off, cmd, Some(home), Path::new("/tmp"), &flags)
                .expect("compile net off");
        assert_eq!(
            off.linux_landlock.expect("ll").net_tcp_connect_ports,
            Some(Vec::new())
        );
        assert!(
            off.macos_seatbelt_profile
                .expect("sb")
                .contains("(deny network-inbound)")
        );

        let mut bad_escape = sample_os_rule();
        bad_escape.isolation.fs_ro = vec!["/tmp/bad\nline".to_string()];
        assert!(
            compile_mcp_os_isolation_plan(&bad_escape, cmd, Some(home), Path::new("/tmp"), &flags)
                .is_err()
        );
    }

    #[test]
    fn test_mcp_tool_allowed_glob_and_deny_precedence() {
        let allow = vec!["ollama_*".to_string(), "read_item?".to_string()];
        let deny = vec!["ollama_delete*".to_string()];
        assert!(mcp_tool_allowed("ollama_chat", &allow, &deny));
        assert!(mcp_tool_allowed("read_item1", &allow, &deny));
        assert!(!mcp_tool_allowed("read_item12", &allow, &deny));
        assert!(!mcp_tool_allowed("ollama_delete_model", &allow, &deny));
        assert!(!mcp_tool_allowed("shell_exec", &allow, &deny));
        assert!(mcp_tool_allowed("anything", &[], &[]));
        assert!(!mcp_tool_allowed("ollama_delete_now", &[], &deny));
    }
}
