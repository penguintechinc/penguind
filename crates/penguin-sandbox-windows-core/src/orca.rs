//! Windows Orca IDE wrapper shim generation and database path helpers.
//!
//! Produces CRLF `.cmd` wrappers pointing Orca's Windows `agentCmdOverrides` at
//! `gwshell.exe` so coding agents installed on Windows run sandboxed inside WSL.

/// Supported coding-agent names wired into Windows Orca IDE.
pub const SUPPORTED_AGENTS: &[&str] = &["claude", "codex", "agy", "opencode"];

/// Renders a CRLF Windows `.cmd` wrapper invoking `gwshell.exe run --agent <agent>`.
pub fn render_windows_cmd_shim(
    gwshell_exe: &str,
    agent: &str,
    distro: Option<&str>,
    wsl_entry: Option<&str>,
) -> String {
    let distro_arg = match distro.map(str::trim).filter(|s| !s.is_empty()) {
        Some(d) => format!(" --distro \"{d}\""),
        None => String::new(),
    };
    let mut lines = vec![
        "@echo off".to_string(),
        "setlocal".to_string(),
        format!("if not defined GWSHELL_EXE set \"GWSHELL_EXE={gwshell_exe}\""),
    ];
    if let Some(entry) = wsl_entry.map(str::trim).filter(|s| !s.is_empty()) {
        lines.push(format!(
            "if not defined GWSHELL_WSL_ENTRY set \"GWSHELL_WSL_ENTRY={entry}\""
        ));
    }
    lines.push(format!(
        "\"%GWSHELL_EXE%\" run --agent {agent}{distro_arg} -- %*"
    ));
    lines.push("exit /b %ERRORLEVEL%".to_string());
    lines.push(String::new());
    lines.join("\r\n")
}

/// Returns the Windows path to Orca's `profile-state.db` SQLite database.
pub fn windows_orca_db_path(appdata: &str, profile: &str) -> String {
    let base = appdata.trim_end_matches(['\\', '/']);
    let prof = if profile.trim().is_empty() {
        "local-default"
    } else {
        profile.trim()
    };
    format!(r"{base}\Orca\profiles\{prof}\profile-state.db")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_crlf_windows_cmd_shim_and_orca_db_path() {
        let shim = render_windows_cmd_shim(
            r"C:\Users\Alice\AppData\Local\gwshell\gwshell.exe",
            "claude",
            Some("Ubuntu"),
            Some("/home/alice/.local/bin/gwshell-wsl-entry"),
        );
        assert!(shim.contains("\r\n"));
        assert!(shim.starts_with("@echo off\r\n"));
        assert!(shim.contains("GWSHELL_WSL_ENTRY=/home/alice/.local/bin/gwshell-wsl-entry"));
        assert!(shim.contains("run --agent claude --distro \"Ubuntu\" -- %*"));
        assert!(shim.contains("exit /b %ERRORLEVEL%"));

        assert_eq!(
            windows_orca_db_path(r"C:\Users\Alice\AppData\Roaming\", ""),
            r"C:\Users\Alice\AppData\Roaming\Orca\profiles\local-default\profile-state.db"
        );
    }
}
