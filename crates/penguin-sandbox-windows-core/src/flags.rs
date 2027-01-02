//! PostHog opt-out kill-switch flags with local cache and safe defaults.
//!
//! All core safety mechanisms default to enabled when the cache is absent,
//! corrupt, or unreachable so air-gapped deployments stay fail-closed.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Opt-out kill-switch disabling Wine64 PE execution inside gVisor.
pub const FLAG_DISABLE_WINE_PE_RUNNER: &str = "gwshell.disable-wine-pe-runner";
/// Opt-out kill-switch disabling Windows Credential Manager secret forwarding.
pub const FLAG_DISABLE_WINCRED_STDIN: &str = "gwshell.disable-wincred-stdin";
/// Opt-out kill-switch disabling Windows-to-DrvFS Orca CLI/env path rewriting.
pub const FLAG_DISABLE_PATH_REWRITE: &str = "gwshell.disable-path-rewrite";

/// Cached snapshot of `gwshell` opt-out feature flags.
///
/// Missing keys evaluate to `false`, meaning the corresponding control stays ON.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeatureFlags {
    /// Map of PostHog flag key to boolean toggle value.
    #[serde(default)]
    pub flags: BTreeMap<String, bool>,
}

impl FeatureFlags {
    /// Returns the default flag cache location (`%LOCALAPPDATA%/gwshell/flags.json`
    /// on Windows or `$XDG_CACHE_HOME/gwshell/flags.json` on Unix).
    pub fn default_cache_path() -> PathBuf {
        let base = std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("XDG_CACHE_HOME"))
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
            .unwrap_or_else(|| PathBuf::from("."));
        base.join("gwshell").join("flags.json")
    }

    /// Loads cached flags from the default location, defaulting all controls ON.
    pub fn load() -> Self {
        Self::load_from(&Self::default_cache_path())
    }

    /// Loads cached flags from an explicit file path, warning on corrupt JSON.
    pub fn load_from(path: &Path) -> Self {
        match fs::read_to_string(path) {
            Ok(raw) => match serde_json::from_str::<FeatureFlags>(&raw) {
                Ok(parsed) => parsed,
                Err(err) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "ignoring corrupt gwshell feature flag cache"
                    );
                    Self::default()
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "failed to read gwshell feature flag cache"
                );
                Self::default()
            }
        }
    }

    /// Returns `true` only when the specified kill-switch flag is explicitly enabled.
    pub fn is_disabled(&self, key: &str) -> bool {
        self.flags.get(key).copied().unwrap_or(false)
    }

    /// Returns `true` when Wine64 PE execution inside gVisor is enabled.
    pub fn wine_pe_runner_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_WINE_PE_RUNNER)
    }

    /// Returns `true` when Windows Credential Manager stdin forwarding is enabled.
    pub fn wincred_stdin_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_WINCRED_STDIN)
    }

    /// Returns `true` when Windows-to-DrvFS Orca path rewriting is enabled.
    pub fn path_rewrite_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_PATH_REWRITE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "gwshell-flags-{name}-{}-{nanos}.json",
            std::process::id()
        ))
    }

    #[test]
    fn missing_and_corrupt_cache_default_controls_on() {
        let missing = unique_tmp("missing");
        let f = FeatureFlags::load_from(&missing);
        assert!(f.wine_pe_runner_enabled());
        assert!(f.wincred_stdin_enabled());
        assert!(f.path_rewrite_enabled());

        let corrupt = unique_tmp("corrupt");
        fs::write(&corrupt, "{bad json").expect("write corrupt");
        let f2 = FeatureFlags::load_from(&corrupt);
        let _ = fs::remove_file(&corrupt);
        assert!(f2.wine_pe_runner_enabled());
        assert!(f2.wincred_stdin_enabled());
        assert!(f2.path_rewrite_enabled());
    }

    #[test]
    fn explicit_kill_switch_disables_only_named_control() {
        let path = unique_tmp("explicit");
        fs::write(
            &path,
            r#"{"flags":{"gwshell.disable-wine-pe-runner":true,"gwshell.disable-path-rewrite":false}}"#,
        )
        .expect("write flags");
        let f = FeatureFlags::load_from(&path);
        let _ = fs::remove_file(&path);
        assert!(!f.wine_pe_runner_enabled());
        assert!(f.wincred_stdin_enabled());
        assert!(f.path_rewrite_enabled());
    }
}
