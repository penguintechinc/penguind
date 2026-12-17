//! Non-destructive 5-harness hook adapter (`claude`, `codex`, `opencode`,
//! `antigravity`, `orca`) ported from `aiassistant/wrapper/crates/cli/src/hooks_install.rs`.
//!
//! Creates timestamped byte-for-byte backups under
//! `<target_home>/.config/agentic-assistant/hook-backups/<ts>/` before writing
//! any harness config file, and restores cleanly on uninstall.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::core::HarnessKind;
use crate::edge::error::EdgeError;
use crate::edge::paths::{ensure_private_dir, write_private_atomic};

/// Target selector for `penguin aa hooks install|uninstall|status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallHarnessTarget {
    /// All 5 supported harnesses (`claude`, `codex`, `opencode`, `antigravity`, `orca`).
    All,
    /// One specific harness.
    One(HarnessKind),
}

impl InstallHarnessTarget {
    /// Parses `"all"` or any [`HarnessKind`] alias.
    pub fn parse(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_lowercase();
        if norm.is_empty() || norm == "all" {
            return Some(Self::All);
        }
        HarnessKind::parse(&norm).map(Self::One)
    }

    /// Expands this target into the concrete slice of [`HarnessKind`]s.
    pub fn resolve(self) -> Vec<HarnessKind> {
        match self {
            Self::All => HarnessKind::ALL.to_vec(),
            Self::One(h) => vec![h],
        }
    }
}

/// Per-harness installation status entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HarnessStatus {
    /// Harness name (`claude`, `codex`, `opencode`, `antigravity`, `orca`).
    pub harness: String,
    /// Target config path on disk.
    pub config_path: String,
    /// Whether the penguin AA hook entry is installed.
    pub installed: bool,
}

/// Result returned by [`install_hooks`] or [`uninstall_hooks`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookMutationReport {
    /// Harnesses updated by this operation.
    pub updated: Vec<String>,
    /// Optional backup directory created before modifying files.
    pub backup_dir: Option<String>,
}

const AA_HOOK_MARKER: &str = "penguin aa hooks dispatch";

/// Returns the config file path for `harness` under `target_home`.
pub fn harness_config_path(target_home: &Path, harness: HarnessKind) -> PathBuf {
    match harness {
        HarnessKind::Claude => target_home.join(".claude/settings.json"),
        HarnessKind::Codex => target_home.join(".codex/hooks.json"),
        HarnessKind::Opencode => {
            target_home.join(".config/opencode/plugins/agentic-assistant.json")
        }
        HarnessKind::Antigravity => target_home.join(".gemini/config/hooks.json"),
        HarnessKind::Orca => target_home.join(".config/orca/plugins/agentic-assistant.json"),
    }
}

/// Reports installation status across all 5 harnesses under `target_home`.
pub fn hooks_status(target_home: &Path) -> Vec<HarnessStatus> {
    HarnessKind::ALL
        .iter()
        .map(|&harness| {
            let path = harness_config_path(target_home, harness);
            let installed = fs::read_to_string(&path)
                .map(|raw| raw.contains(AA_HOOK_MARKER))
                .unwrap_or(false);
            HarnessStatus {
                harness: harness.as_str().to_string(),
                config_path: path.display().to_string(),
                installed,
            }
        })
        .collect()
}

/// Installs non-destructive AA hook entries for `target` under `target_home`,
/// writing byte-for-byte backups first.
pub fn install_hooks(
    target_home: &Path,
    target: InstallHarnessTarget,
) -> Result<HookMutationReport, EdgeError> {
    let now = time::OffsetDateTime::now_utc();
    let stamp = format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z-{}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        std::process::id()
    );
    let backup_dir = target_home
        .join(".config/agentic-assistant/hook-backups")
        .join(&stamp);
    ensure_private_dir(&backup_dir)?;

    let mut updated = Vec::new();
    for harness in target.resolve() {
        let cfg_path = harness_config_path(target_home, harness);
        if cfg_path.exists() {
            let existing = fs::read(&cfg_path)?;
            let digest = hex::encode(Sha256::digest(&existing));
            let backup_file = backup_dir.join(format!("{}-{}.bak", harness.as_str(), &digest[..8]));
            write_private_atomic(&backup_file, &existing)?;
        }

        let mut root = if cfg_path.exists() {
            let raw = fs::read_to_string(&cfg_path)?;
            serde_json::from_str::<Value>(&raw).unwrap_or_else(|_| Value::Object(Map::new()))
        } else {
            Value::Object(Map::new())
        };
        if !root.is_object() {
            root = Value::Object(Map::new());
        }

        let cmd = format!("{AA_HOOK_MARKER} --harness {}", harness.as_str());
        let obj = root.as_object_mut().expect("guaranteed object");
        obj.insert(
            "penguin_aa_hook".to_string(),
            json!({
                "harness": harness.as_str(),
                "command": cmd,
                "events": ["SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop"]
            }),
        );

        let rendered = serde_json::to_vec_pretty(&root)?;
        write_private_atomic(&cfg_path, &rendered)?;
        updated.push(harness.as_str().to_string());
    }

    Ok(HookMutationReport {
        updated,
        backup_dir: Some(backup_dir.display().to_string()),
    })
}

/// Removes AA hook entries from `target` under `target_home` without clobbering
/// unrelated user settings.
pub fn uninstall_hooks(
    target_home: &Path,
    target: InstallHarnessTarget,
) -> Result<HookMutationReport, EdgeError> {
    let mut updated = Vec::new();
    for harness in target.resolve() {
        let cfg_path = harness_config_path(target_home, harness);
        if !cfg_path.exists() {
            continue;
        }
        let raw = fs::read_to_string(&cfg_path)?;
        let Ok(mut root) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        if let Some(obj) = root.as_object_mut()
            && obj.remove("penguin_aa_hook").is_some()
        {
            let rendered = serde_json::to_vec_pretty(&root)?;
            write_private_atomic(&cfg_path, &rendered)?;
            updated.push(harness.as_str().to_string());
        }
    }
    Ok(HookMutationReport {
        updated,
        backup_dir: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_status_and_uninstall_preserve_existing_user_keys() {
        let home = tempfile::tempdir().expect("tempdir");
        let claude_path = harness_config_path(home.path(), HarnessKind::Claude);
        write_private_atomic(&claude_path, br#"{"theme":"dark"}"#).expect("seed");

        let report = install_hooks(home.path(), InstallHarnessTarget::All).expect("install");
        assert_eq!(report.updated.len(), 5);
        assert!(report.backup_dir.is_some());

        let statuses = hooks_status(home.path());
        assert_eq!(statuses.len(), 5);
        assert!(statuses.iter().all(|s| s.installed));

        let after_install: Value =
            serde_json::from_str(&fs::read_to_string(&claude_path).unwrap()).unwrap();
        assert_eq!(after_install["theme"], "dark");
        assert!(after_install.get("penguin_aa_hook").is_some());

        let removed = uninstall_hooks(home.path(), InstallHarnessTarget::All).expect("uninstall");
        assert_eq!(removed.updated.len(), 5);
        let after_uninstall: Value =
            serde_json::from_str(&fs::read_to_string(&claude_path).unwrap()).unwrap();
        assert_eq!(after_uninstall["theme"], "dark");
        assert!(after_uninstall.get("penguin_aa_hook").is_none());
    }
}
