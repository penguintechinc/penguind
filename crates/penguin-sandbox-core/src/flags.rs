//! PostHog opt-out kill-switch flags with local cache and safe defaults.
//!
//! All security mechanisms default to enabled when flags are unseen or the
//! PostHog endpoint is unreachable, keeping air-gapped deployments fail-closed.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// PostHog kill-switch flag key disabling TLS ClientHello SNI verification.
pub const FLAG_DISABLE_SNI_CHECK: &str = "gshell.disable-sni-check";
/// PostHog kill-switch flag key disabling binary identity allowlists.
pub const FLAG_DISABLE_BINARY_CHECK: &str = "gshell.disable-binary-check";
/// PostHog kill-switch flag key disabling macOS Seatbelt wrapping.
pub const FLAG_DISABLE_SEATBELT: &str = "gshell.disable-seatbelt";
/// PostHog kill-switch flag key disabling Linux host-side Landlock confinement.
pub const FLAG_DISABLE_LANDLOCK: &str = "gshell.disable-landlock";
/// PostHog kill-switch flag key disabling guest Landlock (`runsc --landlock=enabled`).
pub const FLAG_DISABLE_GUEST_LANDLOCK: &str = "gshell.disable-guest-landlock";
/// PostHog kill-switch flag key disabling guest virtual userns non-root drop (`GSHELL_ALLOW_USERNS`).
pub const FLAG_DISABLE_GUEST_USERNS: &str = "gshell.disable-guest-userns";
/// PostHog kill-switch flag key disabling Linux host-proxied zero-overlay rootfs mode.
pub const FLAG_DISABLE_HOST_ROOTFS: &str = "gshell.disable-host-rootfs";
/// PostHog kill-switch flag key disabling host-side proxy credential vault injection.
pub const FLAG_DISABLE_VAULT_INJECTION: &str = "gshell.disable-vault-injection";
/// PostHog kill-switch flag key disabling interactive Linux PTY allocation.
pub const FLAG_DISABLE_PTY: &str = "gshell.disable-pty";
/// PostHog kill-switch flag key disabling the multiplexed host MCP gateway.
pub const FLAG_DISABLE_MCP_GATEWAY: &str = "gshell.disable-mcp-gateway";
/// PostHog kill-switch flag key disabling the host-side git-sign proxy.
pub const FLAG_DISABLE_GIT_SIGN: &str = "gshell.disable-git-sign";
/// PostHog kill-switch flag key disabling the plugin marketplace and plugin/profile drop-ins.
pub const FLAG_DISABLE_PLUGINS: &str = "gshell.disable-plugins";
/// PostHog kill-switch flag key disabling optional OS-native confinement for host MCP servers.
pub const FLAG_DISABLE_MCP_ISOLATION: &str = "gshell.disable-mcp-isolation";
/// PostHog kill-switch flag key disabling reusable long-lived persistent sandbox sessions.
pub const FLAG_DISABLE_PERSISTENT_SESSIONS: &str = "gshell.disable-persistent-sessions";
/// PostHog kill-switch flag key disabling the host-side Kubernetes API proxy.
pub const FLAG_DISABLE_KUBE_PROXY: &str = "gshell.disable-kube-proxy";
/// PostHog kill-switch flag key disabling automatic parent git repo mounting for worktrees.
pub const FLAG_DISABLE_GIT_PARENT_MOUNT: &str = "gshell.disable-git-parent-mount";
/// PostHog kill-switch flag key disabling the host-side Orca bot RPC and MCP bridge.
pub const FLAG_DISABLE_ORCA_BOT_BRIDGE: &str = "gshell.disable-orca-bot-bridge";
/// PostHog kill-switch flag key disabling the host-side git credential proxy.
pub const FLAG_DISABLE_GIT_CRED: &str = "gshell.disable-git-cred";

/// Cached snapshot of `gshell` opt-out kill-switch feature flags.
///
/// Unseen or missing keys resolve to `false`, meaning the corresponding
/// security control remains active.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeatureFlags {
    /// Map of PostHog flag key to boolean toggle value.
    #[serde(default)]
    pub flags: BTreeMap<String, bool>,
}

impl FeatureFlags {
    /// Returns the default cache file path under `$XDG_CACHE_HOME/gshell/flags.json`.
    pub fn default_cache_path() -> PathBuf {
        let base = std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        base.join("gshell").join("flags.json")
    }

    /// Loads cached feature flags from disk, falling back to empty (all checks ON).
    ///
    /// Logs a warning on corrupt cache contents instead of failing startup.
    pub fn load() -> Self {
        Self::load_from(&Self::default_cache_path())
    }

    /// Loads cached feature flags from an explicit file path.
    pub fn load_from(path: &Path) -> Self {
        match fs::read_to_string(path) {
            Ok(raw) => match serde_json::from_str::<FeatureFlags>(&raw) {
                Ok(parsed) => parsed,
                Err(err) => {
                    tracing::warn!(path = %path.display(), error = %err, "ignoring corrupt feature flag cache");
                    Self::default()
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "failed to read feature flag cache");
                Self::default()
            }
        }
    }

    /// Returns whether a kill-switch flag is explicitly enabled.
    ///
    /// Missing flags return `false` so opt-out controls stay fail-closed.
    pub fn is_disabled(&self, key: &str) -> bool {
        self.flags.get(key).copied().unwrap_or(false)
    }

    /// Returns whether TLS SNI verification is active.
    pub fn sni_check_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_SNI_CHECK)
    }

    /// Returns whether proxy binary identity verification is active.
    pub fn binary_check_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_BINARY_CHECK)
    }

    /// Returns whether macOS Seatbelt network confinement is active.
    pub fn seatbelt_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_SEATBELT)
    }

    /// Returns whether Linux host-side Landlock confinement is active.
    pub fn landlock_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_LANDLOCK)
    }

    /// Returns whether guest Landlock (`runsc --landlock=enabled`) is active.
    pub fn guest_landlock_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_GUEST_LANDLOCK)
    }

    /// Returns whether guest virtual user-namespace unprivileged execution is active.
    pub fn guest_userns_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_GUEST_USERNS)
    }

    /// Returns whether Linux host-proxied zero-overlay rootfs mode is permitted.
    pub fn host_rootfs_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_HOST_ROOTFS)
    }

    /// Returns whether host-side proxy credential vault injection is active.
    pub fn vault_injection_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_VAULT_INJECTION)
    }

    /// Returns whether interactive Linux PTY allocation (`process.terminal: true`) is active.
    pub fn pty_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_PTY)
    }

    /// Returns whether the multiplexed host MCP gateway (`mcp_servers:`) is active.
    pub fn mcp_gateway_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_MCP_GATEWAY)
    }

    /// Returns whether the host-side git commit/tag signing proxy is active.
    pub fn git_sign_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_GIT_SIGN)
    }

    /// Returns whether the plugin marketplace and plugin/profile drop-ins are active.
    pub fn plugins_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_PLUGINS)
    }

    /// Returns whether optional OS-native confinement (`isolation.mode: os`) for MCP servers is active.
    pub fn mcp_isolation_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_MCP_ISOLATION)
    }

    /// Returns whether reusable long-lived persistent sandbox sessions (`--persist`) are active.
    pub fn persistent_sessions_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_PERSISTENT_SESSIONS)
    }

    /// Returns whether the host-side Kubernetes API proxy is active.
    pub fn kube_proxy_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_KUBE_PROXY)
    }

    /// Returns whether automatic parent git repo mounting for worktrees is active.
    pub fn git_parent_mount_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_GIT_PARENT_MOUNT)
    }

    /// Returns whether the host-side Orca bot RPC and MCP bridge is active.
    pub fn orca_bot_bridge_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_ORCA_BOT_BRIDGE)
    }

    /// Returns whether the host-side git credential proxy is active.
    pub fn git_cred_enabled(&self) -> bool {
        !self.is_disabled(FLAG_DISABLE_GIT_CRED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_missing_and_corrupt_cache_default_on() {
        let missing = std::env::temp_dir().join("gshell-nonexistent-flags.json");
        let flags = FeatureFlags::load_from(&missing);
        assert!(flags.sni_check_enabled());
        assert!(flags.binary_check_enabled());
        assert!(flags.seatbelt_enabled());
        assert!(flags.landlock_enabled());
        assert!(flags.guest_landlock_enabled());
        assert!(flags.guest_userns_enabled());
        assert!(flags.host_rootfs_enabled());
        assert!(flags.vault_injection_enabled());
        assert!(flags.pty_enabled());
        assert!(flags.mcp_gateway_enabled());
        assert!(flags.git_sign_enabled());
        assert!(flags.plugins_enabled());
        assert!(flags.mcp_isolation_enabled());
        assert!(flags.persistent_sessions_enabled());
        assert!(flags.kube_proxy_enabled());
        assert!(flags.git_parent_mount_enabled());
        assert!(flags.orca_bot_bridge_enabled());
        assert!(flags.git_cred_enabled());

        let corrupt = std::env::temp_dir().join("gshell-corrupt-flags.json");
        fs::write(&corrupt, "{bad json").expect("write");
        let flags2 = FeatureFlags::load_from(&corrupt);
        let _ = fs::remove_file(&corrupt);
        assert!(flags2.sni_check_enabled());
        assert!(flags2.landlock_enabled());
        assert!(flags2.guest_landlock_enabled());
        assert!(flags2.guest_userns_enabled());
        assert!(flags2.host_rootfs_enabled());
        assert!(flags2.vault_injection_enabled());
        assert!(flags2.pty_enabled());
        assert!(flags2.mcp_gateway_enabled());
        assert!(flags2.git_sign_enabled());
        assert!(flags2.plugins_enabled());
        assert!(flags2.mcp_isolation_enabled());
        assert!(flags2.persistent_sessions_enabled());
        assert!(flags2.kube_proxy_enabled());
        assert!(flags2.git_parent_mount_enabled());
        assert!(flags2.orca_bot_bridge_enabled());
        assert!(flags2.git_cred_enabled());
    }

    #[test]
    fn test_explicit_kill_switch_disables_only_named_control() {
        let path = std::env::temp_dir().join("gshell-valid-flags.json");
        fs::write(&path, r#"{"flags":{"gshell.disable-sni-check":true}}"#).expect("write");
        let flags = FeatureFlags::load_from(&path);
        let _ = fs::remove_file(&path);
        assert!(!flags.sni_check_enabled());
        assert!(flags.binary_check_enabled());
        assert!(flags.seatbelt_enabled());
        assert!(flags.landlock_enabled());
        assert!(flags.vault_injection_enabled());

        let path2 = std::env::temp_dir().join("gshell-vault-flags.json");
        fs::write(
            &path2,
            r#"{"flags":{"gshell.disable-vault-injection":true}}"#,
        )
        .expect("write");
        let flags2 = FeatureFlags::load_from(&path2);
        let _ = fs::remove_file(&path2);
        assert!(!flags2.vault_injection_enabled());
        assert!(flags2.sni_check_enabled());
        assert!(flags2.landlock_enabled());

        let path3 = std::env::temp_dir().join("gshell-landlock-flags.json");
        fs::write(&path3, r#"{"flags":{"gshell.disable-landlock":true}}"#).expect("write");
        let flags3 = FeatureFlags::load_from(&path3);
        let _ = fs::remove_file(&path3);
        assert!(!flags3.landlock_enabled());
        assert!(flags3.sni_check_enabled());
        assert!(flags3.binary_check_enabled());
        assert!(flags3.seatbelt_enabled());
        assert!(flags3.guest_landlock_enabled());
        assert!(flags3.guest_userns_enabled());
        assert!(flags3.vault_injection_enabled());

        let path4 = std::env::temp_dir().join("gshell-guest-ll-flags.json");
        fs::write(
            &path4,
            r#"{"flags":{"gshell.disable-guest-landlock":true}}"#,
        )
        .expect("write");
        let flags4 = FeatureFlags::load_from(&path4);
        let _ = fs::remove_file(&path4);
        assert!(!flags4.guest_landlock_enabled());
        assert!(flags4.guest_userns_enabled());
        assert!(flags4.landlock_enabled());

        let path5 = std::env::temp_dir().join("gshell-guest-userns-flags.json");
        fs::write(&path5, r#"{"flags":{"gshell.disable-guest-userns":true}}"#).expect("write");
        let flags5 = FeatureFlags::load_from(&path5);
        let _ = fs::remove_file(&path5);
        assert!(!flags5.guest_userns_enabled());
        assert!(flags5.guest_landlock_enabled());
        assert!(flags5.landlock_enabled());
        assert!(flags5.host_rootfs_enabled());

        let path6 = std::env::temp_dir().join("gshell-host-rootfs-flags.json");
        fs::write(&path6, r#"{"flags":{"gshell.disable-host-rootfs":true}}"#).expect("write");
        let flags6 = FeatureFlags::load_from(&path6);
        let _ = fs::remove_file(&path6);
        assert!(!flags6.host_rootfs_enabled());
        assert!(flags6.guest_userns_enabled());
        assert!(flags6.guest_landlock_enabled());
        assert!(flags6.landlock_enabled());
        assert!(flags6.pty_enabled());

        let path7 = std::env::temp_dir().join("gshell-pty-flags.json");
        fs::write(&path7, r#"{"flags":{"gshell.disable-pty":true}}"#).expect("write");
        let flags7 = FeatureFlags::load_from(&path7);
        let _ = fs::remove_file(&path7);
        assert!(!flags7.pty_enabled());
        assert!(flags7.host_rootfs_enabled());
        assert!(flags7.guest_userns_enabled());
        assert!(flags7.guest_landlock_enabled());
        assert!(flags7.landlock_enabled());
        assert!(flags7.mcp_gateway_enabled());

        let path8 = std::env::temp_dir().join("gshell-mcp-gw-flags.json");
        fs::write(&path8, r#"{"flags":{"gshell.disable-mcp-gateway":true}}"#).expect("write");
        let flags8 = FeatureFlags::load_from(&path8);
        let _ = fs::remove_file(&path8);
        assert!(!flags8.mcp_gateway_enabled());
        assert!(flags8.pty_enabled());
        assert!(flags8.git_sign_enabled());

        let path9 = std::env::temp_dir().join("gshell-git-sign-flags.json");
        fs::write(&path9, r#"{"flags":{"gshell.disable-git-sign":true}}"#).expect("write");
        let flags9 = FeatureFlags::load_from(&path9);
        let _ = fs::remove_file(&path9);
        assert!(!flags9.git_sign_enabled());
        assert!(flags9.mcp_gateway_enabled());
        assert!(flags9.plugins_enabled());
        assert!(!flags8.mcp_gateway_enabled());
        assert!(flags8.pty_enabled());
        assert!(flags8.host_rootfs_enabled());

        let path10 = std::env::temp_dir().join("gshell-plugins-flags.json");
        fs::write(&path10, r#"{"flags":{"gshell.disable-plugins":true}}"#).expect("write");
        let flags10 = FeatureFlags::load_from(&path10);
        let _ = fs::remove_file(&path10);
        assert!(!flags10.plugins_enabled());
        assert!(flags10.git_sign_enabled());
        assert!(flags10.mcp_gateway_enabled());
        assert!(flags10.mcp_isolation_enabled());

        let path11 = std::env::temp_dir().join("gshell-mcp-iso-flags.json");
        fs::write(
            &path11,
            r#"{"flags":{"gshell.disable-mcp-isolation":true}}"#,
        )
        .expect("write");
        let flags11 = FeatureFlags::load_from(&path11);
        let _ = fs::remove_file(&path11);
        assert!(!flags11.mcp_isolation_enabled());
        assert!(flags11.mcp_gateway_enabled());
        assert!(flags11.plugins_enabled());
        assert!(flags11.persistent_sessions_enabled());

        let path12 = std::env::temp_dir().join("gshell-persist-flags.json");
        fs::write(
            &path12,
            r#"{"flags":{"gshell.disable-persistent-sessions":true}}"#,
        )
        .expect("write");
        let flags12 = FeatureFlags::load_from(&path12);
        let _ = fs::remove_file(&path12);
        assert!(!flags12.persistent_sessions_enabled());
        assert!(flags12.mcp_isolation_enabled());
        assert!(flags12.mcp_gateway_enabled());
        assert!(flags12.kube_proxy_enabled());

        let path13 = std::env::temp_dir().join("gshell-kube-proxy-flags.json");
        fs::write(&path13, r#"{"flags":{"gshell.disable-kube-proxy":true}}"#).expect("write");
        let flags13 = FeatureFlags::load_from(&path13);
        let _ = fs::remove_file(&path13);
        assert!(!flags13.kube_proxy_enabled());
        assert!(flags13.persistent_sessions_enabled());
        assert!(flags13.git_sign_enabled());
        assert!(flags13.git_parent_mount_enabled());

        let path14 = std::env::temp_dir().join("gshell-git-parent-flags.json");
        fs::write(
            &path14,
            r#"{"flags":{"gshell.disable-git-parent-mount":true}}"#,
        )
        .expect("write");
        let flags14 = FeatureFlags::load_from(&path14);
        let _ = fs::remove_file(&path14);
        assert!(!flags14.git_parent_mount_enabled());
        assert!(flags14.kube_proxy_enabled());
        assert!(flags14.git_sign_enabled());
        assert!(flags14.orca_bot_bridge_enabled());

        let path15 = std::env::temp_dir().join("gshell-orca-bot-flags.json");
        fs::write(
            &path15,
            r#"{"flags":{"gshell.disable-orca-bot-bridge":true}}"#,
        )
        .expect("write");
        let flags15 = FeatureFlags::load_from(&path15);
        let _ = fs::remove_file(&path15);
        assert!(!flags15.orca_bot_bridge_enabled());
        assert!(flags15.git_parent_mount_enabled());
        assert!(flags15.kube_proxy_enabled());
        assert!(flags15.git_cred_enabled());

        let path16 = std::env::temp_dir().join("gshell-git-cred-flags.json");
        fs::write(&path16, r#"{"flags":{"gshell.disable-git-cred":true}}"#).expect("write");
        let flags16 = FeatureFlags::load_from(&path16);
        let _ = fs::remove_file(&path16);
        assert!(!flags16.git_cred_enabled());
        assert!(flags16.orca_bot_bridge_enabled());
        assert!(flags16.git_sign_enabled());
    }
}
