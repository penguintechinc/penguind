//! Feature-flag resolution for `penguin-ai-sandbox`, backed by `penguind`'s
//! `HostServices::license()`. penguind answers from the licence, clamped by the
//! hub's flags when its hub client runs: the hub can clear a flag, not set one.
//!
//! Uses opt-out kill-switch semantics (`ai-sandbox.disable-*`): unseen or
//! `false` flags leave the corresponding control enabled so air-gapped
//! deployments remain fail-closed.

use std::collections::BTreeMap;

use penguin_sdk::LicenseChecker;
use serde::{Deserialize, Serialize};

/// Kill-switch disabling TLS ClientHello SNI verification on port 443.
pub const FLAG_DISABLE_SNI_CHECK: &str = "ai-sandbox.disable-sni-check";
/// Kill-switch disabling `/proc` binary identity allowlist checks.
pub const FLAG_DISABLE_BINARY_CHECK: &str = "ai-sandbox.disable-binary-check";
/// Kill-switch disabling guest Landlock (`runsc --landlock=enabled`).
pub const FLAG_DISABLE_GUEST_LANDLOCK: &str = "ai-sandbox.disable-guest-landlock";
/// Kill-switch disabling the plugin marketplace and dynamic harnesses.
pub const FLAG_DISABLE_PLUGINS: &str = "ai-sandbox.disable-plugins";
/// Kill-switch disabling OS-native MCP server confinement (Landlock/Seatbelt).
pub const FLAG_DISABLE_MCP_ISOLATION: &str = "ai-sandbox.disable-mcp-isolation";
/// Kill-switch disabling Linux Landlock host confinement.
pub const FLAG_DISABLE_LANDLOCK: &str = "ai-sandbox.disable-landlock";
/// Kill-switch disabling macOS Seatbelt host confinement.
pub const FLAG_DISABLE_SEATBELT: &str = "ai-sandbox.disable-seatbelt";
/// Kill-switch disabling unprivileged guest user namespaces in `runsc`.
pub const FLAG_DISABLE_GUEST_USERNS: &str = "ai-sandbox.disable-guest-userns";
/// Kill-switch disabling live policy hot-reload.
pub const FLAG_DISABLE_HOT_RELOAD: &str = "ai-sandbox.disable-hot-reload";
/// Kill-switch disabling automatic gVisor runtime installation on `start()`.
pub const FLAG_DISABLE_AUTO_INSTALL: &str = "ai-sandbox.disable-auto-install";
/// Kill-switch disabling the host-side Kubernetes API proxy.
pub const FLAG_DISABLE_KUBE_PROXY: &str = "ai-sandbox.disable-kube-proxy";
/// Kill-switch disabling the host-side HTTPS git credential proxy.
pub const FLAG_DISABLE_GIT_CRED: &str = "ai-sandbox.disable-git-cred";
/// Kill-switch disabling host-brokered git commit signing.
pub const FLAG_DISABLE_GIT_SIGN: &str = "ai-sandbox.disable-git-sign";
/// Kill-switch disabling the host-side MCP gateway bridge.
pub const FLAG_DISABLE_MCP_GATEWAY: &str = "ai-sandbox.disable-mcp-gateway";
/// Kill-switch disabling persistent sandbox sessions.
pub const FLAG_DISABLE_PERSISTENT_SESSIONS: &str = "ai-sandbox.disable-persistent-sessions";
/// Kill-switch disabling the Orca bot RPC/MCP bridge.
pub const FLAG_DISABLE_ORCA_BOT_BRIDGE: &str = "ai-sandbox.disable-orca-bot-bridge";
/// Kill-switch disabling parent git repository mounting in worktrees.
pub const FLAG_DISABLE_GIT_PARENT_MOUNT: &str = "ai-sandbox.disable-git-parent-mount";
/// Kill-switch disabling host-proxied rootfs mode on Linux.
pub const FLAG_DISABLE_HOST_ROOTFS: &str = "ai-sandbox.disable-host-rootfs";
/// Kill-switch disabling host-side credential vault header injection.
pub const FLAG_DISABLE_VAULT_INJECTION: &str = "ai-sandbox.disable-vault-injection";
/// Kill-switch disabling interactive PTY allocation for sandboxes.
pub const FLAG_DISABLE_PTY: &str = "ai-sandbox.disable-pty";

/// All kill-switch keys read through `LicenseChecker`.
pub const ALL_FLAG_KEYS: &[&str] = &[
    FLAG_DISABLE_SNI_CHECK,
    FLAG_DISABLE_BINARY_CHECK,
    FLAG_DISABLE_GUEST_LANDLOCK,
    FLAG_DISABLE_PLUGINS,
    FLAG_DISABLE_MCP_ISOLATION,
    FLAG_DISABLE_LANDLOCK,
    FLAG_DISABLE_SEATBELT,
    FLAG_DISABLE_GUEST_USERNS,
    FLAG_DISABLE_HOT_RELOAD,
    FLAG_DISABLE_AUTO_INSTALL,
    FLAG_DISABLE_KUBE_PROXY,
    FLAG_DISABLE_GIT_CRED,
    FLAG_DISABLE_GIT_SIGN,
    FLAG_DISABLE_MCP_GATEWAY,
    FLAG_DISABLE_PERSISTENT_SESSIONS,
    FLAG_DISABLE_ORCA_BOT_BRIDGE,
    FLAG_DISABLE_GIT_PARENT_MOUNT,
    FLAG_DISABLE_HOST_ROOTFS,
    FLAG_DISABLE_VAULT_INJECTION,
    FLAG_DISABLE_PTY,
];

fn default_true() -> bool {
    true
}

/// Snapshot of effective feature states resolved from `HostServices::license()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedFlags {
    /// TLS ClientHello SNI verification active.
    #[serde(default = "default_true")]
    pub sni_check: bool,
    /// Binary identity allowlist active.
    #[serde(default = "default_true")]
    pub binary_check: bool,
    /// Guest Landlock active.
    #[serde(default = "default_true")]
    pub guest_landlock: bool,
    /// Plugin marketplace & dynamic harnesses active.
    #[serde(default = "default_true")]
    pub plugins: bool,
    /// OS-native MCP confinement active.
    #[serde(default = "default_true")]
    pub mcp_isolation: bool,
    /// Linux Landlock host confinement active.
    #[serde(default = "default_true")]
    pub landlock: bool,
    /// macOS Seatbelt host confinement active.
    #[serde(default = "default_true")]
    pub seatbelt: bool,
    /// Unprivileged guest user namespaces active.
    #[serde(default = "default_true")]
    pub guest_userns: bool,
    /// Live policy hot-reload active.
    #[serde(default = "default_true")]
    pub hot_reload: bool,
    /// Automatic gVisor runtime installation active.
    #[serde(default = "default_true")]
    pub auto_install: bool,
    /// Host-side Kubernetes API proxy active.
    #[serde(default = "default_true")]
    pub kube_proxy: bool,
    /// Host-side HTTPS git credential proxy active.
    #[serde(default = "default_true")]
    pub git_cred: bool,
    /// Host-brokered git commit signing active.
    #[serde(default = "default_true")]
    pub git_sign: bool,
    /// Host-side MCP gateway bridge active.
    #[serde(default = "default_true")]
    pub mcp_gateway: bool,
    /// Persistent sandbox sessions active.
    #[serde(default = "default_true")]
    pub persistent_sessions: bool,
    /// Orca bot RPC/MCP bridge active.
    #[serde(default = "default_true")]
    pub orca_bot_bridge: bool,
    /// Parent git repository mounting in worktrees active.
    #[serde(default = "default_true")]
    pub git_parent_mount: bool,
    /// Host-proxied rootfs mode on Linux active.
    #[serde(default = "default_true")]
    pub host_rootfs: bool,
    /// Host-side credential vault header injection active.
    #[serde(default = "default_true")]
    pub vault_injection: bool,
    /// Interactive PTY allocation active.
    #[serde(default = "default_true")]
    pub pty: bool,
}

impl Default for ResolvedFlags {
    fn default() -> Self {
        Self {
            sni_check: true,
            binary_check: true,
            guest_landlock: true,
            plugins: true,
            mcp_isolation: true,
            landlock: true,
            seatbelt: true,
            guest_userns: true,
            hot_reload: true,
            auto_install: true,
            kube_proxy: true,
            git_cred: true,
            git_sign: true,
            mcp_gateway: true,
            persistent_sessions: true,
            orca_bot_bridge: true,
            git_parent_mount: true,
            host_rootfs: true,
            vault_injection: true,
            pty: true,
        }
    }
}

impl ResolvedFlags {
    /// Resolves all flags synchronously from `checker`.
    ///
    /// A feature is enabled unless its `ai-sandbox.disable-*` kill-switch is
    /// set. There is no positive opt-in key that can override a kill-switch:
    /// a disable flag always wins. `ModuleConfig` fields narrow things further.
    ///
    /// A plugin may not have a flag's value yet. Each then takes its safe
    /// side: a protection stays on, and something that adds code or changes
    /// the machine (plugins, hot reload, auto-install, proxies, bridges, etc.)
    /// stays off.
    pub fn from_license(checker: &dyn LicenseChecker) -> Self {
        let protection = |key| !checker.cached_feature(key).unwrap_or(false);
        let addition = |key| !checker.cached_feature(key).unwrap_or(true);
        Self {
            sni_check: protection(FLAG_DISABLE_SNI_CHECK),
            binary_check: protection(FLAG_DISABLE_BINARY_CHECK),
            guest_landlock: protection(FLAG_DISABLE_GUEST_LANDLOCK),
            plugins: addition(FLAG_DISABLE_PLUGINS),
            mcp_isolation: protection(FLAG_DISABLE_MCP_ISOLATION),
            landlock: protection(FLAG_DISABLE_LANDLOCK),
            seatbelt: protection(FLAG_DISABLE_SEATBELT),
            guest_userns: protection(FLAG_DISABLE_GUEST_USERNS),
            hot_reload: addition(FLAG_DISABLE_HOT_RELOAD),
            auto_install: addition(FLAG_DISABLE_AUTO_INSTALL),
            kube_proxy: addition(FLAG_DISABLE_KUBE_PROXY),
            git_cred: addition(FLAG_DISABLE_GIT_CRED),
            git_sign: addition(FLAG_DISABLE_GIT_SIGN),
            mcp_gateway: addition(FLAG_DISABLE_MCP_GATEWAY),
            persistent_sessions: addition(FLAG_DISABLE_PERSISTENT_SESSIONS),
            orca_bot_bridge: addition(FLAG_DISABLE_ORCA_BOT_BRIDGE),
            git_parent_mount: addition(FLAG_DISABLE_GIT_PARENT_MOUNT),
            host_rootfs: addition(FLAG_DISABLE_HOST_ROOTFS),
            vault_injection: addition(FLAG_DISABLE_VAULT_INJECTION),
            pty: addition(FLAG_DISABLE_PTY),
        }
    }

    /// Returns a deterministic map of raw kill-switch key -> disabled boolean.
    pub fn as_map(&self) -> BTreeMap<String, bool> {
        let mut map = BTreeMap::new();
        map.insert(FLAG_DISABLE_SNI_CHECK.to_string(), !self.sni_check);
        map.insert(FLAG_DISABLE_BINARY_CHECK.to_string(), !self.binary_check);
        map.insert(
            FLAG_DISABLE_GUEST_LANDLOCK.to_string(),
            !self.guest_landlock,
        );
        map.insert(FLAG_DISABLE_PLUGINS.to_string(), !self.plugins);
        map.insert(FLAG_DISABLE_MCP_ISOLATION.to_string(), !self.mcp_isolation);
        map.insert(FLAG_DISABLE_LANDLOCK.to_string(), !self.landlock);
        map.insert(FLAG_DISABLE_SEATBELT.to_string(), !self.seatbelt);
        map.insert(FLAG_DISABLE_GUEST_USERNS.to_string(), !self.guest_userns);
        map.insert(FLAG_DISABLE_HOT_RELOAD.to_string(), !self.hot_reload);
        map.insert(FLAG_DISABLE_AUTO_INSTALL.to_string(), !self.auto_install);
        map.insert(FLAG_DISABLE_KUBE_PROXY.to_string(), !self.kube_proxy);
        map.insert(FLAG_DISABLE_GIT_CRED.to_string(), !self.git_cred);
        map.insert(FLAG_DISABLE_GIT_SIGN.to_string(), !self.git_sign);
        map.insert(FLAG_DISABLE_MCP_GATEWAY.to_string(), !self.mcp_gateway);
        map.insert(
            FLAG_DISABLE_PERSISTENT_SESSIONS.to_string(),
            !self.persistent_sessions,
        );
        map.insert(
            FLAG_DISABLE_ORCA_BOT_BRIDGE.to_string(),
            !self.orca_bot_bridge,
        );
        map.insert(
            FLAG_DISABLE_GIT_PARENT_MOUNT.to_string(),
            !self.git_parent_mount,
        );
        map.insert(FLAG_DISABLE_HOST_ROOTFS.to_string(), !self.host_rootfs);
        map.insert(
            FLAG_DISABLE_VAULT_INJECTION.to_string(),
            !self.vault_injection,
        );
        map.insert(FLAG_DISABLE_PTY.to_string(), !self.pty);
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MapChecker(BTreeMap<String, bool>);
    impl LicenseChecker for MapChecker {
        fn feature_enabled(&self, key: &str) -> bool {
            self.0.get(key).copied().unwrap_or(false)
        }
        fn tier(&self) -> String {
            "enterprise".to_string()
        }
    }

    #[test]
    fn a_flag_not_yet_fetched_takes_its_safe_side() {
        struct Unfetched;
        impl LicenseChecker for Unfetched {
            fn feature_enabled(&self, _key: &str) -> bool {
                false
            }
            fn cached_feature(&self, _key: &str) -> Option<bool> {
                None
            }
            fn tier(&self) -> String {
                String::new()
            }
        }
        let flags = ResolvedFlags::from_license(&Unfetched);
        let protections = [
            flags.sni_check,
            flags.binary_check,
            flags.guest_landlock,
            flags.mcp_isolation,
            flags.landlock,
            flags.seatbelt,
            flags.guest_userns,
        ];
        assert_eq!(protections, [true; 7], "{flags:?}");
        let additions = [
            flags.plugins,
            flags.hot_reload,
            flags.auto_install,
            flags.kube_proxy,
            flags.git_cred,
            flags.git_sign,
            flags.mcp_gateway,
            flags.persistent_sessions,
            flags.orca_bot_bridge,
            flags.git_parent_mount,
            flags.host_rootfs,
            flags.vault_injection,
            flags.pty,
        ];
        assert_eq!(additions, [false; 13], "{flags:?}");
    }

    #[test]
    fn resolved_flags_deserializes_legacy_json_with_defaults() {
        let legacy = r#"{"sni_check":true,"binary_check":true,"guest_landlock":true,"plugins":true,"mcp_isolation":true,"hot_reload":true,"auto_install":true}"#;
        let parsed: ResolvedFlags = serde_json::from_str(legacy).expect("legacy flags deserialize");
        assert_eq!(parsed, ResolvedFlags::default());
        assert_eq!(ALL_FLAG_KEYS.len(), 20);
        assert_eq!(parsed.as_map().len(), 20);
    }

    #[test]
    fn unseen_flags_default_to_enabled() {
        let checker = MapChecker(BTreeMap::new());
        let flags = ResolvedFlags::from_license(&checker);
        assert_eq!(flags, ResolvedFlags::default());
        assert!(flags.plugins);
        assert!(flags.mcp_isolation);
        assert!(flags.sni_check);
    }

    #[test]
    fn hub_api_disable_flags_turn_off_features() {
        let mut m = BTreeMap::new();
        m.insert(FLAG_DISABLE_PLUGINS.to_string(), true);
        m.insert(FLAG_DISABLE_MCP_ISOLATION.to_string(), true);
        m.insert(FLAG_DISABLE_AUTO_INSTALL.to_string(), true);
        let checker = MapChecker(m);
        let flags = ResolvedFlags::from_license(&checker);
        assert!(!flags.plugins);
        assert!(!flags.mcp_isolation);
        assert!(!flags.auto_install);
        assert!(flags.hot_reload);
    }

    #[test]
    fn positive_flag_cannot_re_enable_a_kill_switched_feature() {
        let mut m = BTreeMap::new();
        m.insert(FLAG_DISABLE_PLUGINS.to_string(), true);
        m.insert("ai-sandbox.plugins".to_string(), true);
        m.insert(FLAG_DISABLE_MCP_ISOLATION.to_string(), true);
        m.insert("ai-sandbox.mcp-isolation".to_string(), true);
        m.insert(FLAG_DISABLE_HOT_RELOAD.to_string(), true);
        m.insert("ai-sandbox.hot-reload".to_string(), true);
        m.insert(FLAG_DISABLE_AUTO_INSTALL.to_string(), true);
        m.insert("ai-sandbox.auto-install".to_string(), true);
        let flags = ResolvedFlags::from_license(&MapChecker(m));
        assert!(!flags.plugins);
        assert!(!flags.mcp_isolation);
        assert!(!flags.hot_reload);
        assert!(!flags.auto_install);
    }
}
