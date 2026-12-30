//! Feature-flag resolution for `penguin-ai-sandbox`, backed by `penguind`'s
//! `HostServices::license().feature_enabled(key)` (which `hub-api` `/api/v1/flags`
//! and `penguin-licensing` populate and clamp).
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
/// Kill-switch disabling live policy hot-reload.
pub const FLAG_DISABLE_HOT_RELOAD: &str = "ai-sandbox.disable-hot-reload";
/// Kill-switch disabling automatic gVisor runtime installation on `start()`.
pub const FLAG_DISABLE_AUTO_INSTALL: &str = "ai-sandbox.disable-auto-install";

/// All kill-switch keys managed through `hub-api` / `LicenseChecker`.
pub const ALL_FLAG_KEYS: &[&str] = &[
    FLAG_DISABLE_SNI_CHECK,
    FLAG_DISABLE_BINARY_CHECK,
    FLAG_DISABLE_GUEST_LANDLOCK,
    FLAG_DISABLE_PLUGINS,
    FLAG_DISABLE_MCP_ISOLATION,
    FLAG_DISABLE_HOT_RELOAD,
    FLAG_DISABLE_AUTO_INSTALL,
];

/// Snapshot of effective feature states resolved from `HostServices::license()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedFlags {
    /// TLS ClientHello SNI verification active.
    pub sni_check: bool,
    /// Binary identity allowlist active.
    pub binary_check: bool,
    /// Guest Landlock active.
    pub guest_landlock: bool,
    /// Plugin marketplace & dynamic harnesses active.
    pub plugins: bool,
    /// OS-native MCP confinement active.
    pub mcp_isolation: bool,
    /// Live policy hot-reload active.
    pub hot_reload: bool,
    /// Automatic gVisor runtime installation active.
    pub auto_install: bool,
}

impl Default for ResolvedFlags {
    fn default() -> Self {
        Self {
            sni_check: true,
            binary_check: true,
            guest_landlock: true,
            plugins: true,
            mcp_isolation: true,
            hot_reload: true,
            auto_install: true,
        }
    }
}

impl ResolvedFlags {
    /// Resolves all flags synchronously from `checker`.
    ///
    /// A feature is enabled unless its `ai-sandbox.disable-*` kill-switch is
    /// set. There is no positive opt-in key that can override a kill-switch:
    /// a disable flag always wins. `ModuleConfig` fields in `penguind`'s
    /// `hub-api` provide the authoritative per-group/per-agent overrides on
    /// top of this.
    ///
    /// A plugin may not have a flag's value yet. Each then takes its safe
    /// side: a protection stays on, and something that adds code or changes
    /// the machine (plugins, hot reload, auto-install) stays off.
    pub fn from_license(checker: &dyn LicenseChecker) -> Self {
        let protection = |key| !checker.cached_feature(key).unwrap_or(false);
        let addition = |key| !checker.cached_feature(key).unwrap_or(true);
        Self {
            sni_check: protection(FLAG_DISABLE_SNI_CHECK),
            binary_check: protection(FLAG_DISABLE_BINARY_CHECK),
            guest_landlock: protection(FLAG_DISABLE_GUEST_LANDLOCK),
            plugins: addition(FLAG_DISABLE_PLUGINS),
            mcp_isolation: protection(FLAG_DISABLE_MCP_ISOLATION),
            hot_reload: addition(FLAG_DISABLE_HOT_RELOAD),
            auto_install: addition(FLAG_DISABLE_AUTO_INSTALL),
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
        map.insert(FLAG_DISABLE_HOT_RELOAD.to_string(), !self.hot_reload);
        map.insert(FLAG_DISABLE_AUTO_INSTALL.to_string(), !self.auto_install);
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
        ];
        assert_eq!(protections, [true; 4], "{flags:?}");
        let additions = [flags.plugins, flags.hot_reload, flags.auto_install];
        assert_eq!(additions, [false; 3], "{flags:?}");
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
