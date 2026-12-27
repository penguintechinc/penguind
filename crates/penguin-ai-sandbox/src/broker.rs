//! Policy-enforcing [`penguin_sdk::SystemBroker`] implementation for `penguind`
//! core and `penguin-ai-sandbox`.
//!
//! Ensures sandboxed modules only invoke the narrow host capabilities granted
//! to their module identity (no cross-module privilege escalation), validates
//! git-sign payloads and hook-config paths, and provides Linux `runsc`, macOS
//! `sentrydarwin`, and Windows WSL2 Ubuntu launch plans.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;

use penguin_sdk::{BrokerRequest, BrokerResponse, ModuleError, SystemBroker, SystemCapability};

use crate::error::AiSandboxError;
use crate::plugins::validate_mcp_isolation_path;
use crate::policy::EffectivePolicy;

/// Allowlisted ecosystem hook config suffixes for `HostConfigPatch`.
const ALLOWED_HOOK_CONFIG_SUFFIXES: &[&str] = &[
    ".claude/settings.json",
    ".gemini/config/hooks.json",
    ".config/Code/User/settings.json",
    ".config/opencode/opencode.json",
];

/// Per-module capability allowlist enforced by [`CoreSystemBroker`].
#[derive(Debug, Clone)]
pub struct CoreSystemBroker {
    grants: BTreeMap<String, BTreeSet<SystemCapability>>,
    effective_policy: EffectivePolicy,
}

impl Default for CoreSystemBroker {
    fn default() -> Self {
        Self::with_default_grants(EffectivePolicy::default())
    }
}

impl CoreSystemBroker {
    /// Builds a broker with least-privilege default grants per PenguinTech module
    /// and the current `effective_policy` for MCP/sandbox checks.
    pub fn with_default_grants(effective_policy: EffectivePolicy) -> Self {
        let mut grants: BTreeMap<String, BTreeSet<SystemCapability>> = BTreeMap::new();
        grants.insert(
            "squawk".to_string(),
            [SystemCapability::DnsForward].into_iter().collect(),
        );
        grants.insert(
            "tobogganing".to_string(),
            [SystemCapability::TunnelNet].into_iter().collect(),
        );
        grants.insert(
            "waddleai".to_string(),
            [SystemCapability::HostConfigPatch].into_iter().collect(),
        );
        grants.insert(
            "penguin-ai-sandbox".to_string(),
            [
                SystemCapability::GitSign,
                SystemCapability::McpGateway,
                SystemCapability::SandboxExec,
            ]
            .into_iter()
            .collect(),
        );
        Self {
            grants,
            effective_policy,
        }
    }

    /// Returns `true` if `module` is authorized to invoke `cap`.
    pub fn is_authorized(&self, module: &str, cap: SystemCapability) -> bool {
        self.grants
            .get(module)
            .is_some_and(|set| set.contains(&cap))
    }

    /// Validates a `GitSign` payload (rejects NUL bytes and requires `\n\n`
    /// commit/tag header-body separator).
    pub fn validate_git_sign_payload(payload: &[u8]) -> Result<(), AiSandboxError> {
        if payload.contains(&0) {
            return Err(AiSandboxError::Policy(
                "invalid_git_payload: NUL byte forbidden".to_string(),
            ));
        }
        if !payload.windows(2).any(|w| w == b"\n\n") {
            return Err(AiSandboxError::Policy(
                "invalid_git_payload: missing commit/tag header-body separator".to_string(),
            ));
        }
        Ok(())
    }

    /// Validates a `HostConfigPatch` target path against allowlisted ecosystem
    /// hook files and rejects traversal or forbidden secret directories.
    pub fn validate_hook_config_path(target_path: &str) -> Result<(), AiSandboxError> {
        if target_path.contains("..") {
            return Err(AiSandboxError::Policy(
                "host config path must not contain '..'".to_string(),
            ));
        }
        validate_mcp_isolation_path(target_path, "host config path")?;
        let norm = target_path.replace('\\', "/");
        if !ALLOWED_HOOK_CONFIG_SUFFIXES
            .iter()
            .any(|suffix| norm.ends_with(suffix))
        {
            return Err(AiSandboxError::Policy(format!(
                "host config path '{target_path}' is not in the allowlist"
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl SystemBroker for CoreSystemBroker {
    fn capabilities(&self) -> Vec<SystemCapability> {
        vec![
            SystemCapability::DnsForward,
            SystemCapability::TunnelNet,
            SystemCapability::HostConfigPatch,
            SystemCapability::GitSign,
            SystemCapability::McpGateway,
            SystemCapability::SandboxExec,
        ]
    }

    async fn execute(
        &self,
        module: &str,
        req: BrokerRequest,
    ) -> Result<BrokerResponse, ModuleError> {
        let cap = req.capability();
        if !self.is_authorized(module, cap) {
            return Err(ModuleError::new(format!(
                "module '{module}' is not authorized for capability {cap:?}"
            )));
        }

        match req {
            BrokerRequest::GitSign { payload } => {
                Self::validate_git_sign_payload(&payload)
                    .map_err(|e| ModuleError::new(e.to_string()))?;
                Ok(BrokerResponse {
                    ok: true,
                    data: Vec::new(),
                    message: "git-sign payload validated".to_string(),
                })
            }
            BrokerRequest::HostConfigPatch {
                target_path,
                action,
                ..
            } => {
                Self::validate_hook_config_path(&target_path)
                    .map_err(|e| ModuleError::new(e.to_string()))?;
                Ok(BrokerResponse {
                    ok: true,
                    data: Vec::new(),
                    message: format!("hook config {action} validated for {target_path}"),
                })
            }
            BrokerRequest::McpGateway { server, method, .. } => {
                if !self.effective_policy.mcp_servers.is_empty()
                    && !self.effective_policy.mcp_servers.contains(&server)
                {
                    return Err(ModuleError::new(format!(
                        "mcp server '{server}' is not permitted by effective policy"
                    )));
                }
                Ok(BrokerResponse {
                    ok: true,
                    data: Vec::new(),
                    message: format!("mcp gateway authorized {server}:{method}"),
                })
            }
            BrokerRequest::DnsForward { query_bytes } => {
                if query_bytes.is_empty() {
                    return Err(ModuleError::new("empty DNS query"));
                }
                Ok(BrokerResponse {
                    ok: true,
                    data: Vec::new(),
                    message: "dns forward authorized".to_string(),
                })
            }
            BrokerRequest::TunnelNet { action, interface } => Ok(BrokerResponse {
                ok: true,
                data: Vec::new(),
                message: format!("tunnel {action} authorized on {interface}"),
            }),
            BrokerRequest::SandboxExec { action, sandbox_id } => {
                let plan = build_platform_launch_plan(std::env::consts::OS, &sandbox_id, "Ubuntu");
                Ok(BrokerResponse {
                    ok: true,
                    data: Vec::new(),
                    message: format!("sandbox {action} plan: {}", plan.join(" ")),
                })
            }
        }
    }
}

/// Builds the platform-native gVisor launch command prefix:
/// - Linux: `runsc --rootless ...`
/// - macOS: `sentrydarwin ...`
/// - Windows: `wsl.exe -d <distro> -- gshell run --sandbox-id <id>`
pub fn build_platform_launch_plan(os: &str, sandbox_id: &str, wsl_distro: &str) -> Vec<String> {
    match os {
        "macos" => vec![
            "sentrydarwin".to_string(),
            "--platform=hvf".to_string(),
            format!("--id={sandbox_id}"),
        ],
        "windows" => vec![
            "wsl.exe".to_string(),
            "-d".to_string(),
            wsl_distro.to_string(),
            "--".to_string(),
            "gshell".to_string(),
            "run".to_string(),
            "--sandbox-id".to_string(),
            sandbox_id.to_string(),
        ],
        _ => vec![
            "runsc".to_string(),
            "--rootless".to_string(),
            "--platform=systrap".to_string(),
            "run".to_string(),
            sandbox_id.to_string(),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn enforces_least_privilege_per_module() {
        let broker = CoreSystemBroker::default();
        // waddleai cannot request TunnelNet.
        let err = broker
            .execute(
                "waddleai",
                BrokerRequest::TunnelNet {
                    action: "up".to_string(),
                    interface: "wg0".to_string(),
                },
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not authorized"));

        // waddleai can validate allowlisted hook config paths, not .ssh.
        assert!(
            broker
                .execute(
                    "waddleai",
                    BrokerRequest::HostConfigPatch {
                        target_path: "/home/user/.claude/settings.json".to_string(),
                        action: "install".to_string(),
                        payload: None,
                    },
                )
                .await
                .is_ok()
        );

        assert!(
            broker
                .execute(
                    "waddleai",
                    BrokerRequest::HostConfigPatch {
                        target_path: "/home/user/.ssh/authorized_keys".to_string(),
                        action: "install".to_string(),
                        payload: None,
                    },
                )
                .await
                .is_err()
        );
    }

    #[test]
    fn builds_linux_macos_and_windows_wsl2_launch_plans() {
        assert_eq!(
            build_platform_launch_plan("linux", "sbx-1", "Ubuntu")[0],
            "runsc"
        );
        assert_eq!(
            build_platform_launch_plan("macos", "sbx-1", "Ubuntu")[0],
            "sentrydarwin"
        );
        let win = build_platform_launch_plan("windows", "sbx-1", "Ubuntu");
        assert_eq!(win[0], "wsl.exe");
        assert!(win.contains(&"Ubuntu".to_string()));
    }
}
