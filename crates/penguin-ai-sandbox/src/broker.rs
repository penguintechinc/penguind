//! Policy-enforcing [`penguin_sdk::SystemBroker`] implementation for `penguind`
//! core and `penguin-ai-sandbox`.
//!
//! Ensures sandboxed modules only invoke the narrow host capabilities granted
//! to their module identity (no cross-module privilege escalation), validates
//! git-sign payloads and hook-config paths, and provides Linux `runsc`, macOS
//! `sentrydarwin`, and Windows WSL2 Ubuntu launch plans.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};
use std::sync::Arc;

use async_trait::async_trait;

use penguin_sdk::{BrokerRequest, BrokerResponse, ModuleError, SystemBroker, SystemCapability};

use crate::error::AiSandboxError;
use crate::fs_pool::FsPool;
use crate::plugins::validate_mcp_isolation_path;
use crate::policy::{EffectivePolicy, real_path};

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
    /// Where and for whom filesystem checks run.
    fs: Arc<FsPool>,
    peer_uid: u32,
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
            fs: Arc::clone(FsPool::shared()),
            peer_uid: 0,
        }
    }

    /// Runs filesystem checks in `fs`, within the share of `peer_uid`.
    #[cfg(any(unix, test))]
    pub(crate) fn for_peer(mut self, fs: Arc<FsPool>, peer_uid: u32) -> Self {
        self.fs = fs;
        self.peer_uid = peer_uid;
        self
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
    /// hook files under the current user's home directory.
    pub fn validate_hook_config_path(target_path: &str) -> Result<(), AiSandboxError> {
        let home = dirs::home_dir().ok_or_else(|| {
            AiSandboxError::Policy("cannot resolve home directory for hook config".to_string())
        })?;
        validate_hook_config_path_in(&home, Path::new(target_path))
    }
}

/// Validates that `target` is exactly `<home>/<allowlisted suffix>`, is
/// absolute, contains no `..`, is not a symlink and has no symlinked directory
/// below `home` (which itself may be reached through one).
pub fn validate_hook_config_path_in(home: &Path, target: &Path) -> Result<(), AiSandboxError> {
    let shown = target.display().to_string();
    if !target.is_absolute() {
        return Err(AiSandboxError::Policy(format!(
            "host config path '{shown}' must be absolute"
        )));
    }
    if target
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(AiSandboxError::Policy(
            "host config path must not contain '..'".to_string(),
        ));
    }
    validate_mcp_isolation_path(&shown, "host config path")?;
    let allowed = ALLOWED_HOOK_CONFIG_SUFFIXES.iter().find(|suffix| {
        target
            .strip_prefix(home)
            .is_ok_and(|rel| rel == Path::new(suffix))
    });
    let Some(suffix) = allowed else {
        return Err(AiSandboxError::Policy(format!(
            "host config path '{shown}' is not in the allowlist"
        )));
    };
    // The parent as resolved must be the parent under the resolved home.
    let resolve = |path: &Path| path.to_str().and_then(|p| real_path(p).ok());
    let parent = target.parent().and_then(resolve);
    let expected = resolve(home).map(|mut path| {
        path.extend(Path::new(suffix).parent());
        path
    });
    if parent.is_none() || parent != expected {
        return Err(AiSandboxError::Policy(format!(
            "host config path '{shown}' goes through a symlinked directory"
        )));
    }
    match std::fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_symlink() => Err(AiSandboxError::Policy(format!(
            "host config path '{shown}' is a symlink"
        ))),
        _ => Ok(()),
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
                Err(not_supported("git sign"))
            }
            BrokerRequest::HostConfigPatch {
                target_path,
                action,
                ..
            } => {
                let target = target_path.clone();
                self.fs
                    .run(self.peer_uid, move || {
                        Self::validate_hook_config_path(&target)
                    })
                    .await
                    .ok_or_else(|| ModuleError::new("host config path check timed out"))?
                    .map_err(|e| ModuleError::new(e.to_string()))?;
                Err(not_supported(&format!("host config {action}")))
            }
            BrokerRequest::McpGateway { server, method, .. } => {
                if !self.effective_policy.mcp_servers.contains(&server) {
                    return Err(ModuleError::new(format!(
                        "mcp server '{server}' is not permitted by effective policy"
                    )));
                }
                Err(not_supported(&format!(
                    "mcp gateway call {server}:{method}"
                )))
            }
            BrokerRequest::DnsForward { query_bytes } => {
                if query_bytes.is_empty() {
                    return Err(ModuleError::new("empty DNS query"));
                }
                Err(not_supported("dns forward"))
            }
            BrokerRequest::TunnelNet { action, interface } => {
                Err(not_supported(&format!("tunnel {action} on {interface}")))
            }
            BrokerRequest::SandboxExec { action, sandbox_id } => {
                if action != "plan" {
                    return Err(ModuleError::new(format!(
                        "sandbox action '{action}' is not implemented; only 'plan' is supported"
                    )));
                }
                if !crate::policy::validate_sandbox_id(&sandbox_id) {
                    return Err(ModuleError::new("invalid sandbox id"));
                }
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

/// The refusal for a brokered operation that this build does not perform.
/// The broker never reports success for work it did not do.
fn not_supported(operation: &str) -> ModuleError {
    ModuleError::new(format!("{operation} is not supported by this build"))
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
            "--exec".to_string(),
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

        // waddleai may name an allowlisted hook config path, but the patch is
        // not implemented, so it is refused rather than reported as done.
        let err = broker
            .execute(
                "waddleai",
                BrokerRequest::HostConfigPatch {
                    target_path: dirs::home_dir()
                        .expect("home")
                        .join(".claude/settings.json")
                        .display()
                        .to_string(),
                    action: "install".to_string(),
                    payload: None,
                },
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not supported"), "{err}");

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

    #[tokio::test]
    async fn unimplemented_broker_operations_are_refused_not_reported_ok() {
        let policy = EffectivePolicy {
            mcp_servers: vec!["anything".to_string()],
            ..Default::default()
        };
        let broker = CoreSystemBroker::with_default_grants(policy);
        let settings = dirs::home_dir()
            .expect("home")
            .join(".claude/settings.json")
            .display()
            .to_string();
        let requests = [
            (
                "penguin-ai-sandbox",
                BrokerRequest::GitSign {
                    payload: b"tree 0000\n\nmsg".to_vec(),
                },
            ),
            (
                "waddleai",
                BrokerRequest::HostConfigPatch {
                    target_path: settings,
                    action: "install".to_string(),
                    payload: None,
                },
            ),
            (
                "squawk",
                BrokerRequest::DnsForward {
                    query_bytes: vec![1, 2, 3],
                },
            ),
            (
                "tobogganing",
                BrokerRequest::TunnelNet {
                    action: "up".to_string(),
                    interface: "wg0".to_string(),
                },
            ),
            (
                "penguin-ai-sandbox",
                BrokerRequest::McpGateway {
                    server: "anything".to_string(),
                    method: "tools/list".to_string(),
                    params_json: "{}".to_string(),
                },
            ),
        ];
        for (module, req) in requests {
            let label = format!("{req:?}");
            match broker.execute(module, req).await {
                Ok(resp) => panic!("{label} reported ok: {resp:?}"),
                Err(e) => assert!(e.to_string().contains("not supported"), "{label}: {e}"),
            }
        }
    }

    #[tokio::test]
    async fn empty_mcp_allowlist_allows_no_server() {
        let broker = CoreSystemBroker::with_default_grants(EffectivePolicy::default());
        let err = broker
            .execute(
                "penguin-ai-sandbox",
                BrokerRequest::McpGateway {
                    server: "anything".to_string(),
                    method: "tools/list".to_string(),
                    params_json: "{}".to_string(),
                },
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not permitted"));
    }

    #[test]
    fn hook_config_path_must_be_exactly_home_relative() {
        let home = tempfile::tempdir().expect("tempdir");
        let ok = home.path().join(".claude/settings.json");
        std::fs::create_dir_all(ok.parent().expect("parent")).expect("mkdir");
        std::fs::write(&ok, "{}").expect("write");
        assert!(validate_hook_config_path_in(home.path(), &ok).is_ok());

        // Bare suffix match must not be enough.
        let evil = home.path().join("evil.claude/settings.json");
        std::fs::create_dir_all(evil.parent().expect("parent")).expect("mkdir");
        assert!(validate_hook_config_path_in(home.path(), &evil).is_err());
        // Outside the home directory.
        assert!(
            validate_hook_config_path_in(
                home.path(),
                std::path::Path::new("/tmp/.claude/settings.json")
            )
            .is_err()
        );
        // Relative paths are refused.
        assert!(
            validate_hook_config_path_in(
                home.path(),
                std::path::Path::new(".claude/settings.json")
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn hook_config_path_refuses_symlinked_target() {
        let home = tempfile::tempdir().expect("tempdir");
        let real = home.path().join("real.json");
        std::fs::write(&real, "{}").expect("write");
        std::fs::create_dir_all(home.path().join(".claude")).expect("mkdir");
        let link = home.path().join(".claude/settings.json");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(validate_hook_config_path_in(home.path(), &link).is_err());
    }

    #[tokio::test]
    async fn sandbox_exec_refuses_bad_id_and_non_plan_action() {
        let broker = CoreSystemBroker::default();
        let bad_id = broker
            .execute(
                "penguin-ai-sandbox",
                BrokerRequest::SandboxExec {
                    action: "plan".to_string(),
                    sandbox_id: "x; rm -rf /".to_string(),
                },
            )
            .await;
        assert!(bad_id.is_err());
        let stop = broker
            .execute(
                "penguin-ai-sandbox",
                BrokerRequest::SandboxExec {
                    action: "stop".to_string(),
                    sandbox_id: "sbx-1".to_string(),
                },
            )
            .await;
        assert!(stop.is_err());
        let plan = broker
            .execute(
                "penguin-ai-sandbox",
                BrokerRequest::SandboxExec {
                    action: "plan".to_string(),
                    sandbox_id: "sbx-1".to_string(),
                },
            )
            .await;
        assert!(plan.is_ok());
    }

    #[test]
    fn windows_launch_plan_uses_wsl_exec_not_shell() {
        let win = build_platform_launch_plan("windows", "sbx-1", "Ubuntu");
        assert!(win.contains(&"--exec".to_string()));
        assert!(!win.contains(&"--".to_string()));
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

    #[cfg(unix)]
    #[test]
    fn a_symlinked_parent_directory_is_refused() {
        let home = tempfile::TempDir::new().unwrap();
        let elsewhere = tempfile::TempDir::new().unwrap();
        for suffix in ALLOWED_HOOK_CONFIG_SUFFIXES {
            let target = home.path().join(suffix);
            let parent = target.parent().unwrap();
            if parent == home.path() || parent.symlink_metadata().is_ok() {
                continue;
            }
            std::fs::create_dir_all(parent.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(elsewhere.path(), parent).unwrap();
            assert!(
                validate_hook_config_path_in(home.path(), &target).is_err(),
                "{suffix}"
            );
        }
        // A home directory that is itself reached through a link still works.
        let real = tempfile::TempDir::new().unwrap();
        let linked = elsewhere.path().join("home");
        std::os::unix::fs::symlink(real.path(), &linked).unwrap();
        let target = linked.join(ALLOWED_HOOK_CONFIG_SUFFIXES[0]);
        assert!(validate_hook_config_path_in(&linked, &target).is_ok());
    }
}
