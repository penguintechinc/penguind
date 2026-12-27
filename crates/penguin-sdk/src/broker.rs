//! System-broker contract for sandboxed modules.
//!
//! When modules run inside a gVisor sandbox (`runsc` on Linux, `sentrydarwin`
//! on macOS, or Ubuntu on WSL2 for Windows), `penguind` core acts as the
//! privileged host broker: modules request scoped host operations through
//! [`SystemBroker`] rather than holding ambient host privileges.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::ModuleError;

/// Scoped host capability that `penguind` core can broker for a module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemCapability {
    /// DNS listener/resolver forwarding (e.g. `squawk`).
    DnsForward,
    /// WireGuard/TUN interface and route management (e.g. `tobogganing`).
    TunnelNet,
    /// Scoped read/merge/restore of allowlisted agent hook config files (e.g. `waddleai`).
    HostConfigPatch,
    /// Host-side git commit/tag signing without exposing SSH/GPG keys.
    GitSign,
    /// Host-side MCP gateway invocation.
    McpGateway,
    /// gVisor sandbox process lifecycle (`runsc` / `sentrydarwin` / WSL2).
    SandboxExec,
}

/// Request sent by a sandboxed module to `penguind` core's [`SystemBroker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "capability", rename_all = "snake_case")]
pub enum BrokerRequest {
    /// Resolve or forward a DNS query packet (base64/raw bytes).
    DnsForward {
        /// Raw DNS wire-format query bytes.
        query_bytes: Vec<u8>,
    },
    /// Apply or tear down a scoped tunnel interface configuration.
    TunnelNet {
        /// Action (`"up"`, `"down"`, `"status"`).
        action: String,
        /// Interface name (e.g. `"wg0"`).
        interface: String,
    },
    /// Patch an allowlisted host ecosystem config file.
    HostConfigPatch {
        /// Target config file path (must be in core's allowlist).
        target_path: String,
        /// Action (`"install"`, `"restore"`).
        action: String,
        /// JSON/YAML patch payload for `"install"`.
        payload: Option<String>,
    },
    /// Sign a git commit or tag payload on the host.
    GitSign {
        /// Raw git commit or tag object payload.
        payload: Vec<u8>,
    },
    /// Invoke a host-side MCP server tool.
    McpGateway {
        /// Registered MCP server name.
        server: String,
        /// JSON-RPC method/tool name.
        method: String,
        /// JSON-serialized parameters.
        params_json: String,
    },
    /// Request gVisor sandbox execution status/action.
    SandboxExec {
        /// Action (`"plan"`, `"stop"`).
        action: String,
        /// Sandbox ID.
        sandbox_id: String,
    },
}

impl BrokerRequest {
    /// Returns the [`SystemCapability`] required to authorize this request.
    pub fn capability(&self) -> SystemCapability {
        match self {
            BrokerRequest::DnsForward { .. } => SystemCapability::DnsForward,
            BrokerRequest::TunnelNet { .. } => SystemCapability::TunnelNet,
            BrokerRequest::HostConfigPatch { .. } => SystemCapability::HostConfigPatch,
            BrokerRequest::GitSign { .. } => SystemCapability::GitSign,
            BrokerRequest::McpGateway { .. } => SystemCapability::McpGateway,
            BrokerRequest::SandboxExec { .. } => SystemCapability::SandboxExec,
        }
    }
}

/// Response returned by [`SystemBroker::execute`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerResponse {
    /// Whether the brokered operation succeeded.
    pub ok: bool,
    /// Optional binary payload (e.g. DNS wire response or git signature).
    #[serde(default)]
    pub data: Vec<u8>,
    /// Optional human-readable or JSON message.
    #[serde(default)]
    pub message: String,
}

/// Host-side capability broker implemented by `penguind` core.
#[async_trait]
pub trait SystemBroker: Send + Sync {
    /// Lists capabilities enabled by this core instance.
    fn capabilities(&self) -> Vec<SystemCapability>;

    /// Executes `req` on behalf of `module` after policy and allowlist checks.
    async fn execute(
        &self,
        module: &str,
        req: BrokerRequest,
    ) -> Result<BrokerResponse, ModuleError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_request_maps_to_expected_capability() {
        let req = BrokerRequest::GitSign {
            payload: b"tree 0000\n\nmsg".to_vec(),
        };
        assert_eq!(req.capability(), SystemCapability::GitSign);
    }
}
