//! Per-module resource limits: fuel, memory, wall clock, call budget, allowlist.

use std::collections::HashSet;
use std::time::Duration;

/// Default wall-clock cap for one module run.
pub const DEFAULT_WALL: Duration = Duration::from_secs(30);

/// Resource and capability limits for one module run.
#[derive(Debug, Clone)]
pub struct ModuleLimits {
    /// Fuel (roughly instructions) before the guest traps with out-of-fuel.
    pub fuel: u64,
    /// Maximum memory in bytes; exceeding it fails the run.
    pub max_memory_bytes: usize,
    /// Wall-clock cap for instantiate + run.
    pub wall_timeout: Duration,
    /// Maximum tool calls per run.
    pub max_tool_calls: u32,
    /// Tools the module may call. Deny-all by default.
    pub allowed_tools: HashSet<String>,
    /// Largest accepted module bundle size in bytes.
    pub max_wasm_bytes: usize,
    /// Names DNS resolution may query. Deny-all by default.
    pub allowed_dns: DnsAllowlist,
}

/// Per-module DNS name grants: exact names plus `*.suffix` patterns.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsAllowlist {
    exact: HashSet<String>,
    suffixes: Vec<String>,
}

impl DnsAllowlist {
    /// Builds an allowlist from entries such as `api.example.com` or `*.example.com`.
    pub fn new<I, S>(entries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut out = Self::default();
        for entry in entries {
            let entry = normalize(entry.as_ref());
            if let Some(suffix) = entry.strip_prefix("*.") {
                if !suffix.is_empty() {
                    out.suffixes.push(format!(".{suffix}"));
                }
            } else if !entry.is_empty() && !entry.contains('*') {
                out.exact.insert(entry);
            }
        }
        out
    }

    /// Whether `name` is granted.
    pub fn permits(&self, name: &str) -> bool {
        let name = normalize(name);
        if name.is_empty() || name.contains('*') {
            return false;
        }
        self.exact.contains(&name) || self.suffixes.iter().any(|s| name.ends_with(s.as_str()))
    }
}

fn normalize(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

impl ModuleLimits {
    /// Returns these limits with the allowlist replaced by `tools`.
    pub fn allowing<I, S>(mut self, tools: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_tools = tools.into_iter().map(Into::into).collect();
        self
    }

    /// Returns these limits with the DNS allowlist replaced by `entries`.
    pub fn allowing_dns<I, S>(mut self, entries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.allowed_dns = DnsAllowlist::new(entries);
        self
    }
}

impl Default for ModuleLimits {
    fn default() -> Self {
        Self {
            fuel: 50_000_000,
            max_memory_bytes: 16 * 1024 * 1024,
            wall_timeout: DEFAULT_WALL,
            max_tool_calls: 256,
            allowed_tools: HashSet::new(),
            max_wasm_bytes: 4 * 1024 * 1024,
            allowed_dns: DnsAllowlist::default(),
        }
    }
}
