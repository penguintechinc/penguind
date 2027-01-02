//! Host-side system-keychain credential vault for proxy-side secret injection.
//!
//! Reads API secrets strictly on the host from the OS keychain (`secret-tool` on
//! Linux, `security` on macOS), an optional `0600` `keys.env` fallback validated
//! via [`crate::peer_cred::read_secret_file_0600`], or optional host env vars.
//! Raw secrets are zeroized on drop, redacted in `Debug`, never passed on CLI
//! argv, and scrubbed from proxied HTTP response streams.

use crate::peer_cred::{ensure_user_scoped_dir, read_secret_file_0600};
use crate::policy::{PolicyManifest, is_valid_secret_key_name};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{Ordering, compiler_fence};

/// Default OS keychain service name isolated from OpenShell's keychain namespace.
pub const DEFAULT_KEYCHAIN_SERVICE: &str = "penguintech-gshell";

/// Default secret account keys managed by `gshell vault`.
pub const DEFAULT_VAULT_KEYS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GITHUB_TOKEN",
];

/// Prefix used for opaque placeholder values injected into guest environments.
pub const VAULT_PLACEHOLDER_PREFIX: &str = "gshell-vault:";

/// Replacement marker written whenever an upstream response echoes a vault secret.
pub const VAULT_REDACTED_MARKER: &str = "[REDACTED_VAULT_SECRET]";

/// Redacting, drop-zeroized string wrapper holding a host-side credential value.
///
/// Always prints as `"[REDACTED]"` under [`fmt::Debug`] and scrubs its backing
/// buffer with volatile zero writes when dropped.
#[derive(Clone)]
pub struct SecretString(String);

impl SecretString {
    /// Wraps a raw credential string inside a redacting zeroize-on-drop container.
    pub fn new(value: String) -> Self {
        Self(value)
    }

    /// Returns the underlying secret string for narrowly scoped injection sites.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns `true` when the wrapped secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    /// Formats the secret as `"[REDACTED]"` so credentials never leak in logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SecretString {
    /// Overwrites the underlying heap bytes with zeros before deallocation.
    #[allow(unsafe_code)] // Volatile writes prevent the compiler from eliding secret zeroization on drop.
    fn drop(&mut self) {
        unsafe {
            for byte in self.0.as_bytes_mut() {
                std::ptr::write_volatile(byte, 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

/// Origin backend from which a vault secret was resolved on the host.
///
/// Reported by `gshell vault status` without exposing the underlying secret value.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SecretSource {
    /// Operating system keychain (`secret-tool` on Linux, `security` on macOS).
    Keychain,
    /// User-owned `0600` local `keys.env` fallback file.
    KeysFile,
    /// Host daemon environment variable fallback (when enabled).
    Env,
}

/// Non-secret presence and backend status metadata for one credential key.
///
/// Safe to serialize over the control IPC socket and print in CLI output.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultEntryStatus {
    /// Secret key / keychain account identifier.
    pub key: String,
    /// Whether a non-empty secret value is currently resolvable on the host.
    pub present: bool,
    /// Backend that supplied the secret, or `None` when absent.
    pub source: Option<SecretSource>,
}

/// Runtime configuration for a host-side [`CredentialVault`] instance.
///
/// Allows overriding the keychain service name, `keys.env` path, env fallback
/// policy, and keychain CLI binary path (used by offline unit tests).
#[derive(Debug, Clone)]
pub struct VaultConfig {
    /// OS keychain service name (defaults to `penguintech-gshell`).
    pub service: String,
    /// Path to the optional `0600` `keys.env` fallback file.
    pub keys_file: PathBuf,
    /// Enables fallback lookup from the host daemon's environment variables.
    pub allow_env_fallback: bool,
    /// Optional binary override for `secret-tool` (Linux) or `security` (macOS).
    pub keychain_bin_override: Option<PathBuf>,
}

impl VaultConfig {
    /// Builds a [`VaultConfig`] from `GSHELL_*` environment variables and defaults.
    ///
    /// Reads `GSHELL_KEYCHAIN_SERVICE`, `GSHELL_KEYS_FILE`, and
    /// `GSHELL_VAULT_NO_ENV_FALLBACK`.
    pub fn from_env() -> Self {
        let service = std::env::var("GSHELL_KEYCHAIN_SERVICE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_KEYCHAIN_SERVICE.to_string());
        let keys_file = std::env::var_os("GSHELL_KEYS_FILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_keys_file_path);
        let allow_env_fallback = !matches!(
            std::env::var("GSHELL_VAULT_NO_ENV_FALLBACK")
                .ok()
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref(),
            Some("1") | Some("true") | Some("yes")
        );
        Self {
            service,
            keys_file,
            allow_env_fallback,
            keychain_bin_override: None,
        }
    }
}

/// Returns the default `keys.env` fallback path under `$XDG_CONFIG_HOME/gshell/keys.env`.
pub fn default_keys_file_path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join("gshell").join("keys.env")
}

/// Thread-safe, caching host credential vault backing `gshelld` and `gshell vault`.
///
/// Resolves secrets strictly in order: OS keychain, `0600` `keys.env` file, then
/// optional host environment variable fallback.
pub struct CredentialVault {
    cfg: VaultConfig,
    cache: Mutex<BTreeMap<String, Option<(SecretString, SecretSource)>>>,
}

impl CredentialVault {
    /// Creates a new [`CredentialVault`] using the supplied [`VaultConfig`].
    pub fn new(cfg: VaultConfig) -> Self {
        Self {
            cfg,
            cache: Mutex::new(BTreeMap::new()),
        }
    }

    /// Creates a [`CredentialVault`] configured from `GSHELL_*` environment variables.
    pub fn from_env() -> Self {
        Self::new(VaultConfig::from_env())
    }

    /// Returns the configured OS keychain service name.
    pub fn service(&self) -> &str {
        &self.cfg.service
    }

    /// Returns the configured `keys.env` fallback path.
    pub fn keys_file(&self) -> &Path {
        &self.cfg.keys_file
    }

    /// Validates that `key` contains only `[A-Za-z0-9_.-]+` and is not `.` or `..`.
    pub fn validate_secret_key(key: &str) -> Result<(), String> {
        if !is_valid_secret_key_name(key) {
            return Err(format!(
                "invalid vault secret key '{key}': expected [A-Za-z0-9_.-]+"
            ));
        }
        Ok(())
    }

    /// Resolves `key` from cache, OS keychain, `0600` `keys.env`, or optional host env.
    ///
    /// Fails loudly if `keys.env` exists with unsafe ownership/mode/symlink or if
    /// a resolved secret contains CR or LF characters.
    pub fn get_secret(&self, key: &str) -> Result<Option<(SecretString, SecretSource)>, String> {
        Self::validate_secret_key(key)?;
        if let Ok(guard) = self.cache.lock()
            && let Some(cached) = guard.get(key)
        {
            return Ok(cached.clone());
        }

        let resolved = self.lookup_uncached(key)?;
        if let Ok(mut guard) = self.cache.lock() {
            guard.insert(key.to_string(), resolved.clone());
        }
        Ok(resolved)
    }

    /// Stores `value` in the OS keychain (via stdin only) or atomic `0600` `keys.env`.
    ///
    /// Never passes credential bytes in command-line arguments and fails loudly when
    /// the keychain CLI is unavailable or exits non-zero.
    pub fn set_secret(
        &self,
        key: &str,
        value: &str,
        use_keys_file: bool,
    ) -> Result<SecretSource, String> {
        Self::validate_secret_key(key)?;
        validate_secret_value(key, value)?;

        let source = if use_keys_file {
            let mut entries = read_keys_file_map(&self.cfg.keys_file)?;
            entries.insert(key.to_string(), SecretString::new(value.to_string()));
            write_keys_file_map(&self.cfg.keys_file, &entries)?;
            SecretSource::KeysFile
        } else {
            self.store_in_keychain(key, value)?;
            SecretSource::Keychain
        };

        if let Ok(mut guard) = self.cache.lock() {
            guard.insert(
                key.to_string(),
                Some((SecretString::new(value.to_string()), source)),
            );
        }
        Ok(source)
    }

    /// Removes `key` from the OS keychain and optionally from the `keys.env` fallback.
    ///
    /// Invalidates the in-memory cache entry regardless of whether the key existed.
    pub fn delete_secret(&self, key: &str, also_keys_file: bool) -> Result<(), String> {
        Self::validate_secret_key(key)?;
        let keychain_res = self.delete_from_keychain(key);
        if also_keys_file {
            let mut entries = read_keys_file_map(&self.cfg.keys_file)?;
            if entries.remove(key).is_some() {
                write_keys_file_map(&self.cfg.keys_file, &entries)?;
            }
        }
        if let Ok(mut guard) = self.cache.lock() {
            guard.remove(key);
        }
        keychain_res
    }

    /// Pushes all valid `KEY=VALUE` entries from `keys.env` into the OS keychain.
    ///
    /// Returns the number of entries synchronized; returns `Ok(0)` if `keys.env` is absent.
    pub fn sync_keys_file_to_keychain(&self) -> Result<usize, String> {
        let entries = read_keys_file_map(&self.cfg.keys_file)?;
        let mut count = 0usize;
        for (key, secret) in entries {
            Self::validate_secret_key(&key)?;
            self.set_secret(&key, secret.expose(), false)?;
            count += 1;
        }
        Ok(count)
    }

    /// Clears the in-memory credential cache so subsequent lookups hit the backing stores.
    pub fn reload(&self) {
        if let Ok(mut guard) = self.cache.lock() {
            guard.clear();
        }
    }

    /// Reports non-secret presence and source metadata for each requested key.
    pub fn list_statuses(&self, keys: &[String]) -> Vec<VaultEntryStatus> {
        keys.iter()
            .map(|key| match self.get_secret(key) {
                Ok(Some((_, source))) => VaultEntryStatus {
                    key: key.clone(),
                    present: true,
                    source: Some(source),
                },
                Ok(None) => VaultEntryStatus {
                    key: key.clone(),
                    present: false,
                    source: None,
                },
                Err(err) => {
                    tracing::warn!(vault_key = %key, error = %err, "vault lookup failed");
                    VaultEntryStatus {
                        key: key.clone(),
                        present: false,
                        source: None,
                    }
                }
            })
            .collect()
    }

    /// Returns sorted provider names from `policy.credentials` whose secrets exist on the host.
    ///
    /// Providers without a resolvable secret are omitted so OAuth flows inside the
    /// sandbox are never disrupted by dummy API key placeholders.
    pub fn active_providers(&self, policy: &PolicyManifest) -> Vec<String> {
        let mut active = Vec::new();
        for (provider, rule) in &policy.credentials {
            match self.get_secret(&rule.secret_key) {
                Ok(Some(_)) => active.push(provider.clone()),
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        provider = %provider,
                        vault_key = %rule.secret_key,
                        error = %err,
                        "skipping vault provider due to lookup error"
                    );
                }
            }
        }
        active
    }

    fn lookup_uncached(&self, key: &str) -> Result<Option<(SecretString, SecretSource)>, String> {
        if let Some(val) = self.lookup_keychain(key)? {
            validate_secret_value(key, &val)?;
            return Ok(Some((SecretString::new(val), SecretSource::Keychain)));
        }
        let entries = read_keys_file_map(&self.cfg.keys_file)?;
        if let Some(val) = entries.get(key) {
            validate_secret_value(key, val.expose())?;
            return Ok(Some((val.clone(), SecretSource::KeysFile)));
        }
        if self.cfg.allow_env_fallback
            && let Ok(val) = std::env::var(key)
            && !val.is_empty()
        {
            validate_secret_value(key, &val)?;
            return Ok(Some((SecretString::new(val), SecretSource::Env)));
        }
        Ok(None)
    }

    fn keychain_bin(&self, default_name: &str) -> PathBuf {
        self.cfg
            .keychain_bin_override
            .clone()
            .unwrap_or_else(|| PathBuf::from(default_name))
    }

    #[cfg(target_os = "linux")]
    fn lookup_keychain(&self, key: &str) -> Result<Option<String>, String> {
        let bin = self.keychain_bin("secret-tool");
        let output = match Command::new(&bin)
            .args(["lookup", "service", &self.cfg.service, "account", key])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        {
            Ok(out) => out,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                tracing::warn!(error = %err, "secret-tool lookup invocation failed");
                return Ok(None);
            }
        };
        if !output.status.success() {
            return Ok(None);
        }
        let raw = String::from_utf8(output.stdout)
            .map_err(|_| format!("keychain entry for '{key}' is not valid UTF-8"))?;
        let val = raw.trim_end_matches(['\r', '\n']).to_string();
        if val.is_empty() {
            return Ok(None);
        }
        Ok(Some(val))
    }

    #[cfg(target_os = "macos")]
    fn lookup_keychain(&self, key: &str) -> Result<Option<String>, String> {
        let bin = self.keychain_bin("security");
        let output = match Command::new(&bin)
            .args([
                "find-generic-password",
                "-s",
                &self.cfg.service,
                "-a",
                key,
                "-w",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        {
            Ok(out) => out,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                tracing::warn!(error = %err, "security lookup invocation failed");
                return Ok(None);
            }
        };
        if !output.status.success() {
            return Ok(None);
        }
        let raw = String::from_utf8(output.stdout)
            .map_err(|_| format!("keychain entry for '{key}' is not valid UTF-8"))?;
        let val = raw.trim_end_matches(['\r', '\n']).to_string();
        if val.is_empty() {
            return Ok(None);
        }
        Ok(Some(val))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn lookup_keychain(&self, _key: &str) -> Result<Option<String>, String> {
        Ok(None)
    }

    #[cfg(target_os = "linux")]
    fn store_in_keychain(&self, key: &str, value: &str) -> Result<(), String> {
        let bin = self.keychain_bin("secret-tool");
        let label = format!("gshell {key}");
        let mut child = Command::new(&bin)
            .args([
                "store",
                &format!("--label={label}"),
                "service",
                &self.cfg.service,
                "account",
                key,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to launch {}: {e}", bin.display()))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(value.as_bytes())
                .map_err(|e| format!("failed to pipe secret into {}: {e}", bin.display()))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("failed waiting for {}: {e}", bin.display()))?;
        if !output.status.success() {
            return Err(format!(
                "{} store failed with status {:?}",
                bin.display(),
                output.status.code()
            ));
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn store_in_keychain(&self, key: &str, value: &str) -> Result<(), String> {
        let bin = self.keychain_bin("security");
        let cmd_line = format!(
            "add-generic-password -U -s {} -a {} -w {}\n",
            escape_security_arg(&self.cfg.service),
            escape_security_arg(key),
            escape_security_arg(value)
        );
        let mut child = Command::new(&bin)
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to launch {}: {e}", bin.display()))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(cmd_line.as_bytes())
                .map_err(|e| format!("failed to pipe command into {}: {e}", bin.display()))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("failed waiting for {}: {e}", bin.display()))?;
        if !output.status.success() {
            return Err(format!(
                "{} -i add-generic-password failed with status {:?}",
                bin.display(),
                output.status.code()
            ));
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn store_in_keychain(&self, _key: &str, _value: &str) -> Result<(), String> {
        Err("OS keychain storage is unsupported on this platform".to_string())
    }

    #[cfg(target_os = "linux")]
    fn delete_from_keychain(&self, key: &str) -> Result<(), String> {
        let bin = self.keychain_bin("secret-tool");
        let output = Command::new(&bin)
            .args(["clear", "service", &self.cfg.service, "account", key])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| format!("failed to launch {}: {e}", bin.display()))?;
        if !output.status.success() {
            return Err(format!(
                "{} clear failed with status {:?}",
                bin.display(),
                output.status.code()
            ));
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn delete_from_keychain(&self, key: &str) -> Result<(), String> {
        let bin = self.keychain_bin("security");
        let output = Command::new(&bin)
            .args([
                "delete-generic-password",
                "-s",
                &self.cfg.service,
                "-a",
                key,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| format!("failed to launch {}: {e}", bin.display()))?;
        if !output.status.success() {
            return Err(format!(
                "{} delete-generic-password failed with status {:?}",
                bin.display(),
                output.status.code()
            ));
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn delete_from_keychain(&self, _key: &str) -> Result<(), String> {
        Err("OS keychain deletion is unsupported on this platform".to_string())
    }
}

/// Validates that a secret value is non-empty and free of CR, LF, or NUL bytes.
fn validate_secret_value(key: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("secret value for '{key}' must not be empty"));
    }
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(format!(
            "secret value for '{key}' must not contain CR, LF, or NUL bytes"
        ));
    }
    Ok(())
}

/// Escapes an argument for macOS `security -i` interactive stdin commands.
#[cfg(target_os = "macos")]
fn escape_security_arg(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

/// Reads all `KEY=VALUE` entries from a `0600` user-owned `keys.env` file.
///
/// Returns an empty map when the file does not exist; fails loudly on symlinks,
/// foreign ownership, or group/world permissions.
fn read_keys_file_map(path: &Path) -> Result<BTreeMap<String, SecretString>, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(BTreeMap::new());
        }
        Err(err) => {
            return Err(format!(
                "failed to stat vault keys file {}: {err}",
                path.display()
            ));
        }
    }
    let content = match read_secret_file_0600(path) {
        Ok(raw) => raw,
        Err(err) if err.ends_with("is empty") => return Ok(BTreeMap::new()),
        Err(err) => return Err(err),
    };
    let mut map = BTreeMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim_end_matches('\r');
            if !key.is_empty() && !val.is_empty() {
                map.insert(key.to_string(), SecretString::new(val.to_string()));
            }
        }
    }
    Ok(map)
}

/// Atomically writes `entries` to `path` with mode `0600` inside a `0700` directory.
///
/// Removes `path` if `entries` is empty so empty plaintext files are not left behind.
fn write_keys_file_map(
    path: &Path,
    entries: &BTreeMap<String, SecretString>,
) -> Result<(), String> {
    if entries.is_empty() {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(format!(
                    "failed to remove empty vault keys file {}: {err}",
                    path.display()
                ));
            }
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("keys file path has no parent directory: {}", path.display()))?;
    ensure_user_scoped_dir(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid keys filename: {}", path.display()))?;
    let nonce = crate::crypto::generate_capability_token()
        .map_err(|e| format!("failed to generate temp suffix: {e}"))?;
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", &nonce[..12]));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| {
            format!(
                "failed to create temp keys file {}: {e}",
                tmp_path.display()
            )
        })?;
    let write_res = (|| -> std::io::Result<()> {
        for (k, v) in entries {
            file.write_all(k.as_bytes())?;
            file.write_all(b"=")?;
            file.write_all(v.expose().as_bytes())?;
            file.write_all(b"\n")?;
        }
        file.sync_all()
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temp keys file {}: {err}",
            tmp_path.display()
        ));
    }
    drop(file);

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "failed to rename {} to {}: {e}",
            tmp_path.display(),
            path.display()
        )
    })?;
    Ok(())
}

/// Replaces all occurrences of `secret` in `data` with [`VAULT_REDACTED_MARKER`].
///
/// Leaves `data` unchanged when `secret` is empty.
pub fn scrub_secret_bytes(data: &[u8], secret: &str) -> Vec<u8> {
    let needle = secret.as_bytes();
    if needle.is_empty() || data.len() < needle.len() {
        return data.to_vec();
    }
    let marker = VAULT_REDACTED_MARKER.as_bytes();
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i <= data.len() - needle.len() {
        if &data[i..i + needle.len()] == needle {
            out.extend_from_slice(marker);
            i += needle.len();
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out.extend_from_slice(&data[i..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_capability_token;
    use std::os::unix::fs::PermissionsExt;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gshell-vault-{tag}-{}",
            generate_capability_token().expect("rand")
        ));
        ensure_user_scoped_dir(&dir).expect("ensure dir");
        dir
    }

    #[test]
    fn test_secret_string_redaction_and_scrub_bytes() {
        let secret = SecretString::new("gshell-test-value-alpha-991".to_string());
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(secret.expose(), "gshell-test-value-alpha-991");

        let body = b"echo=gshell-test-value-alpha-991;again=gshell-test-value-alpha-991!";
        let scrubbed = scrub_secret_bytes(body, "gshell-test-value-alpha-991");
        assert_eq!(
            String::from_utf8_lossy(&scrubbed),
            "echo=[REDACTED_VAULT_SECRET];again=[REDACTED_VAULT_SECRET]!"
        );
        assert_eq!(scrub_secret_bytes(b"clean", ""), b"clean");
        assert_eq!(scrub_secret_bytes(b"short", "much-longer-secret"), b"short");
    }

    #[test]
    fn test_keys_file_permissions_sync_and_active_providers() {
        let dir = temp_dir("keysfile");
        let keys_file = dir.join("keys.env");
        let vault = CredentialVault::new(VaultConfig {
            service: "gshell-test-svc".to_string(),
            keys_file: keys_file.clone(),
            allow_env_fallback: false,
            keychain_bin_override: Some(dir.join("missing-secret-tool")),
        });

        let src = vault
            .set_secret("ANTHROPIC_API_KEY", "gshell-test-anth-value-001", true)
            .expect("write keys file");
        assert_eq!(src, SecretSource::KeysFile);
        let mode = fs::metadata(&keys_file).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let got = vault
            .get_secret("ANTHROPIC_API_KEY")
            .expect("get")
            .expect("present");
        assert_eq!(got.0.expose(), "gshell-test-anth-value-001");
        assert_eq!(got.1, SecretSource::KeysFile);

        let policy = PolicyManifest::from_yaml_str(
            r#"
version: 1
network_policies:
  n:
    endpoints:
      - host: api.anthropic.com
        port: 443
credentials:
  anthropic:
    secret_key: ANTHROPIC_API_KEY
    upstream_url: https://api.anthropic.com
    inject_header: x-api-key
  openai:
    secret_key: OPENAI_API_KEY
    upstream_url: https://api.openai.com
    inject_header: Authorization
    inject_prefix: "Bearer "
"#,
        )
        .expect("parse policy");
        assert_eq!(vault.active_providers(&policy), vec!["anthropic"]);

        // Unsafe 0644 keys.env must fail loudly on fresh lookup.
        vault.reload();
        fs::set_permissions(&keys_file, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        assert!(vault.get_secret("ANTHROPIC_API_KEY").is_err());

        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_fake_secret_tool_receives_secret_on_stdin_not_argv() {
        let dir = temp_dir("secrettool");
        let store_file = dir.join("store.txt");
        let argv_file = dir.join("argv.txt");
        let fake = dir.join("fake-secret-tool");
        let script = format!(
            "#!/usr/bin/env bash\n\
set -euo pipefail\n\
printf '%s\\n' \"$*\" >> '{}'\n\
cmd=\"$1\"\n\
case \"$cmd\" in\n\
  store)\n\
    cat > '{}'\n\
    ;;\n\
  lookup)\n\
    [ -f '{}' ] && cat '{}'\n\
    ;;\n\
  clear)\n\
    rm -f '{}'\n\
    ;;\n\
  *)\n\
    exit 2\n\
    ;;\n\
esac\n",
            argv_file.display(),
            store_file.display(),
            store_file.display(),
            store_file.display(),
            store_file.display(),
        );
        fs::write(&fake, script).expect("write fake script");
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).expect("chmod fake");

        let vault = CredentialVault::new(VaultConfig {
            service: "gshell-unit-svc".to_string(),
            keys_file: dir.join("keys.env"),
            allow_env_fallback: false,
            keychain_bin_override: Some(fake),
        });
        let secret_val = "gshell-test-keychain-stdin-4242";
        let src = vault
            .set_secret("OPENAI_API_KEY", secret_val, false)
            .expect("store via fake secret-tool");
        assert_eq!(src, SecretSource::Keychain);

        let recorded_argv = fs::read_to_string(&argv_file).expect("read argv");
        assert!(
            !recorded_argv.contains(secret_val),
            "secret leaked into argv: {recorded_argv}"
        );

        vault.reload();
        let (loaded, loaded_src) = vault
            .get_secret("OPENAI_API_KEY")
            .expect("lookup")
            .expect("present");
        assert_eq!(loaded.expose(), secret_val);
        assert_eq!(loaded_src, SecretSource::Keychain);

        vault.delete_secret("OPENAI_API_KEY", false).expect("clear");
        assert!(vault.get_secret("OPENAI_API_KEY").expect("gone").is_none());

        fs::remove_dir_all(&dir).expect("cleanup");
    }
}
