//! Tamper-protection verifier for stopping or disabling modules.
//!
//! Stopping, disabling, or unloading a running module requires either local
//! root/admin (`uid == 0` via `SO_PEERCRED`) or a hub-provisioned stop
//! password stored salted-and-hashed in `<state_dir>/stop_auth.json` (mode `0600`).

use std::io::Write as _;
use std::path::{Path, PathBuf};

use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const STOP_AUTH_FILE: &str = "stop_auth.json";
const HASH_ROUNDS: usize = 10_000;

/// Stored salted password digest for hub-provisioned stop authorization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StopAuthStore {
    salt_hex: String,
    hash_hex: String,
}

impl StopAuthStore {
    /// Writes a new salted password hash to `<state_dir>/stop_auth.json` (mode `0600`).
    pub fn set_password(state_dir: &Path, password: &str) -> Result<(), String> {
        if password.is_empty() {
            return Err("stop password must not be empty".to_string());
        }
        std::fs::create_dir_all(state_dir).map_err(|e| format!("create state dir: {e}"))?;
        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        let digest = derive_hash(&salt, password.as_bytes());
        let record = StopAuthStore {
            salt_hex: encode_hex(&salt),
            hash_hex: encode_hex(&digest),
        };
        let data = serde_json::to_vec_pretty(&record).map_err(|e| e.to_string())?;
        let path = stop_auth_path(state_dir);
        let tmp = state_dir.join(format!(".stop_auth.{}.tmp", std::process::id()));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| format!("open temp file: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        if let Err(e) = file.write_all(&data) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("write temp file: {e}"));
        }
        drop(file);
        std::fs::rename(&tmp, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("rename {path:?}: {e}")
        })
    }

    /// Verifies `password` against `<state_dir>/stop_auth.json` in constant time.
    ///
    /// Fails closed (`false`) when the file is absent, malformed, or `password` is empty.
    pub fn verify_dir(state_dir: &Path, password: &str) -> bool {
        if password.is_empty() {
            return false;
        }
        let Ok(bytes) = std::fs::read(stop_auth_path(state_dir)) else {
            return false;
        };
        let Ok(record) = serde_json::from_slice::<StopAuthStore>(&bytes) else {
            return false;
        };
        let (Some(salt), Some(expected)) =
            (decode_hex(&record.salt_hex), decode_hex(&record.hash_hex))
        else {
            return false;
        };
        let actual = derive_hash(&salt, password.as_bytes());
        ct_eq(&actual, &expected)
    }
}

fn stop_auth_path(state_dir: &Path) -> PathBuf {
    state_dir.join(STOP_AUTH_FILE)
}

fn derive_hash(salt: &[u8], password: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(password);
    let mut digest: [u8; 32] = hasher.finalize().into();
    for _ in 1..HASH_ROUNDS {
        let mut h = Sha256::new();
        h.update(salt);
        h.update(digest);
        digest = h.finalize().into();
    }
    digest
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).ok()?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn verify_fails_closed_when_unconfigured_or_corrupt() {
        let dir = TempDir::new().unwrap();
        assert!(!StopAuthStore::verify_dir(dir.path(), "secret"));
        std::fs::write(stop_auth_path(dir.path()), b"{not json").unwrap();
        assert!(!StopAuthStore::verify_dir(dir.path(), "secret"));
    }

    #[test]
    fn set_and_verify_round_trips_and_rejects_wrong_password() {
        let dir = TempDir::new().unwrap();
        StopAuthStore::set_password(dir.path(), "hub-stop-pass").unwrap();
        assert!(StopAuthStore::verify_dir(dir.path(), "hub-stop-pass"));
        assert!(!StopAuthStore::verify_dir(dir.path(), "wrong-pass"));
        assert!(!StopAuthStore::verify_dir(dir.path(), ""));
    }
}
