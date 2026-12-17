//! Secure `0700`/`0600` filesystem helpers and runtime path conventions for the
//! AA edge TLS directory and hook backup files.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::edge::error::EdgeError;

/// Resolves the edge TLS directory under a module's `data_dir` (`<data_dir>/tls`).
pub fn edge_tls_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("tls")
}

/// Ensures `dir` exists with restrictive `0700` permissions on Unix platforms.
pub fn ensure_private_dir(dir: &Path) -> Result<(), EdgeError> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Atomically writes `bytes` to `path` via a sibling temp file with the given Unix mode.
fn write_atomic_with_mode(
    path: &Path,
    bytes: &[u8],
    #[cfg_attr(not(unix), allow(unused_variables))] mode: u32,
) -> Result<(), EdgeError> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("state"),
        Uuid::new_v4()
    ));

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }

    let mut file = opts.open(&tmp)?;
    if let Err(err) = file.write_all(bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    if let Err(err) = file.sync_all() {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

/// Atomically writes private bytes (`0600` on Unix) to `path`.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), EdgeError> {
    write_atomic_with_mode(path, bytes, 0o600)
}

/// Atomically writes public certificate/metadata bytes (`0644` on Unix) to `path`.
pub fn write_public_atomic(path: &Path, bytes: &[u8]) -> Result<(), EdgeError> {
    write_atomic_with_mode(path, bytes, 0o644)
}
