//! Kernel peer credential verification and user-scoped filesystem security helpers.
//!
//! Enforces same-UID ownership on Unix domain sockets (`SO_PEERCRED` on Linux,
//! `getpeereid` on macOS), rejects symlinks and overly permissive directories or
//! secret files, and provides atomic `0600` credential writes.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

/// Verified kernel credentials for the remote peer of a Unix domain socket.
///
/// Populated directly by the OS kernel via `SO_PEERCRED` (Linux) or
/// `getpeereid` (macOS) rather than trusting client-supplied headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    /// Effective user ID of the connecting process.
    pub uid: u32,
    /// Effective group ID of the connecting process.
    pub gid: u32,
    /// Process ID of the connecting process when supplied by the kernel.
    pub pid: Option<u32>,
}

/// Returns the effective user ID of the current process.
///
/// Wraps `libc::geteuid` for consistent user-scoping comparisons across platforms.
#[allow(unsafe_code)] // Required for libc::geteuid().
pub fn current_euid() -> u32 {
    unsafe { libc::geteuid() as u32 }
}

/// Queries the OS kernel for the UID, GID, and optional PID of a UDS peer.
///
/// Uses `SO_PEERCRED` on Linux and `getpeereid` on macOS; fails loudly on other
/// platforms or socket errors.
#[allow(unsafe_code)] // Required for SO_PEERCRED / getpeereid syscalls on Unix sockets.
pub fn get_uds_peer_credentials(stream: &UnixStream) -> Result<PeerCredentials, String> {
    let fd = stream.as_raw_fd();

    #[cfg(target_os = "linux")]
    {
        let mut ucred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut ucred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(format!(
                "SO_PEERCRED failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(PeerCredentials {
            uid: ucred.uid,
            gid: ucred.gid,
            pid: Some(ucred.pid as u32),
        })
    }

    #[cfg(target_os = "macos")]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
        if rc != 0 {
            return Err(format!(
                "getpeereid failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(PeerCredentials {
            uid: uid as u32,
            gid: gid as u32,
            pid: None,
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = fd;
        Err("peer UID verification is unsupported on this operating system".to_string())
    }
}

/// Verifies that the remote peer of `stream` runs under the current effective UID.
///
/// Fails loudly when peer credentials cannot be fetched or when `cred.uid` does
/// not match [`current_euid`].
pub fn verify_uds_peer_same_user(stream: &UnixStream) -> Result<PeerCredentials, String> {
    let expected = current_euid();
    let creds = get_uds_peer_credentials(stream)?;
    if creds.uid != expected {
        return Err(format!(
            "UDS peer UID mismatch: expected uid={expected}, got uid={} pid={:?}",
            creds.uid, creds.pid
        ));
    }
    Ok(creds)
}

/// Creates `dir` if missing, rejects symlinks and foreign owners, and enforces `0700`.
///
/// Protects socket and credential directories from symlink hijacking and access
/// by other local users.
pub fn ensure_user_scoped_dir(dir: &Path) -> Result<(), String> {
    let expected_uid = current_euid();
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlinked user-scoped directory: {}",
                    dir.display()
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(format!(
                    "expected directory path, found non-directory: {}",
                    dir.display()
                ));
            }
            if meta.uid() != expected_uid {
                return Err(format!(
                    "directory {} owned by uid {}, expected uid {}",
                    dir.display(),
                    meta.uid(),
                    expected_uid
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)
                .map_err(|e| format!("failed to create directory {}: {e}", dir.display()))?;
            let meta = fs::symlink_metadata(dir)
                .map_err(|e| format!("failed to stat directory {}: {e}", dir.display()))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "created path {} is not a real directory",
                    dir.display()
                ));
            }
            if meta.uid() != expected_uid {
                return Err(format!(
                    "created directory {} owned by uid {}, expected uid {}",
                    dir.display(),
                    meta.uid(),
                    expected_uid
                ));
            }
        }
        Err(err) => {
            return Err(format!(
                "failed to inspect directory {}: {err}",
                dir.display()
            ));
        }
    }

    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("failed to chmod 0700 on {}: {e}", dir.display()))?;
    Ok(())
}

/// Validates that the parent directory of `sock_path` is a non-symlink `0700` dir owned by us.
///
/// Prevents connecting to sockets planted in world-writable or symlinked paths.
pub fn verify_user_scoped_socket_parent(sock_path: &Path) -> Result<(), String> {
    let parent = sock_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            format!(
                "socket path has no parent directory: {}",
                sock_path.display()
            )
        })?;
    let meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("failed to stat socket parent {}: {e}", parent.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing socket inside symlinked directory: {}",
            parent.display()
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(format!(
            "socket parent is not a directory: {}",
            parent.display()
        ));
    }
    let expected_uid = current_euid();
    if meta.uid() != expected_uid {
        return Err(format!(
            "socket parent {} owned by uid {}, expected uid {}",
            parent.display(),
            meta.uid(),
            expected_uid
        ));
    }
    let mode = meta.mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(format!(
            "socket parent {} has unsafe permissions {:o} (group/other bits must be 0)",
            parent.display(),
            mode
        ));
    }
    Ok(())
}

/// Atomically writes `secret` to `path` with mode `0600` inside a user-scoped directory.
///
/// Creates an exclusive sibling temp file (`create_new(true)`), writes the secret
/// followed by a newline, and renames it into place so partial or readable files
/// never appear on disk.
pub fn write_secret_file_0600(path: &Path, secret: &str) -> Result<(), String> {
    if secret.trim().is_empty() {
        return Err("refusing to write empty secret".to_string());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("secret path has no parent directory: {}", path.display()))?;
    ensure_user_scoped_dir(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid secret filename: {}", path.display()))?;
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
                "failed to create temp secret file {}: {e}",
                tmp_path.display()
            )
        })?;
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(secret.trim().as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temp secret file {}: {err}",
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

/// Reads a non-empty secret from `path` after validating ownership, mode, and symlink safety.
///
/// Fails loudly if `path` is a symlink, not a regular file, owned by another user,
/// accessible by group/others (`mode & 0o077 != 0`), or empty.
pub fn read_secret_file_0600(path: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat secret file {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlinked secret file: {}",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "secret path is not a regular file: {}",
            path.display()
        ));
    }
    let expected_uid = current_euid();
    if meta.uid() != expected_uid {
        return Err(format!(
            "secret file {} owned by uid {}, expected uid {}",
            path.display(),
            meta.uid(),
            expected_uid
        ));
    }
    let mode = meta.mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(format!(
            "secret file {} has unsafe permissions {:o} (expected 0600)",
            path.display(),
            mode
        ));
    }
    let content = fs::read_to_string(path)
        .map_err(|e| format!("failed to read secret file {}: {e}", path.display()))?;
    let trimmed = content.trim().to_string();
    if trimmed.is_empty() {
        return Err(format!("secret file {} is empty", path.display()));
    }
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_capability_token;
    use std::os::unix::fs::symlink;

    #[test]
    fn test_uds_peer_credentials_same_user() {
        let (a, b) = UnixStream::pair().expect("socketpair");
        let creds_a = verify_uds_peer_same_user(&a).expect("peer a same user");
        let creds_b = verify_uds_peer_same_user(&b).expect("peer b same user");
        assert_eq!(creds_a.uid, current_euid());
        assert_eq!(creds_b.uid, current_euid());
    }

    #[test]
    fn test_secret_file_roundtrip_and_security_checks() {
        let dir = std::env::temp_dir().join(format!(
            "gshell-peer-cred-test-{}",
            generate_capability_token().expect("rand")
        ));
        ensure_user_scoped_dir(&dir).expect("create secure dir");
        let sock_placeholder = dir.join("test.sock");
        verify_user_scoped_socket_parent(&sock_placeholder).expect("valid parent");

        let key_path = dir.join("control.key");
        let secret = generate_capability_token().expect("secret");
        write_secret_file_0600(&key_path, &secret).expect("write secret");
        assert_eq!(
            read_secret_file_0600(&key_path).expect("read secret"),
            secret
        );

        // Overly permissive 0644 secret file must fail loudly.
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        assert!(read_secret_file_0600(&key_path).is_err());

        // Symlinked secret file must fail loudly.
        let link_path = dir.join("link.key");
        symlink(&key_path, &link_path).expect("symlink");
        assert!(read_secret_file_0600(&link_path).is_err());

        // Symlinked directory must fail loudly.
        let link_dir = dir.join("link-dir");
        symlink(&dir, &link_dir).expect("symlink dir");
        assert!(ensure_user_scoped_dir(&link_dir).is_err());
        assert!(verify_user_scoped_socket_parent(&link_dir.join("test.sock")).is_err());

        // World/group-readable socket parent must fail loudly.
        let open_dir = dir.join("open");
        fs::create_dir_all(&open_dir).expect("mkdir open");
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        assert!(verify_user_scoped_socket_parent(&open_dir.join("test.sock")).is_err());

        fs::remove_dir_all(&dir).expect("cleanup");
    }
}
