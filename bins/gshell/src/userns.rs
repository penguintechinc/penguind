//! Native Linux rootless user-namespace setup and AppArmor diagnostics.
//!
//! Enters an unprivileged user namespace (`CLONE_NEWUSER` with `setgroups=deny`
//! and `0:<uid>:1` / `0:<gid>:1` maps) without spawning external `unshare`, and
//! emits targeted Ubuntu 24.04 AppArmor remediation when blocked.

use std::path::Path;

/// Returns `true` when Linux AppArmor restricts unprivileged user namespaces.
///
/// Checks `/proc/sys/kernel/apparmor_restrict_unprivileged_userns`; always returns
/// `false` on non-Linux hosts or when the sysctl file is unreadable.
pub fn apparmor_restricts_userns() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .map(|s| s.trim() == "1")
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Formats copy-pasteable Ubuntu 24.04 AppArmor remediation commands for `install_dir`.
///
/// Recommends the scoped `scripts/install-apparmor-ubuntu.sh` profile first,
/// followed by the temporary global sysctl fallback for local development.
pub fn apparmor_remediation_hint(install_dir: &Path) -> String {
    let dir_str = install_dir.display();
    format!(
        "Ubuntu AppArmor restricts unprivileged user namespaces (kernel.apparmor_restrict_unprivileged_userns=1).\n\
         Recommended targeted fix:\n\
           sudo scripts/install-apparmor-ubuntu.sh --install-dir {dir_str}\n\
         Quick dev fallback (disables restriction globally):\n\
           sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0"
    )
}

/// Writes `<inside> <outside> 1\n` into a stack buffer with zero heap allocation.
///
/// Used inside async-signal-safe `pre_exec` hooks for `/proc/self/{uid,gid}_map`.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn format_id_map_line(inside: u32, outside: u32, buf: &mut [u8; 64]) -> usize {
    fn push_u32(val: u32, out: &mut [u8], pos: &mut usize) {
        let mut tmp = [0u8; 10];
        let mut n = val;
        let mut len = 0usize;
        if n == 0 {
            tmp[0] = b'0';
            len = 1;
        } else {
            while n > 0 {
                tmp[len] = b'0' + (n % 10) as u8;
                n /= 10;
                len += 1;
            }
        }
        while len > 0 {
            len -= 1;
            out[*pos] = tmp[len];
            *pos += 1;
        }
    }

    let mut pos = 0usize;
    push_u32(inside, buf, &mut pos);
    buf[pos] = b' ';
    pos += 1;
    push_u32(outside, buf, &mut pos);
    buf[pos] = b' ';
    pos += 1;
    buf[pos] = b'1';
    pos += 1;
    buf[pos] = b'\n';
    pos += 1;
    pos
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)] // Direct Linux syscalls (unshare/open/write/close/fork/waitpid/geteuid/getegid) for async-signal-safe rootless userns setup.
mod linux_impl {
    use super::*;
    use std::env;
    use std::path::PathBuf;

    /// Writes all bytes of `data` to `fd`, retrying on `EINTR`.
    unsafe fn write_all_fd(fd: libc::c_int, data: &[u8]) -> std::io::Result<()> {
        let mut written = 0usize;
        while written < data.len() {
            let rc = unsafe {
                libc::write(
                    fd,
                    data[written..].as_ptr().cast::<libc::c_void>(),
                    data.len() - written,
                )
            };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "short write to procfs id map",
                ));
            }
            written += rc as usize;
        }
        Ok(())
    }

    /// Writes `data` to a NUL-terminated procfs path, optionally ignoring `ENOENT`.
    unsafe fn write_proc_file(
        path_nul: &[u8],
        data: &[u8],
        ignore_enoent: bool,
    ) -> std::io::Result<()> {
        let fd = unsafe {
            libc::open(
                path_nul.as_ptr().cast::<libc::c_char>(),
                libc::O_WRONLY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if ignore_enoent && err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(err);
        }
        let res = unsafe { write_all_fd(fd, data) };
        let _ = unsafe { libc::close(fd) };
        res
    }

    /// Enters an unprivileged user namespace and maps `uid`/`gid` to root inside it.
    ///
    /// Strictly async-signal-safe (stack buffers only, no heap allocation, locks,
    /// or logging) so it is safe to call from `CommandExt::pre_exec`.
    ///
    /// # Safety
    /// Must only invoke async-signal-safe syscalls when called between `fork`
    /// and `exec`.
    pub unsafe fn enter_rootless_userns_pre_exec(
        uid: libc::uid_t,
        gid: libc::gid_t,
    ) -> std::io::Result<()> {
        if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        unsafe { write_proc_file(b"/proc/self/setgroups\0", b"deny", true)? };

        let mut uid_buf = [0u8; 64];
        let uid_len = format_id_map_line(0, uid, &mut uid_buf);
        unsafe { write_proc_file(b"/proc/self/uid_map\0", &uid_buf[..uid_len], false)? };

        let mut gid_buf = [0u8; 64];
        let gid_len = format_id_map_line(0, gid, &mut gid_buf);
        unsafe { write_proc_file(b"/proc/self/gid_map\0", &gid_buf[..gid_len], false)? };
        Ok(())
    }

    /// Determines the likely binary install dir for AppArmor remediation output.
    fn current_install_dir() -> PathBuf {
        if let Ok(exe) = env::current_exe()
            && let Some(parent) = exe.parent()
        {
            return parent.to_path_buf();
        }
        if let Some(home) = env::var_os("HOME") {
            return PathBuf::from(home).join(".local/bin");
        }
        PathBuf::from("/usr/local/bin")
    }

    /// Probes whether unprivileged rootless user namespaces work for this process.
    ///
    /// Forks a short-lived child to call [`enter_rootless_userns_pre_exec`] so
    /// the caller's namespaces remain untouched, and appends Ubuntu AppArmor
    /// remediation instructions when restricted.
    pub fn probe_rootless_userns() -> Result<(), String> {
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        if uid == 0 {
            return Ok(());
        }

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("failed to fork userns probe: {err}"));
        }
        if pid == 0 {
            let code = match unsafe { enter_rootless_userns_pre_exec(uid, gid) } {
                Ok(()) => 0,
                Err(err) => {
                    let raw = err.raw_os_error().unwrap_or(1);
                    if (1..=125).contains(&raw) { raw } else { 1 }
                }
            };
            unsafe { libc::_exit(code) };
        }

        let mut status: libc::c_int = 0;
        loop {
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            if waited < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!("waitpid failed for userns probe: {err}"));
            }
            break;
        }

        if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
            return Ok(());
        }
        let code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            1
        };
        let os_err = std::io::Error::from_raw_os_error(code);
        let base_msg = format!("rootless user namespace setup failed ({os_err})");
        if apparmor_restricts_userns() {
            Err(format!(
                "{base_msg}\n{}",
                apparmor_remediation_hint(&current_install_dir())
            ))
        } else {
            Err(base_msg)
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::{enter_rootless_userns_pre_exec, probe_rootless_userns};

/// Non-Linux stub returning `Ok(())` because Linux user namespaces do not apply.
#[cfg(not(target_os = "linux"))]
pub fn probe_rootless_userns() -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_id_map_line_and_remediation_hint() {
        let mut buf = [0u8; 64];
        let n1 = format_id_map_line(0, 1000, &mut buf);
        assert_eq!(&buf[..n1], b"0 1000 1\n");

        let n2 = format_id_map_line(0, 0, &mut buf);
        assert_eq!(&buf[..n2], b"0 0 1\n");

        let hint = apparmor_remediation_hint(Path::new("/tmp/gshell-try/bin"));
        assert!(hint.contains("/tmp/gshell-try/bin"));
        assert!(hint.contains("install-apparmor-ubuntu.sh"));
        assert!(hint.contains("kernel.apparmor_restrict_unprivileged_userns=0"));
    }
}
