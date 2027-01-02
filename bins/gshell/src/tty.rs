//! Interactive Linux PTY console-socket listener, raw-mode guard, and I/O relay.
//!
//! Allocates no PTY locally on the host; instead accepts the master PTY descriptor
//! sent by `runsc --console-socket <path>` over `SCM_RIGHTS`, syncs terminal
//! window geometry (`TIOCSWINSZ`) and `SIGWINCH`, and drains trailing output after exit.

#[cfg(target_os = "linux")]
#[allow(unsafe_code)] // Direct Linux PTY/termios/poll/SCM_RIGHTS/sigaction/kill syscalls for interactive console relay.
mod linux_impl {
    use std::collections::VecDeque;
    use std::fs;
    use std::io;
    use std::mem;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::process::{Child, ExitStatus};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    use std::time::{Duration, Instant};

    const MAX_TO_PTY_QUEUE: usize = 65_536;
    const POLL_TIMEOUT_MS: libc::c_int = 50;
    const NON_TTY_POLL_MS: u64 = 25;
    const NON_TTY_SIGNAL_GRACE: Duration = Duration::from_secs(5);
    const POST_EXIT_DRAIN_MS: u64 = 500;
    const OUT_WRITE_MAX_RETRIES: usize = 100;

    static WINCH_PENDING: AtomicBool = AtomicBool::new(false);
    static TERM_SIGNAL: AtomicI32 = AtomicI32::new(0);

    /// Async-signal-safe handler marking a pending terminal resize (`SIGWINCH`).
    extern "C" fn handle_sigwinch(_sig: libc::c_int) {
        WINCH_PENDING.store(true, Ordering::SeqCst);
    }

    /// Async-signal-safe handler recording a pending termination signal for forwarding.
    extern "C" fn handle_term_signal(sig: libc::c_int) {
        TERM_SIGNAL.store(sig, Ordering::SeqCst);
    }

    /// Returns `true` when both standard input and output are connected to a TTY.
    pub fn is_interactive_tty() -> bool {
        unsafe { libc::isatty(libc::STDIN_FILENO) == 1 && libc::isatty(libc::STDOUT_FILENO) == 1 }
    }

    /// Queries terminal window dimensions `(cols, rows)` via `TIOCGWINSZ`.
    ///
    /// Returns `None` if `fd` is not a terminal or reports zero rows/columns.
    pub fn query_winsize(fd: RawFd) -> Option<(u16, u16)> {
        let mut ws: libc::winsize = unsafe { mem::zeroed() };
        let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) };
        if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
            Some((ws.ws_col, ws.ws_row))
        } else {
            None
        }
    }

    /// Updates terminal window dimensions `(cols, rows)` via `TIOCSWINSZ`.
    pub fn set_winsize(fd: RawFd, cols: u16, rows: u16) -> io::Result<()> {
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let rc = unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Sets `O_NONBLOCK` on an open file descriptor without disturbing other flags.
    fn set_nonblocking(fd: RawFd) -> io::Result<()> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Receives one `SCM_RIGHTS` file descriptor from a connected Unix domain socket.
    fn recv_scm_rights_fd(sock_fd: RawFd) -> Result<OwnedFd, String> {
        let mut data_buf = [0u8; 256];
        let mut iov = libc::iovec {
            iov_base: data_buf.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: data_buf.len(),
        };
        // 8-byte aligned storage for ancillary SCM_RIGHTS control header.
        let mut cmsg_buf = [0u64; 16];
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = mem::size_of_val(&cmsg_buf) as _;

        let n = loop {
            let rc = unsafe { libc::recvmsg(sock_fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!("recvmsg on console socket failed: {err}"));
            }
            break rc;
        };
        if n == 0 {
            return Err("console socket closed before sending PTY master fd".to_string());
        }

        let mut found_fd: Option<OwnedFd> = None;
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let min_len =
                        libc::CMSG_LEN(mem::size_of::<libc::c_int>() as libc::c_uint) as usize;
                    if ((*cmsg).cmsg_len as usize) >= min_len {
                        let data_ptr = libc::CMSG_DATA(cmsg);
                        let fd = ptr::read_unaligned(data_ptr.cast::<libc::c_int>());
                        if fd >= 0 {
                            if found_fd.is_none() {
                                found_fd = Some(OwnedFd::from_raw_fd(fd));
                            } else {
                                let _ = libc::close(fd);
                            }
                        }
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        found_fd.ok_or_else(|| {
            "console socket message did not contain an SCM_RIGHTS PTY master fd".to_string()
        })
    }

    /// Non-blocking `AF_UNIX` listener receiving `runsc`'s PTY master descriptor.
    pub struct ConsoleSocketListener {
        listener: UnixListener,
    }

    impl ConsoleSocketListener {
        /// Creates and binds a `0600` non-blocking console socket at `path`.
        pub fn bind(path: &Path) -> Result<Self, String> {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(format!(
                        "failed to remove stale console socket {}: {err}",
                        path.display()
                    ));
                }
            }
            let listener = UnixListener::bind(path)
                .map_err(|e| format!("failed to bind console socket {}: {e}", path.display()))?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("failed to chmod console socket {}: {e}", path.display()))?;
            listener.set_nonblocking(true).map_err(|e| {
                format!(
                    "failed to mark console socket {} non-blocking: {e}",
                    path.display()
                )
            })?;
            Ok(Self { listener })
        }

        /// Returns the underlying listener file descriptor for `poll(2)`.
        pub fn as_raw_fd(&self) -> RawFd {
            self.listener.as_raw_fd()
        }

        /// Accepts a pending console-socket client and reads the PTY master FD.
        ///
        /// Returns `Ok(None)` when no client connection is ready yet.
        pub fn try_accept_pty_master(&self) -> Result<Option<OwnedFd>, String> {
            let stream = loop {
                match self.listener.accept() {
                    Ok((s, _)) => break s,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(format!("console socket accept failed: {err}")),
                }
            };
            stream
                .set_nonblocking(false)
                .map_err(|e| format!("failed to switch console client to blocking: {e}"))?;
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .map_err(|e| format!("failed to set console client read timeout: {e}"))?;
            let fd = recv_scm_rights_fd(stream.as_raw_fd())?;
            Ok(Some(fd))
        }
    }

    /// RAII guard switching a host terminal into raw mode and restoring it on drop.
    struct RawTerminalGuard {
        fd: RawFd,
        original: libc::termios,
    }

    impl RawTerminalGuard {
        /// Saves current `termios` attributes on `fd` and enables raw mode.
        fn enter(fd: RawFd) -> Result<Self, String> {
            let mut original: libc::termios = unsafe { mem::zeroed() };
            if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
                return Err(format!(
                    "tcgetattr failed on host tty: {}",
                    io::Error::last_os_error()
                ));
            }
            let mut raw = original;
            unsafe {
                libc::cfmakeraw(&mut raw);
            }
            if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
                return Err(format!(
                    "tcsetattr(raw) failed on host tty: {}",
                    io::Error::last_os_error()
                ));
            }
            Ok(Self { fd, original })
        }
    }

    impl Drop for RawTerminalGuard {
        /// Always restores the saved host terminal attributes.
        fn drop(&mut self) {
            unsafe {
                let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
            }
        }
    }

    /// RAII guard installing non-restarting `SIGWINCH`, `SIGTERM`, and `SIGHUP` handlers.
    struct PtySignalGuard {
        prev_winch: libc::sigaction,
        prev_term: libc::sigaction,
        prev_hup: libc::sigaction,
    }

    impl PtySignalGuard {
        /// Installs handlers with `sa_flags = 0` so `poll(2)` wakes promptly on resize.
        fn install() -> Result<Self, String> {
            WINCH_PENDING.store(false, Ordering::SeqCst);
            TERM_SIGNAL.store(0, Ordering::SeqCst);

            let install_one =
                |sig: libc::c_int, handler: usize| -> Result<libc::sigaction, String> {
                    let mut sa: libc::sigaction = unsafe { mem::zeroed() };
                    sa.sa_sigaction = handler;
                    sa.sa_flags = 0;
                    unsafe {
                        libc::sigemptyset(&mut sa.sa_mask);
                    }
                    let mut prev: libc::sigaction = unsafe { mem::zeroed() };
                    if unsafe { libc::sigaction(sig, &sa, &mut prev) } != 0 {
                        return Err(format!(
                            "sigaction({sig}) failed: {}",
                            io::Error::last_os_error()
                        ));
                    }
                    Ok(prev)
                };

            let prev_winch = install_one(libc::SIGWINCH, handle_sigwinch as *const () as usize)?;
            let prev_term =
                match install_one(libc::SIGTERM, handle_term_signal as *const () as usize) {
                    Ok(p) => p,
                    Err(err) => {
                        unsafe {
                            let _ = libc::sigaction(libc::SIGWINCH, &prev_winch, ptr::null_mut());
                        }
                        return Err(err);
                    }
                };
            let prev_hup = match install_one(libc::SIGHUP, handle_term_signal as *const () as usize)
            {
                Ok(p) => p,
                Err(err) => {
                    unsafe {
                        let _ = libc::sigaction(libc::SIGTERM, &prev_term, ptr::null_mut());
                        let _ = libc::sigaction(libc::SIGWINCH, &prev_winch, ptr::null_mut());
                    }
                    return Err(err);
                }
            };

            Ok(Self {
                prev_winch,
                prev_term,
                prev_hup,
            })
        }
    }

    impl Drop for PtySignalGuard {
        /// Restores the caller's original signal actions.
        fn drop(&mut self) {
            unsafe {
                let _ = libc::sigaction(libc::SIGHUP, &self.prev_hup, ptr::null_mut());
                let _ = libc::sigaction(libc::SIGTERM, &self.prev_term, ptr::null_mut());
                let _ = libc::sigaction(libc::SIGWINCH, &self.prev_winch, ptr::null_mut());
            }
        }
    }

    /// RAII guard installing non-restarting `SIGTERM`, `SIGINT`, and `SIGHUP` handlers.
    struct NonTtySignalGuard {
        prev_term: libc::sigaction,
        prev_int: libc::sigaction,
        prev_hup: libc::sigaction,
    }

    impl NonTtySignalGuard {
        /// Installs handlers so non-TTY `gshell run` forwards shutdown signals to `runsc`.
        fn install() -> Result<Self, String> {
            TERM_SIGNAL.store(0, Ordering::SeqCst);

            let install_one = |sig: libc::c_int| -> Result<libc::sigaction, String> {
                let mut sa: libc::sigaction = unsafe { mem::zeroed() };
                sa.sa_sigaction = handle_term_signal as *const () as usize;
                sa.sa_flags = 0;
                unsafe {
                    libc::sigemptyset(&mut sa.sa_mask);
                }
                let mut prev: libc::sigaction = unsafe { mem::zeroed() };
                if unsafe { libc::sigaction(sig, &sa, &mut prev) } != 0 {
                    return Err(format!(
                        "sigaction({sig}) failed: {}",
                        io::Error::last_os_error()
                    ));
                }
                Ok(prev)
            };

            let prev_term = install_one(libc::SIGTERM)?;
            let prev_int = match install_one(libc::SIGINT) {
                Ok(p) => p,
                Err(err) => {
                    unsafe {
                        let _ = libc::sigaction(libc::SIGTERM, &prev_term, ptr::null_mut());
                    }
                    return Err(err);
                }
            };
            let prev_hup = match install_one(libc::SIGHUP) {
                Ok(p) => p,
                Err(err) => {
                    unsafe {
                        let _ = libc::sigaction(libc::SIGINT, &prev_int, ptr::null_mut());
                        let _ = libc::sigaction(libc::SIGTERM, &prev_term, ptr::null_mut());
                    }
                    return Err(err);
                }
            };

            Ok(Self {
                prev_term,
                prev_int,
                prev_hup,
            })
        }
    }

    impl Drop for NonTtySignalGuard {
        /// Restores the caller's original signal actions.
        fn drop(&mut self) {
            unsafe {
                let _ = libc::sigaction(libc::SIGHUP, &self.prev_hup, ptr::null_mut());
                let _ = libc::sigaction(libc::SIGINT, &self.prev_int, ptr::null_mut());
                let _ = libc::sigaction(libc::SIGTERM, &self.prev_term, ptr::null_mut());
            }
        }
    }

    /// Waits for `child` while forwarding pending termination signals from `term_signal`
    /// or external `stop_requested` triggers.
    ///
    /// Escalates to `child.kill()` if `grace` elapses after the first forwarded signal.
    fn wait_child_forwarding_signals_inner(
        child: &mut Child,
        term_signal: &AtomicI32,
        stop_requested: Option<&AtomicBool>,
        grace: Duration,
    ) -> Result<ExitStatus, String> {
        let mut kill_deadline: Option<Instant> = None;
        let mut stop_sent = false;
        loop {
            let pending_sig = term_signal.swap(0, Ordering::SeqCst);
            if pending_sig > 0 {
                unsafe {
                    let _ = libc::kill(child.id() as libc::pid_t, pending_sig);
                }
                if kill_deadline.is_none() {
                    kill_deadline = Some(Instant::now() + grace);
                }
            } else if !stop_sent && stop_requested.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                stop_sent = true;
                unsafe {
                    let _ = libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
                }
                if kill_deadline.is_none() {
                    kill_deadline = Some(Instant::now() + grace);
                }
            }
            if let Some(status) = child
                .try_wait()
                .map_err(|e| format!("failed polling runsc sandbox: {e}"))?
            {
                return Ok(status);
            }
            if let Some(deadline) = kill_deadline
                && Instant::now() >= deadline
            {
                let _ = child.kill();
                return child
                    .wait()
                    .map_err(|e| format!("failed waiting for runsc sandbox: {e}"));
            }
            std::thread::sleep(Duration::from_millis(NON_TTY_POLL_MS));
        }
    }

    /// Waits for a non-TTY `runsc` child while forwarding signals and honoring `stop_requested`.
    pub fn wait_child_forwarding_signals_with_stop(
        child: &mut Child,
        stop_requested: Option<&AtomicBool>,
    ) -> Result<ExitStatus, String> {
        let _guard = NonTtySignalGuard::install()?;
        wait_child_forwarding_signals_inner(
            child,
            &TERM_SIGNAL,
            stop_requested,
            NON_TTY_SIGNAL_GRACE,
        )
    }

    /// Writes all bytes in `buf` to `out_fd`, retrying `EINTR` and `EAGAIN` via `poll`.
    fn write_all_fd(out_fd: RawFd, buf: &[u8]) -> Result<(), String> {
        let mut written = 0usize;
        let mut retries = 0usize;
        while written < buf.len() {
            let rc = unsafe {
                libc::write(
                    out_fd,
                    buf[written..].as_ptr().cast::<libc::c_void>(),
                    buf.len() - written,
                )
            };
            if rc > 0 {
                written += rc as usize;
                retries = 0;
                continue;
            }
            if rc == 0 {
                return Err("short write (0 bytes) to host stdout".to_string());
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) => {
                    retries += 1;
                    if retries > OUT_WRITE_MAX_RETRIES {
                        return Err(
                            "timed out waiting for host stdout to accept output".to_string()
                        );
                    }
                    let mut pfd = libc::pollfd {
                        fd: out_fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let _ = unsafe { libc::poll(&mut pfd, 1, POLL_TIMEOUT_MS) };
                }
                _ => return Err(format!("failed writing PTY output to host stdout: {err}")),
            }
        }
        Ok(())
    }

    /// Relays bytes bidirectionally between `(in_fd, out_fd)` and non-blocking `pty_fd`.
    ///
    /// Propagates `SIGWINCH` geometry updates and termination signals to `child`, and
    /// continues draining `pty_fd` briefly after `child` exits so trailing lines survive.
    fn relay_pty_io(
        in_fd: RawFd,
        out_fd: RawFd,
        pty_fd: RawFd,
        child: &mut Child,
        stop_requested: Option<&AtomicBool>,
    ) -> Result<Option<ExitStatus>, String> {
        let mut to_pty: VecDeque<u8> = VecDeque::new();
        let mut stdin_eof = false;
        let mut child_status: Option<ExitStatus> = None;
        let mut exit_deadline: Option<Instant> = None;
        let mut stop_sent = false;
        let mut stop_kill_deadline: Option<Instant> = None;
        let mut in_buf = [0u8; 4096];
        let mut pty_buf = [0u8; 16_384];

        loop {
            if WINCH_PENDING.swap(false, Ordering::SeqCst) {
                if let Some((cols, rows)) = query_winsize(in_fd) {
                    let _ = set_winsize(pty_fd, cols, rows);
                }
                unsafe {
                    let _ = libc::kill(child.id() as libc::pid_t, libc::SIGWINCH);
                }
            }

            let pending_sig = TERM_SIGNAL.swap(0, Ordering::SeqCst);
            if pending_sig > 0 {
                unsafe {
                    let _ = libc::kill(child.id() as libc::pid_t, pending_sig);
                }
            } else if !stop_sent && stop_requested.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                stop_sent = true;
                stop_kill_deadline = Some(Instant::now() + NON_TTY_SIGNAL_GRACE);
                unsafe {
                    let _ = libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
                }
            }
            if child_status.is_none() && stop_kill_deadline.is_some_and(|d| Instant::now() >= d) {
                let _ = child.kill();
            }

            if child_status.is_none()
                && let Some(status) = child
                    .try_wait()
                    .map_err(|e| format!("failed polling sandbox child status: {e}"))?
            {
                child_status = Some(status);
                exit_deadline = Some(Instant::now() + Duration::from_millis(POST_EXIT_DRAIN_MS));
            }

            if let Some(deadline) = exit_deadline
                && Instant::now() >= deadline
            {
                break;
            }

            let poll_in_fd =
                if !stdin_eof && child_status.is_none() && to_pty.len() < MAX_TO_PTY_QUEUE {
                    in_fd
                } else {
                    -1
                };
            let pty_events = libc::POLLIN | if !to_pty.is_empty() { libc::POLLOUT } else { 0 };
            let mut fds = [
                libc::pollfd {
                    fd: poll_in_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: pty_fd,
                    events: pty_events,
                    revents: 0,
                },
            ];

            let rc =
                unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, POLL_TIMEOUT_MS) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!("poll failed during PTY relay: {err}"));
            }

            if fds[0].revents & libc::POLLIN != 0 {
                let max_read = in_buf
                    .len()
                    .min(MAX_TO_PTY_QUEUE.saturating_sub(to_pty.len()));
                if max_read > 0 {
                    let n = unsafe {
                        libc::read(in_fd, in_buf.as_mut_ptr().cast::<libc::c_void>(), max_read)
                    };
                    if n > 0 {
                        to_pty.extend(&in_buf[..n as usize]);
                    } else if n == 0 {
                        stdin_eof = true;
                    } else {
                        let err = io::Error::last_os_error();
                        match err.raw_os_error() {
                            Some(libc::EINTR) | Some(libc::EAGAIN) => {}
                            _ => stdin_eof = true,
                        }
                    }
                }
            } else if fds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                stdin_eof = true;
            }

            if !to_pty.is_empty() && (fds[1].revents & libc::POLLOUT != 0) {
                let (front, _) = to_pty.as_slices();
                if !front.is_empty() {
                    let n = unsafe {
                        libc::write(pty_fd, front.as_ptr().cast::<libc::c_void>(), front.len())
                    };
                    if n > 0 {
                        to_pty.drain(..n as usize);
                    } else if n < 0 {
                        let err = io::Error::last_os_error();
                        match err.raw_os_error() {
                            Some(libc::EINTR) | Some(libc::EAGAIN) => {}
                            Some(libc::EIO) => break,
                            _ => return Err(format!("failed writing to PTY master: {err}")),
                        }
                    }
                }
            }

            if fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let mut saw_hangup = false;
                loop {
                    let n = unsafe {
                        libc::read(
                            pty_fd,
                            pty_buf.as_mut_ptr().cast::<libc::c_void>(),
                            pty_buf.len(),
                        )
                    };
                    if n > 0 {
                        write_all_fd(out_fd, &pty_buf[..n as usize])?;
                        continue;
                    }
                    if n == 0 {
                        saw_hangup = true;
                        break;
                    }
                    let err = io::Error::last_os_error();
                    match err.raw_os_error() {
                        Some(libc::EINTR) => continue,
                        Some(libc::EAGAIN) => break,
                        Some(libc::EIO) => {
                            saw_hangup = true;
                            break;
                        }
                        _ => return Err(format!("failed reading from PTY master: {err}")),
                    }
                }
                if saw_hangup {
                    break;
                }
            }
        }

        Ok(child_status)
    }

    /// Waits for `runsc` to deliver the PTY master FD, enters raw mode, and relays I/O.
    ///
    /// Returns immediately without modifying host `termios` if `child` exits before
    /// connecting to the console socket.
    /// Runs an interactive PTY session and terminates `child` if `stop_requested` becomes `true`.
    pub fn run_pty_session_with_stop(
        listener: &ConsoleSocketListener,
        child: &mut Child,
        stop_requested: Option<&AtomicBool>,
    ) -> Result<ExitStatus, String> {
        let mut stop_sent = false;
        let pty_master = loop {
            if let Some(fd) = listener.try_accept_pty_master()? {
                break fd;
            }
            if !stop_sent && stop_requested.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                stop_sent = true;
                unsafe {
                    let _ = libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
                }
            }
            if let Some(status) = child
                .try_wait()
                .map_err(|e| format!("failed polling sandbox process before PTY attach: {e}"))?
            {
                return Ok(status);
            }
            let mut pfd = libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, POLL_TIMEOUT_MS) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!("poll on console socket failed: {err}"));
            }
        };

        if let Some((cols, rows)) = query_winsize(libc::STDIN_FILENO) {
            let _ = set_winsize(pty_master.as_raw_fd(), cols, rows);
        }
        set_nonblocking(pty_master.as_raw_fd())
            .map_err(|e| format!("failed setting PTY master non-blocking: {e}"))?;

        let raw_guard = RawTerminalGuard::enter(libc::STDIN_FILENO)?;
        let sig_guard = PtySignalGuard::install()?;
        let relay_res = relay_pty_io(
            libc::STDIN_FILENO,
            libc::STDOUT_FILENO,
            pty_master.as_raw_fd(),
            child,
            stop_requested,
        );
        drop(sig_guard);
        drop(raw_guard);
        drop(pty_master);

        let child_status = relay_res?;
        match child_status {
            Some(status) => Ok(status),
            None => child
                .wait()
                .map_err(|e| format!("failed waiting for runsc sandbox: {e}")),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::Read;
        use std::os::unix::net::UnixStream;
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        use std::thread;

        /// Allocates a real Linux PTY master/slave pair via `openpty(3)`.
        fn open_test_pty() -> (OwnedFd, OwnedFd) {
            let mut master: libc::c_int = -1;
            let mut slave: libc::c_int = -1;
            let rc = unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            assert_eq!(rc, 0, "openpty failed: {}", io::Error::last_os_error());
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) }
        }

        /// Sends `fd` over `sock_fd` via `SCM_RIGHTS`.
        fn send_scm_rights_fd(sock_fd: RawFd, fd: RawFd, payload: &[u8]) {
            let mut iov = libc::iovec {
                iov_base: payload.as_ptr() as *mut libc::c_void,
                iov_len: payload.len(),
            };
            let mut cmsg_buf = [0u64; 16];
            let space =
                unsafe { libc::CMSG_SPACE(mem::size_of::<libc::c_int>() as libc::c_uint) } as usize;
            let mut msg: libc::msghdr = unsafe { mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
            msg.msg_controllen = space as _;
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len =
                    libc::CMSG_LEN(mem::size_of::<libc::c_int>() as libc::c_uint) as _;
                ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>(), fd);
                let rc = libc::sendmsg(sock_fd, &msg, 0);
                assert!(rc > 0, "sendmsg failed: {}", io::Error::last_os_error());
            }
        }

        #[test]
        fn test_console_socket_scm_rights_and_winsize() {
            let dir = std::env::temp_dir().join(format!("gshell-tty-scm-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("mkdir");
            let sock_path = dir.join("console.sock");

            let listener = ConsoleSocketListener::bind(&sock_path).expect("bind listener");
            let (master, slave) = open_test_pty();
            let master_raw = master.as_raw_fd();

            let sock_clone = sock_path.clone();
            let sender = thread::spawn(move || {
                let client = UnixStream::connect(&sock_clone).expect("connect console sock");
                send_scm_rights_fd(client.as_raw_fd(), master_raw, b"/dev/pts/test");
            });

            let mut received = None;
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if let Some(fd) = listener.try_accept_pty_master().expect("accept") {
                    received = Some(fd);
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            sender.join().expect("join sender");
            drop(master);

            let recv_master = received.expect("expected PTY master fd");
            set_winsize(recv_master.as_raw_fd(), 132, 43).expect("set_winsize");
            assert_eq!(query_winsize(slave.as_raw_fd()), Some((132, 43)));

            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn test_relay_pty_io_roundtrip_and_post_exit_drain() {
            let (master, slave) = open_test_pty();
            set_nonblocking(master.as_raw_fd()).expect("nonblock master");

            let mut in_fds = [0 as libc::c_int; 2];
            let mut out_fds = [0 as libc::c_int; 2];
            assert_eq!(unsafe { libc::pipe(in_fds.as_mut_ptr()) }, 0);
            assert_eq!(unsafe { libc::pipe(out_fds.as_mut_ptr()) }, 0);
            let (in_rd, in_wr) = unsafe {
                (
                    OwnedFd::from_raw_fd(in_fds[0]),
                    OwnedFd::from_raw_fd(in_fds[1]),
                )
            };
            let (out_rd, out_wr) = unsafe {
                (
                    OwnedFd::from_raw_fd(out_fds[0]),
                    OwnedFd::from_raw_fd(out_fds[1]),
                )
            };
            set_nonblocking(in_rd.as_raw_fd()).expect("nonblock in_rd");

            let slave_stdin = unsafe { Stdio::from_raw_fd(libc::dup(slave.as_raw_fd())) };
            let slave_stdout = unsafe { Stdio::from_raw_fd(libc::dup(slave.as_raw_fd())) };
            let slave_stderr = unsafe { Stdio::from_raw_fd(libc::dup(slave.as_raw_fd())) };

            let mut cmd = Command::new("/bin/sh");
            cmd.arg("-c")
                .arg("IFS= read -r line; printf 'echo:%s\\n' \"$line\"; printf 'final-session-line\\n'")
                .stdin(slave_stdin)
                .stdout(slave_stdout)
                .stderr(slave_stderr);
            unsafe {
                cmd.pre_exec(|| {
                    let _ = libc::setsid();
                    Ok(())
                });
            }
            let mut child = cmd.spawn().expect("spawn pty child");
            drop(slave);

            let writer = thread::spawn(move || {
                let mut f = unsafe { fs::File::from_raw_fd(in_wr.as_raw_fd()) };
                mem::forget(in_wr);
                use std::io::Write;
                f.write_all(b"ping\n").expect("write ping");
                f.flush().expect("flush ping");
            });

            let status = relay_pty_io(
                in_rd.as_raw_fd(),
                out_wr.as_raw_fd(),
                master.as_raw_fd(),
                &mut child,
                None,
            )
            .expect("relay_pty_io")
            .unwrap_or_else(|| child.wait().expect("wait"));
            writer.join().expect("join writer");
            drop(out_wr);
            drop(master);

            assert!(status.success(), "pty child failed: {status}");
            let mut reader = unsafe { fs::File::from_raw_fd(out_rd.as_raw_fd()) };
            mem::forget(out_rd);
            let mut output = String::new();
            reader.read_to_string(&mut output).expect("read output");
            assert!(
                output.contains("echo:ping"),
                "missing echoed input in PTY output: {output:?}"
            );
            assert!(
                output.contains("final-session-line"),
                "missing post-exit line in PTY output: {output:?}"
            );
        }

        #[test]
        fn test_wait_child_forwarding_signals_forwards_term() {
            let mut child = Command::new("/bin/sh")
                .arg("-c")
                .arg("trap 'exit 42' TERM; while :; do sleep 0.05; done")
                .spawn()
                .expect("spawn signal child");
            let sig = AtomicI32::new(libc::SIGTERM);
            // Allow the shell trap to install before forwarding SIGTERM.
            thread::sleep(Duration::from_millis(100));
            let status =
                wait_child_forwarding_signals_inner(&mut child, &sig, None, Duration::from_secs(3))
                    .expect("wait forwarding signals");
            assert_eq!(status.code(), Some(42), "unexpected exit status: {status}");
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::{
    ConsoleSocketListener, is_interactive_tty, query_winsize, run_pty_session_with_stop,
    wait_child_forwarding_signals_with_stop,
};

#[cfg(not(target_os = "linux"))]
/// Always returns `false` on non-Linux hosts where `sentrydarwin` owns the terminal.
pub fn is_interactive_tty() -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
/// Waits for `child` while polling `stop_requested` on non-Linux hosts.
pub fn wait_child_forwarding_signals_with_stop(
    child: &mut std::process::Child,
    stop_requested: Option<&std::sync::atomic::AtomicBool>,
) -> Result<std::process::ExitStatus, String> {
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    loop {
        if stop_requested.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            let _ = child.kill();
        }
        if let Some(status) = child
            .try_wait()
            .map_err(|e| format!("failed polling sandbox: {e}"))?
        {
            return Ok(status);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}
