//! Runs the built `pdcli` binary the way a Claude Code hook shim does:
//! `penguin waddleai hook <event>` with the event JSON on stdin.

use std::io::Write as _;
use std::process::{Command, Stdio};

const PRE_TOOL_USE: &str = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"session_id":"s1"}"#;
const POST_TOOL_USE: &str = r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"tool_response":{"stdout":"x"},"session_id":"s1"}"#;

/// Runs `pdcli --socket <dead path> waddleai hook <event>` with `stdin`.
fn run_hook(event: &str, stdin: &str) -> (i32, String) {
    let dir = std::env::temp_dir().join(format!("pdcli-hook-{}-{event}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("absent.sock");
    let out = run_hook_at(&socket, event, stdin);
    let _ = std::fs::remove_dir_all(&dir);
    out
}

/// Runs the hook against an explicit socket path; returns (exit code, stdout,
/// stderr is folded into stdout's tuple via `run_hook_full`).
fn run_hook_at(socket: &std::path::Path, event: &str, stdin: &str) -> (i32, String) {
    let (code, out, _err) = run_hook_full(socket, event, stdin);
    (code, out)
}

/// Runs the hook and returns (exit code, stdout, stderr).
fn run_hook_full(socket: &std::path::Path, event: &str, stdin: &str) -> (i32, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pdcli"))
        .args([
            "--socket",
            socket.to_str().unwrap(),
            "waddleai",
            "hook",
            event,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pdcli");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait pdcli");
    (
        out.status.code().expect("exit code"),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn pre_tool_use_with_inactive_module_allows_with_exit_zero() {
    let (code, stdout) = run_hook("pre-tool-use", PRE_TOOL_USE);
    assert_eq!(code, 0, "stdout: {stdout}");
    let doc: serde_json::Value = serde_json::from_str(stdout.trim()).expect("JSON on stdout");
    assert_eq!(doc["decision"], "allow");
    assert_eq!(doc["event"], "pre-tool-use");
    assert!(doc["reason"].as_str().unwrap().contains("inactive"));
}

#[test]
fn post_tool_use_with_inactive_module_allows_with_exit_zero() {
    let (code, stdout) = run_hook("post-tool-use", POST_TOOL_USE);
    assert_eq!(code, 0, "stdout: {stdout}");
    assert!(stdout.contains("\"allow\""));
}

#[test]
fn an_unknown_hook_event_is_not_silently_allowed() {
    let (code, stdout) = run_hook("bogus-event", PRE_TOOL_USE);
    assert_ne!(code, 0, "unknown events must fail loudly, got: {stdout}");
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("pdcli-hook-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A leftover socket file with no listener is ECONNREFUSED: daemon not
/// running, so enforcement is off and the hook allows.
#[test]
fn stale_socket_file_allows() {
    let dir = scratch("stale");
    let sock = dir.join("d.sock");
    drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
    let (code, stdout, _) = run_hook_full(&sock, "pre-tool-use", PRE_TOOL_USE);
    assert_eq!(code, 0, "stdout: {stdout}");
    assert!(stdout.contains("\"allow\""));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A daemon that accepts but never answers must not stall tools nor allow:
/// the gate times out and exits 1 (non-blocking error), never 0 or 2.
#[test]
fn hung_daemon_fails_with_exit_one_within_bound() {
    let dir = scratch("hung");
    let sock = dir.join("d.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let start = std::time::Instant::now();
    let (code, stdout, stderr) = run_hook_full(&sock, "pre-tool-use", PRE_TOOL_USE);
    assert_eq!(code, 1, "stdout: {stdout} stderr: {stderr}");
    assert!(!stdout.contains("allow"), "must not allow: {stdout}");
    assert!(stderr.contains("hook gate error"), "{stderr}");
    assert!(start.elapsed() < std::time::Duration::from_secs(4));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A daemon that accepts then drops the connection is an RPC/dial failure
/// that cannot prove inactivity: exit 1, no allow.
#[test]
fn rpc_failure_fails_with_exit_one() {
    let dir = scratch("drop");
    let sock = dir.join("d.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            drop(conn);
        }
    });
    let (code, stdout, stderr) = run_hook_full(&sock, "pre-tool-use", PRE_TOOL_USE);
    assert_eq!(code, 1, "stdout: {stdout} stderr: {stderr}");
    assert!(!stdout.contains("allow"), "must not allow: {stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// EACCES on the socket path (unreadable parent dir) is not "absent": exit 1.
#[test]
fn permission_denied_fails_with_exit_one() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("eacces");
    let inner = dir.join("locked");
    std::fs::create_dir_all(&inner).unwrap();
    let sock = inner.join("d.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read_dir(&inner).is_ok() {
        // root bypasses permission bits; the scenario cannot be produced.
        std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    let (code, stdout, stderr) = run_hook_full(&sock, "pre-tool-use", PRE_TOOL_USE);
    std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o755)).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, 1, "stdout: {stdout} stderr: {stderr}");
    assert!(!stdout.contains("allow"), "must not allow: {stdout}");
}
