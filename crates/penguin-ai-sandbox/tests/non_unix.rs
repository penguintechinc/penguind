//! Where penguind cannot serve the plugin, the binary says so and fails.
#![cfg(not(unix))]

#[test]
fn the_binary_says_to_run_inside_wsl2_and_exits_non_zero() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_penguin-ai-sandbox"))
        .output()
        .expect("the binary runs");
    assert!(!out.status.success());
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("WSL2"), "{said}");
}
