//! External native plugin binary entrypoint for `penguin-ai-sandbox`.
//!
//! `penguind` launches this binary via `penguin-goplugin-host` /
//! `penguin_sdk::plugin::serve`, speaking the hashicorp/go-plugin gRPC +
//! AutoMTLS protocol. Plugins are served over Unix sockets, so elsewhere the
//! binary only says where to run it.

#[cfg(unix)]
fn main() {
    penguin_sdk::plugin::serve(Box::new(penguin_ai_sandbox::AiSandboxModule::new()));
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    use std::io::Write;
    // Nothing is left to do if even stderr cannot be written.
    let _ = writeln!(
        std::io::stderr(),
        "{}",
        penguin_ai_sandbox::installer::WINDOWS_WSL_RECOMMENDATION
    );
    std::process::ExitCode::FAILURE
}
