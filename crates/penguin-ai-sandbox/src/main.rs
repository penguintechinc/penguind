//! External native plugin binary entrypoint for `penguin-ai-sandbox`.
//!
//! `penguind` launches this binary via `penguin-goplugin-host` /
//! `penguin_sdk::plugin::serve`, speaking the hashicorp/go-plugin gRPC +
//! AutoMTLS protocol.

use penguin_ai_sandbox::AiSandboxModule;

fn main() {
    penguin_sdk::plugin::serve(Box::new(AiSandboxModule::new()));
}
