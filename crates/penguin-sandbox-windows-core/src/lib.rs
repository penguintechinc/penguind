//! Core cross-platform library for `gvisor-windows-sandbox` (`gwshell`).
//!
//! Resolves Windows-installed applications and Orca IDE arguments, validates
//! Windows paths against a sensitive-directory denylist, frames Windows
//! Credential Manager secrets over stdin, and builds `wsl.exe` invocations for
//! gVisor (`runsc` + `gshelld`) running inside WSL2 or WSL3.

pub mod args;
pub mod crypto;
pub mod flags;
pub mod orca;
pub mod resolver;
pub mod telemetry;
pub mod wincred;
pub mod winpath;
pub mod wsl;
