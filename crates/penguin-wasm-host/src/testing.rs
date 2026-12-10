//! Test support shared by every product module's host-side wasm test:
//! builds a module's guest with cargo and returns the `.wasm` bytes.

use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;

/// Serialises guest builds so parallel tests never race cargo's target-dir lock.
static BUILD_LOCK: Mutex<()> = Mutex::new(());

/// Builds `penguin-module-<name>` for `wasm32-unknown-unknown` with `--features wasm`
/// (release) and returns the bytes of `penguin_module_<name>.wasm`.
///
/// Honours `CARGO_TARGET_DIR`. Panics loudly if the target is not installed or
/// the build fails — a module test must never silently skip.
pub fn load_module_wasm(name: &str) -> Vec<u8> {
    let _guard = BUILD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let package = format!("penguin-module-{name}");
    let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .current_dir(&root)
        .args(["build", "-p", &package])
        .args(["--target", "wasm32-unknown-unknown", "--features", "wasm"])
        .arg("--release")
        .arg("--locked")
        .output()
        .expect("failed to spawn cargo");
    assert!(
        out.status.success(),
        "building {package} for wasm failed (is wasm32-unknown-unknown installed? run \
         `rustup target add wasm32-unknown-unknown`):\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"));
    let file = format!("penguin_module_{}.wasm", name.replace('-', "_"));
    let path = target.join("wasm32-unknown-unknown/release").join(file);
    std::fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}
