//! WASM guest entry point for `penguin-module-aa`.
//!
//! Compiled only when `--features wasm --target wasm32-unknown-unknown` is used.
//! Exposes the target-neutral metadata, JSON Schema, and command catalog from
//! [`crate::core`] so a WASM host can inspect the module without native I/O.

use crate::core::{
    AA_FEATURE_FLAG, MODULE_NAME, MODULE_VERSION, config_schema_bytes, pure_command_summaries,
};

/// Returns the JSON-encoded module manifest for a WASM guest host.
pub fn guest_manifest_json() -> String {
    serde_json::json!({
        "name": MODULE_NAME,
        "version": MODULE_VERSION,
        "license_feature": AA_FEATURE_FLAG,
        "commands": pure_command_summaries(),
        "config_schema": serde_json::from_slice::<serde_json::Value>(&config_schema_bytes())
            .unwrap_or(serde_json::Value::Null),
    })
    .to_string()
}
