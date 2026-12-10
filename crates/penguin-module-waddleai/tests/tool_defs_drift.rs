//! Drift guard: waddleai's CLI command tree and the `modules.waddleai.commands`
//! section of `tool_definitions.json` must describe exactly the same ids.

use std::collections::BTreeSet;

use penguin_module_waddleai::core::{NATIVE_ONLY_COMMANDS, WASM_COMMANDS};
use penguin_module_waddleai::factory;
use penguin_sdk::CommandSpec;
use penguin_sdk::tools::TOOL_DEFINITIONS_JSON;
use serde_json::Value;

/// Flattens a command tree into dotted leaf ids (`cache.stats`, `query`).
fn leaf_ids(specs: &[CommandSpec], prefix: &str, out: &mut BTreeSet<String>) {
    for spec in specs {
        let id = if prefix.is_empty() {
            spec.name.clone()
        } else {
            format!("{prefix}.{}", spec.name)
        };
        if spec.subcommands.is_empty() {
            out.insert(id);
        } else {
            leaf_ids(&spec.subcommands, &id, out);
        }
    }
}

/// Every `commands()` leaf id is declared in the JSON and vice versa.
#[test]
fn commands_match_tool_definitions() {
    let mut native = BTreeSet::new();
    leaf_ids(&factory().commands(), "", &mut native);
    assert!(!native.is_empty(), "waddleai declares no commands");

    let doc: Value = serde_json::from_str(TOOL_DEFINITIONS_JSON).expect("valid JSON");
    let entries = doc["modules"]["waddleai"]["commands"]
        .as_array()
        .expect("modules.waddleai.commands array");
    let declared: BTreeSet<String> = entries
        .iter()
        .map(|e| e["id"].as_str().expect("command id").to_string())
        .collect();
    assert_eq!(declared.len(), entries.len(), "duplicate command ids");
    assert_eq!(
        native, declared,
        "commands() and tool_definitions.json drifted"
    );

    // The core registries must partition the ids exactly along the JSON wasm flag.
    let ids_where = |want: bool| -> BTreeSet<String> {
        entries
            .iter()
            .filter(|e| e["wasm"].as_bool().expect("wasm flag") == want)
            .map(|e| e["id"].as_str().expect("command id").to_string())
            .collect()
    };
    let to_set = |l: &[&str]| -> BTreeSet<String> { l.iter().map(|s| s.to_string()).collect() };
    let (wasm_list, native_list) = (to_set(WASM_COMMANDS), to_set(NATIVE_ONLY_COMMANDS));
    assert_eq!(
        wasm_list.len(),
        WASM_COMMANDS.len(),
        "duplicate ids in WASM_COMMANDS"
    );
    assert_eq!(
        native_list.len(),
        NATIVE_ONLY_COMMANDS.len(),
        "duplicate ids in NATIVE_ONLY_COMMANDS"
    );
    assert_eq!(
        native_list,
        ids_where(false),
        "NATIVE_ONLY_COMMANDS != JSON ids with wasm:false"
    );
    assert_eq!(
        wasm_list,
        ids_where(true),
        "WASM_COMMANDS != JSON ids with wasm:true"
    );
    assert!(
        wasm_list.is_disjoint(&native_list),
        "id in both WASM_COMMANDS and NATIVE_ONLY_COMMANDS"
    );
    let all: BTreeSet<String> = wasm_list.union(&native_list).cloned().collect();
    assert_eq!(
        all, native,
        "every commands() id must be in exactly one registry"
    );

    // Every host tool a command claims to use must be a real declared tool.
    let tools: BTreeSet<&str> = doc["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["id"].as_str().expect("tool id"))
        .collect();
    for entry in entries {
        let wasm = entry["wasm"].as_bool().expect("wasm flag");
        let used = entry["host_tools"].as_array().expect("host_tools array");
        assert_eq!(
            wasm,
            !used.is_empty(),
            "{}: wasm flag vs host_tools",
            entry["id"]
        );
        for tool in used {
            let tool = tool.as_str().expect("tool name");
            assert!(
                tools.contains(tool),
                "{}: unknown host tool {tool}",
                entry["id"]
            );
        }
    }
}

/// Every key the native config struct serializes is in the wasm allowlist
/// view, and vice versa, so `config`-derived output cannot drift.
#[test]
fn config_view_matches_native_config_keys() {
    let native = penguin_module_waddleai::core::native_config_keys();
    let view = penguin_module_waddleai::core::ConfigView::allowlisted_keys();
    assert_eq!(native, view, "native ModuleConfig and ConfigView drifted");
}
