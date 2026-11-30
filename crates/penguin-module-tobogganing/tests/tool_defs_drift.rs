//! Drift guard: tobogganing's CLI command tree and the
//! `modules.tobogganing.commands` section of `tool_definitions.json` must
//! describe exactly the same ids.

use std::collections::BTreeSet;

use penguin_module_tobogganing::factory;
use penguin_sdk::CommandSpec;
use penguin_sdk::tools::TOOL_DEFINITIONS_JSON;
use serde_json::Value;

/// Flattens a command tree into dotted leaf ids (`connect`, `status`).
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
    assert!(!native.is_empty(), "tobogganing declares no commands");

    let doc: Value = serde_json::from_str(TOOL_DEFINITIONS_JSON).expect("valid JSON");
    let entries = doc["modules"]["tobogganing"]["commands"]
        .as_array()
        .expect("modules.tobogganing.commands array");
    let declared: BTreeSet<String> = entries
        .iter()
        .map(|e| e["id"].as_str().expect("command id").to_string())
        .collect();
    assert_eq!(declared.len(), entries.len(), "duplicate command ids");
    assert_eq!(
        native, declared,
        "commands() and tool_definitions.json drifted"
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
