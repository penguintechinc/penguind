//! Target-neutral gazer command logic: compiles for native AND
//! `wasm32-unknown-unknown`, and reaches the outside world only through a
//! [`ToolCaller`] (host tool ids declared in `tool_definitions.json`).
//!
//! Every gazer command talks to the Waddles hub with a secret bearer token
//! (`cat`/`token` in the host secret store). The guest has no secret access
//! and the `http_request` host tool carries no stored credential, so every
//! command is native-only: on wasm each fails loudly with
//! [`CoreError::Unsupported`], never a silent stub. The pure flag helpers the
//! native handlers share also live here.

use std::collections::HashMap;

/// Command ids for the gazer module.
pub const NATIVE_ONLY_COMMANDS: &[&str] = &[
    "status",
    "config.show",
    "config.create",
    "config.update",
    "config.delete",
    "config.rotate-key",
    "destination.list",
    "destination.add",
    "destination.update",
    "destination.remove",
    "destination.force-cut",
    "stream.status",
    "stream.start",
    "stream.stop",
    "stream.live",
    "room.list",
    "room.show",
    "room.create",
    "room.update",
    "room.delete",
    "room.lock",
    "room.unlock",
    "room.participants",
    "room.kick",
    "room.mute",
    "room.unmute",
    "room.mute-all",
    "hand.list",
    "hand.ack",
    "hand.lower",
    "hand.reset",
    "town-hall.show",
    "town-hall.ensure",
];

/// Parses an optional boolean flag, returning `None` when absent or unparsable.
/// Lets handlers distinguish unset from explicitly false.
pub fn flag_bool(flags: &HashMap<String, String>, name: &str) -> Option<bool> {
    flags.get(name).and_then(|v| match v.as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    })
}

/// Returns a flag's value only when it is present and non-empty (trimmed).
/// Treats an empty string the same as an omitted flag.
pub fn flag_non_empty(flags: &HashMap<String, String>, name: &str) -> Option<String> {
    flags
        .get(name)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Reports whether the caller asked for JSON output via `--json`.
/// Selects between structured and human-readable rendering.
pub fn wants_json(flags: &HashMap<String, String>) -> bool {
    flag_bool(flags, "json").unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The command ids are unique.
    #[test]
    fn tables_are_disjoint_and_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for id in NATIVE_ONLY_COMMANDS {
            assert!(seen.insert(*id), "duplicate {id}");
        }
    }

    /// Flag helpers: tri-state bool, trimmed non-empty, `--json`.
    #[test]
    fn flag_helpers() {
        let f: HashMap<String, String> =
            [("a", "yes"), ("b", "maybe"), ("c", "  "), ("json", "true")]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
        assert_eq!(flag_bool(&f, "a"), Some(true));
        assert_eq!(flag_bool(&f, "b"), None);
        assert_eq!(flag_non_empty(&f, "c"), None);
        assert_eq!(flag_non_empty(&f, "a").as_deref(), Some("yes"));
        assert!(wants_json(&f));
    }
}
