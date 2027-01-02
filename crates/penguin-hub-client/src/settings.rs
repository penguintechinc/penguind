//! Shared, in-memory store for per-module `policy.settings` delivered by the
//! management hub. The hub client updates this store on cache restore and sync
//! apply, and clears it on stale cache, corrupt cache, or revocation.

use std::collections::BTreeMap;
use std::sync::RwLock;

use serde_json::{Map, Value};

#[derive(Debug, Default)]
struct HubSettingsSnapshot {
    per_module: BTreeMap<String, Map<String, Value>>,
    etag: Option<String>,
}

/// Thread-safe cache of the latest hub-supplied per-module settings objects
/// and the ETag of the bundle they came from.
pub struct HubSettingsStore {
    inner: RwLock<HubSettingsSnapshot>,
}

impl Default for HubSettingsStore {
    fn default() -> Self {
        Self::new()
    }
}

impl HubSettingsStore {
    /// Creates an empty store with no hub settings or ETag.
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(HubSettingsSnapshot::default()),
        }
    }

    /// Replaces the stored snapshot with object entries extracted from
    /// `settings`. Non-object top-level values clear all per-module entries;
    /// non-object module values are ignored.
    pub fn update(&self, settings: &Value, etag: Option<String>) {
        let mut per_module = BTreeMap::new();
        if let Value::Object(root) = settings {
            for (module, val) in root {
                if let Value::Object(map) = val {
                    per_module.insert(module.clone(), map.clone());
                }
            }
        }
        if let Ok(mut g) = self.inner.write() {
            g.per_module = per_module;
            g.etag = etag;
        }
    }

    /// Clears all per-module settings and the cached bundle ETag.
    pub fn clear(&self) {
        if let Ok(mut g) = self.inner.write() {
            g.per_module.clear();
            g.etag = None;
        }
    }

    /// Returns a cloned settings object and bundle ETag for `module`, if the
    /// hub supplied an object entry for it.
    pub fn for_module(&self, module: &str) -> Option<(Map<String, Value>, Option<String>)> {
        let g = self.inner.read().ok()?;
        let map = g.per_module.get(module)?.clone();
        Some((map, g.etag.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn update_extracts_only_object_module_entries_and_preserves_etag() {
        let store = HubSettingsStore::new();
        let etag = "a".repeat(64);
        store.update(
            &json!({
                "penguin-ai-sandbox": { "policy": { "strict": true } },
                "not-an-object": "ignored",
                "also-ignored": [1, 2, 3],
                "null-entry": null
            }),
            Some(etag.clone()),
        );

        let (map, got_etag) = store
            .for_module("penguin-ai-sandbox")
            .expect("module settings stored");
        assert_eq!(map.get("policy"), Some(&json!({ "strict": true })));
        assert_eq!(got_etag, Some(etag));
        assert!(store.for_module("not-an-object").is_none());
        assert!(store.for_module("also-ignored").is_none());
        assert!(store.for_module("null-entry").is_none());
        assert!(store.for_module("absent").is_none());
    }

    #[test]
    fn non_object_settings_clears_previous_entries() {
        let store = HubSettingsStore::new();
        store.update(&json!({ "m": { "k": 1 } }), Some("etag1".into()));
        assert!(store.for_module("m").is_some());

        store.update(&json!(null), None);
        assert!(store.for_module("m").is_none());

        store.update(&json!({ "m": { "k": 2 } }), Some("etag2".into()));
        store.update(&json!("bad"), Some("etag3".into()));
        assert!(store.for_module("m").is_none());
    }

    #[test]
    fn clear_removes_entries_and_etag() {
        let store = HubSettingsStore::new();
        store.update(&json!({ "m": { "k": "v" } }), Some("etag1".into()));
        assert!(store.for_module("m").is_some());

        store.clear();
        assert!(store.for_module("m").is_none());
    }
}
