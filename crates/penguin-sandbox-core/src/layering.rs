//! Layered YAML manifest discovery, `extends:` resolution, and schema-aware merging.
//!
//! Supports org-level (`/etc/gshell` or `$GSHELL_ORG_CONFIG_DIR`) and per-user
//! (`tools.d/*.yaml`, `tools.local.yaml`, `policy.d/*.yaml`, `agent-policy.local.yaml`)
//! overrides on top of minimal base `tools.yaml` and `agent-policy.yaml` manifests.

use crate::yaml::parse_yaml;
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// Maximum recursion depth allowed when following `extends:` parent chains.
pub const MAX_EXTENDS_DEPTH: usize = 8;

/// Manifest schema selector controlling drop-in directory names and merge rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerKind {
    /// Declarative rootfs tool catalog (`tools.yaml`).
    Tools,
    /// Sandbox isolation and egress policy (`agent-policy.yaml`).
    Policy,
}

/// Returns the organization-wide configuration directory (`/etc/gshell` by default).
///
/// Honors a non-empty `GSHELL_ORG_CONFIG_DIR` environment variable override.
pub fn default_org_config_dir() -> PathBuf {
    if let Some(dir) = env::var_os("GSHELL_ORG_CONFIG_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    PathBuf::from("/etc/gshell")
}

/// Expands a leading `~`/`~/` prefix using `$HOME`, or resolves relative paths.
///
/// Fails loudly when `$HOME` is unset for tilde-prefixed paths.
pub fn expand_layer_path(raw: &str, relative_to: Option<&Path>) -> Result<PathBuf, String> {
    if raw.trim().is_empty() {
        return Err("layer path must not be empty".to_string());
    }
    if raw == "~" {
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("HOME must be set to expand layer path '{raw}'"))?;
        return Ok(PathBuf::from(home));
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("HOME must be set to expand layer path '{raw}'"))?;
        return Ok(PathBuf::from(home).join(rest));
    }
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        return Ok(path);
    }
    if let Some(base) = relative_to {
        Ok(base.join(path))
    } else {
        Ok(path)
    }
}

/// Returns sorted `*.yaml` and `*.yml` files inside `dir`, or empty if absent.
fn collect_dropin_yaml_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let read_dir = fs::read_dir(dir)
        .map_err(|e| format!("failed to read drop-in dir {}: {e}", dir.display()))?;
    let mut files = Vec::new();
    for entry_res in read_dir {
        let entry =
            entry_res.map_err(|e| format!("failed reading entry in {}: {e}", dir.display()))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if ext == "yaml" || ext == "yml" {
            files.push(path);
        }
    }
    files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    Ok(files)
}

/// Discovers optional org/user overlay files in deterministic precedence order.
///
/// Order for `Tools`: `<org>/tools.yaml`, `<org>/tools.d/*.yaml`, `<base_dir>/tools.d/*.yaml`,
/// `<base_dir>/tools.local.yaml`, then explicit colon-separated `GSHELL_TOOLS_OVERLAYS`.
/// Order for `Policy`: `<org>/agent-policy.yaml`, `<org>/policy.d/*.yaml`,
/// `<base_dir>/policy.d/*.yaml`, `<base_dir>/agent-policy.local.yaml`, then
/// `GSHELL_POLICY_OVERLAYS`. Missing env-listed overlays fail loudly; canonical
/// duplicates (including `base_path` itself) are skipped.
pub fn discover_overlay_files(
    base_path: &Path,
    kind: LayerKind,
    org_dir_override: Option<&Path>,
) -> Result<Vec<PathBuf>, String> {
    let org_dir = org_dir_override
        .map(Path::to_path_buf)
        .unwrap_or_else(default_org_config_dir);
    let base_dir = base_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let (file_name, dropin_name, local_name, env_key) = match kind {
        LayerKind::Tools => (
            "tools.yaml",
            "tools.d",
            "tools.local.yaml",
            "GSHELL_TOOLS_OVERLAYS",
        ),
        LayerKind::Policy => (
            "agent-policy.yaml",
            "policy.d",
            "agent-policy.local.yaml",
            "GSHELL_POLICY_OVERLAYS",
        ),
    };

    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    if let Ok(canon_base) = fs::canonicalize(base_path) {
        seen.insert(canon_base);
    }

    let plugins_on = crate::flags::FeatureFlags::load().plugins_enabled();
    let mut out = Vec::new();
    let mut push_if_new = |candidate: PathBuf| {
        if !candidate.is_file() {
            return;
        }
        if !plugins_on {
            let fname = candidate.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname.starts_with("15-profile-") || fname.starts_with("30-plugin-") {
                return;
            }
        }
        let key = fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
        if seen.insert(key) {
            out.push(candidate);
        }
    };

    push_if_new(org_dir.join(file_name));
    for p in collect_dropin_yaml_files(&org_dir.join(dropin_name))? {
        push_if_new(p);
    }
    for p in collect_dropin_yaml_files(&base_dir.join(dropin_name))? {
        push_if_new(p);
    }
    push_if_new(base_dir.join(local_name));

    if let Ok(raw_env) = env::var(env_key) {
        for item in raw_env.split(':') {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let expanded = expand_layer_path(trimmed, None)?;
            if !expanded.is_file() {
                return Err(format!(
                    "overlay listed in {env_key} does not exist: {}",
                    expanded.display()
                ));
            }
            let key = fs::canonicalize(&expanded).unwrap_or_else(|_| expanded.clone());
            if seen.insert(key) {
                out.push(expanded);
            }
        }
    }

    tracing::debug!(
        base = %base_path.display(),
        count = out.len(),
        "discovered manifest overlay files"
    );
    Ok(out)
}

/// Loads a YAML document and recursively merges any `extends:` parent files.
///
/// Detects cycles via canonicalized paths and bounds recursion by [`MAX_EXTENDS_DEPTH`].
pub fn load_yaml_with_extends<F>(path: &Path, merge_fn: F) -> Result<Value, String>
where
    F: Fn(Value, Value) -> Result<Value, String> + Copy,
{
    let mut visited = Vec::new();
    load_yaml_with_extends_inner(path, merge_fn, &mut visited, 0)
}

/// Recursive helper implementing `extends:` resolution with cycle and depth guards.
fn load_yaml_with_extends_inner<F>(
    path: &Path,
    merge_fn: F,
    visited: &mut Vec<PathBuf>,
    depth: usize,
) -> Result<Value, String>
where
    F: Fn(Value, Value) -> Result<Value, String> + Copy,
{
    if depth > MAX_EXTENDS_DEPTH {
        return Err(format!(
            "extends chain exceeded maximum depth {MAX_EXTENDS_DEPTH} at {}",
            path.display()
        ));
    }
    let canon = fs::canonicalize(path)
        .map_err(|e| format!("failed to resolve YAML file {}: {e}", path.display()))?;
    if visited.contains(&canon) {
        return Err(format!(
            "circular extends reference detected at {}",
            path.display()
        ));
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read YAML file {}: {e}", path.display()))?;
    let mut val = parse_yaml(&raw)
        .map_err(|e| format!("failed to parse YAML file {}: {e}", path.display()))?;
    let obj = val
        .as_object_mut()
        .ok_or_else(|| format!("YAML document {} must be a mapping", path.display()))?;

    let extends_entries: Vec<String> = match obj.remove("extends") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) => {
            if s.trim().is_empty() {
                return Err(format!(
                    "'extends' in {} must not be an empty string",
                    path.display()
                ));
            }
            vec![s]
        }
        Some(Value::Array(items)) => {
            let mut list = Vec::with_capacity(items.len());
            for (idx, item) in items.into_iter().enumerate() {
                let s = item.as_str().ok_or_else(|| {
                    format!(
                        "'extends[{idx}]' in {} must be a string path",
                        path.display()
                    )
                })?;
                if s.trim().is_empty() {
                    return Err(format!(
                        "'extends[{idx}]' in {} must not be empty",
                        path.display()
                    ));
                }
                list.push(s.to_string());
            }
            list
        }
        Some(_) => {
            return Err(format!(
                "'extends' in {} must be a string or list of strings",
                path.display()
            ));
        }
    };

    if extends_entries.is_empty() {
        return Ok(val);
    }

    visited.push(canon);
    let parent_dir = path.parent();
    let mut acc: Option<Value> = None;
    for raw_parent in extends_entries {
        let parent_path = expand_layer_path(&raw_parent, parent_dir)?;
        let parent_val = load_yaml_with_extends_inner(&parent_path, merge_fn, visited, depth + 1)?;
        acc = Some(match acc {
            None => parent_val,
            Some(prev) => merge_fn(prev, parent_val)?,
        });
    }
    visited.pop();

    let base = acc.unwrap_or_else(|| Value::Object(Map::new()));
    merge_fn(base, val)
}

/// Loads `base_path` and merges each overlay in order using `merge_fn`.
///
/// Each file may itself declare `extends:` chains.
pub fn load_layered_yaml<F>(
    base_path: &Path,
    overlays: &[PathBuf],
    merge_fn: F,
) -> Result<Value, String>
where
    F: Fn(Value, Value) -> Result<Value, String> + Copy,
{
    let mut acc = load_yaml_with_extends(base_path, merge_fn)?;
    for ov in overlays {
        let ov_val = load_yaml_with_extends(ov, merge_fn)?;
        acc = merge_fn(acc, ov_val)?;
    }
    tracing::debug!(
        base = %base_path.display(),
        overlays = overlays.len(),
        "loaded layered YAML manifest"
    );
    Ok(acc)
}

/// Expects `val` to be a JSON object, returning a mutable map or contextual error.
fn as_object_mut<'a>(val: &'a mut Value, ctx: &str) -> Result<&'a mut Map<String, Value>, String> {
    val.as_object_mut()
        .ok_or_else(|| format!("{ctx} must be a YAML mapping"))
}

/// Extracts string entries from an optional removal directive array.
fn take_string_list(
    obj: &mut Map<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<Vec<String>, String> {
    let Some(val) = obj.remove(key) else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or_else(|| format!("{ctx}.{key} must be a list of strings"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item
            .as_str()
            .ok_or_else(|| format!("{ctx}.{key}[{idx}] must be a string"))?;
        out.push(s.to_string());
    }
    Ok(out)
}

/// Appends string items to a target array while preserving order and removing duplicates.
fn merge_unique_strings(
    base_obj: &mut Map<String, Value>,
    key: &str,
    additions: Option<Value>,
    removals: &[String],
    ctx: &str,
) -> Result<(), String> {
    let mut items: Vec<String> = match base_obj.remove(key) {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            let mut v = Vec::with_capacity(arr.len());
            for (idx, elem) in arr.into_iter().enumerate() {
                let s = elem
                    .as_str()
                    .ok_or_else(|| format!("{ctx}.{key}[{idx}] must be a string"))?;
                if !v.contains(&s.to_string()) {
                    v.push(s.to_string());
                }
            }
            v
        }
        Some(_) => return Err(format!("{ctx}.{key} must be a list of strings")),
    };

    if let Some(add_val) = additions {
        let add_arr = add_val
            .as_array()
            .ok_or_else(|| format!("{ctx}.{key} overlay must be a list of strings"))?;
        for (idx, elem) in add_arr.iter().enumerate() {
            let s = elem
                .as_str()
                .ok_or_else(|| format!("{ctx}.{key}[{idx}] overlay must be a string"))?;
            if !items.iter().any(|existing| existing == s) {
                items.push(s.to_string());
            }
        }
    }

    if !removals.is_empty() {
        let drop_set: BTreeSet<&str> = removals.iter().map(String::as_str).collect();
        items.retain(|s| !drop_set.contains(s.as_str()));
    }

    if !items.is_empty() || base_obj.contains_key(key) || !removals.is_empty() {
        base_obj.insert(
            key.to_string(),
            Value::Array(items.into_iter().map(Value::String).collect()),
        );
    }
    Ok(())
}

/// Upserts object array elements by `id_field` preserving order, then applies removals.
fn upsert_objects_by_key(
    base_obj: &mut Map<String, Value>,
    key: &str,
    id_field: &str,
    additions: Option<Value>,
    removals: &[String],
    ctx: &str,
) -> Result<(), String> {
    let mut items: Vec<Value> = match base_obj.remove(key) {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => arr,
        Some(_) => return Err(format!("{ctx}.{key} must be a list of mappings")),
    };

    if let Some(add_val) = additions {
        let add_arr = add_val
            .as_array()
            .ok_or_else(|| format!("{ctx}.{key} overlay must be a list of mappings"))?;
        for (idx, elem) in add_arr.iter().enumerate() {
            let elem_obj = elem
                .as_object()
                .ok_or_else(|| format!("{ctx}.{key}[{idx}] overlay must be a mapping"))?;
            let id = elem_obj
                .get(id_field)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{ctx}.{key}[{idx}] overlay missing string '{id_field}'"))?;
            if let Some(pos) = items
                .iter()
                .position(|existing| existing.get(id_field).and_then(Value::as_str) == Some(id))
            {
                items[pos] = elem.clone();
            } else {
                items.push(elem.clone());
            }
        }
    }

    if !removals.is_empty() {
        let drop_set: BTreeSet<&str> = removals.iter().map(String::as_str).collect();
        items.retain(|existing| {
            existing
                .get(id_field)
                .and_then(Value::as_str)
                .map(|id| !drop_set.contains(id))
                .unwrap_or(true)
        });
    }

    base_obj.insert(key.to_string(), Value::Array(items));
    Ok(())
}

/// Shallow-merges keys of `overlay_val` into `base_obj[key]`.
fn merge_shallow_object_field(
    base_obj: &mut Map<String, Value>,
    key: &str,
    overlay_val: Value,
    ctx: &str,
) -> Result<(), String> {
    let ov_map = overlay_val
        .as_object()
        .ok_or_else(|| format!("{ctx}.{key} overlay must be a mapping"))?;
    let entry = base_obj
        .entry(key.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let dst = entry
        .as_object_mut()
        .ok_or_else(|| format!("{ctx}.{key} must be a mapping"))?;
    for (k, v) in ov_map {
        dst.insert(k.clone(), v.clone());
    }
    Ok(())
}

/// Merges a `tools.yaml` overlay document into a base `tools.yaml` value.
///
/// Supports `remove_apt`, `remove_pip`, `remove_npm`, `remove_binaries`,
/// `remove_wrapper_scripts`, `remove_host_overlays`, `remove_agents`, and
/// per-agent `remove_*` directives.
pub fn merge_tools_values(mut base: Value, mut overlay: Value) -> Result<Value, String> {
    let base_obj = as_object_mut(&mut base, "tools base")?;
    let ov_obj = as_object_mut(&mut overlay, "tools overlay")?;

    let remove_apt = take_string_list(ov_obj, "remove_apt", "tools overlay")?;
    let remove_pip = take_string_list(ov_obj, "remove_pip", "tools overlay")?;
    let remove_npm = take_string_list(ov_obj, "remove_npm", "tools overlay")?;
    let remove_binaries = take_string_list(ov_obj, "remove_binaries", "tools overlay")?;
    let remove_wrappers = take_string_list(ov_obj, "remove_wrapper_scripts", "tools overlay")?;
    let remove_overlays = take_string_list(ov_obj, "remove_host_overlays", "tools overlay")?;
    let remove_agents = take_string_list(ov_obj, "remove_agents", "tools overlay")?;

    let add_apt = ov_obj.remove("apt");
    let add_pip = ov_obj.remove("pip");
    let add_npm = ov_obj.remove("npm");
    let add_binaries = ov_obj.remove("binaries");
    let add_wrappers = ov_obj.remove("wrapper_scripts");
    let add_overlays = ov_obj.remove("host_overlays");
    let add_base_image = ov_obj.remove("base_image");
    let add_agents = ov_obj.remove("agents");

    if let Some(v) = ov_obj.remove("version") {
        if v.as_u64() != Some(1) {
            base_obj.insert("version".to_string(), v);
        } else {
            base_obj.entry("version".to_string()).or_insert(v);
        }
    }
    if let Some(bi) = add_base_image {
        merge_shallow_object_field(base_obj, "base_image", bi, "tools")?;
    }

    if add_apt.is_some() || !remove_apt.is_empty() {
        merge_unique_strings(base_obj, "apt", add_apt, &remove_apt, "tools")?;
    }
    if add_pip.is_some() || !remove_pip.is_empty() {
        merge_unique_strings(base_obj, "pip", add_pip, &remove_pip, "tools")?;
    }
    if add_npm.is_some() || !remove_npm.is_empty() {
        merge_unique_strings(base_obj, "npm", add_npm, &remove_npm, "tools")?;
    }
    if add_binaries.is_some() || !remove_binaries.is_empty() {
        upsert_objects_by_key(
            base_obj,
            "binaries",
            "name",
            add_binaries,
            &remove_binaries,
            "tools",
        )?;
    }
    if add_wrappers.is_some() || !remove_wrappers.is_empty() {
        upsert_objects_by_key(
            base_obj,
            "wrapper_scripts",
            "name",
            add_wrappers,
            &remove_wrappers,
            "tools",
        )?;
    }
    if add_overlays.is_some() || !remove_overlays.is_empty() {
        upsert_objects_by_key(
            base_obj,
            "host_overlays",
            "name",
            add_overlays,
            &remove_overlays,
            "tools",
        )?;
    }

    if add_agents.is_some() || !remove_agents.is_empty() {
        let agents_entry = base_obj
            .entry("agents".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let agents_map = agents_entry
            .as_object_mut()
            .ok_or_else(|| "tools.agents must be a mapping".to_string())?;

        if let Some(ov_agents_val) = add_agents {
            let ov_agents = ov_agents_val
                .as_object()
                .ok_or_else(|| "tools overlay agents must be a mapping".to_string())?;
            for (agent_name, spec_val) in ov_agents {
                if spec_val.is_null() {
                    agents_map.remove(agent_name);
                    continue;
                }
                let mut spec_owned = spec_val.clone();
                let ctx = format!("tools.agents.{agent_name}");
                let spec_obj = as_object_mut(&mut spec_owned, &ctx)?;
                let rm_npm = take_string_list(spec_obj, "remove_npm", &ctx)?;
                let rm_bins = take_string_list(spec_obj, "remove_binaries", &ctx)?;
                let rm_ovs = take_string_list(spec_obj, "remove_host_overlays", &ctx)?;
                let a_npm = spec_obj.remove("npm");
                let a_bins = spec_obj.remove("binaries");
                let a_ovs = spec_obj.remove("host_overlays");

                let dst_entry = agents_map
                    .entry(agent_name.clone())
                    .or_insert_with(|| Value::Object(Map::new()));
                let dst_obj = as_object_mut(dst_entry, &ctx)?;
                if a_npm.is_some() || !rm_npm.is_empty() {
                    merge_unique_strings(dst_obj, "npm", a_npm, &rm_npm, &ctx)?;
                }
                if a_bins.is_some() || !rm_bins.is_empty() {
                    upsert_objects_by_key(dst_obj, "binaries", "name", a_bins, &rm_bins, &ctx)?;
                }
                if a_ovs.is_some() || !rm_ovs.is_empty() {
                    upsert_objects_by_key(dst_obj, "host_overlays", "name", a_ovs, &rm_ovs, &ctx)?;
                }
                for (k, v) in spec_obj.iter() {
                    dst_obj.insert(k.clone(), v.clone());
                }
            }
        }
        for name in remove_agents {
            agents_map.remove(&name);
        }
    }

    for (k, v) in ov_obj.iter() {
        base_obj.insert(k.clone(), v.clone());
    }

    Ok(base)
}

/// Appends unique endpoint objects keyed by `(host, port, allow_private)`.
fn merge_endpoints(
    base_rule: &mut Map<String, Value>,
    additions: Option<Value>,
    ctx: &str,
) -> Result<(), String> {
    let mut items: Vec<Value> = match base_rule.remove("endpoints") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => arr,
        Some(_) => return Err(format!("{ctx}.endpoints must be a list")),
    };
    let endpoint_key = |v: &Value| -> (String, u64, bool) {
        let host = v
            .get("host")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let port = v.get("port").and_then(Value::as_u64).unwrap_or(0);
        let allow_priv = v
            .get("allow_private")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        (host, port, allow_priv)
    };
    let mut seen: BTreeSet<(String, u64, bool)> = items.iter().map(endpoint_key).collect();
    if let Some(add_val) = additions {
        let add_arr = add_val
            .as_array()
            .ok_or_else(|| format!("{ctx}.endpoints overlay must be a list"))?;
        for elem in add_arr {
            if seen.insert(endpoint_key(elem)) {
                items.push(elem.clone());
            }
        }
    }
    base_rule.insert("endpoints".to_string(), Value::Array(items));
    Ok(())
}

/// Appends unique binary allowlist objects keyed by `path`.
fn merge_binary_rules(
    base_rule: &mut Map<String, Value>,
    additions: Option<Value>,
    ctx: &str,
) -> Result<(), String> {
    let mut items: Vec<Value> = match base_rule.remove("binaries") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => arr,
        Some(_) => return Err(format!("{ctx}.binaries must be a list")),
    };
    let bin_key =
        |v: &Value| -> Option<String> { v.get("path").and_then(Value::as_str).map(String::from) };
    let mut seen: BTreeSet<String> = items.iter().filter_map(bin_key).collect();
    if let Some(add_val) = additions {
        let add_arr = add_val
            .as_array()
            .ok_or_else(|| format!("{ctx}.binaries overlay must be a list"))?;
        for elem in add_arr {
            match bin_key(elem) {
                Some(p) => {
                    if seen.insert(p) {
                        items.push(elem.clone());
                    }
                }
                None => items.push(elem.clone()),
            }
        }
    }
    base_rule.insert("binaries".to_string(), Value::Array(items));
    Ok(())
}

/// Merges an `agent-policy.yaml` overlay document into a base policy value.
///
/// Enforces additive-only `filesystem_policy.deny` (rejecting `remove_deny`),
/// supports `remove_read_only`, `remove_read_write`, `remove_mounts`,
/// `remove_pass_through`, `null` deletions, and per-rule `replace: true`.
pub fn merge_policy_values(mut base: Value, mut overlay: Value) -> Result<Value, String> {
    let base_obj = as_object_mut(&mut base, "policy base")?;
    let ov_obj = as_object_mut(&mut overlay, "policy overlay")?;

    if let Some(v) = ov_obj.remove("version") {
        if v.as_u64() != Some(1) {
            base_obj.insert("version".to_string(), v);
        } else {
            base_obj.entry("version".to_string()).or_insert(v);
        }
    }

    if let Some(mut fs_ov_val) = ov_obj.remove("filesystem_policy") {
        let fs_ov = as_object_mut(&mut fs_ov_val, "policy overlay filesystem_policy")?;
        if fs_ov.contains_key("remove_deny") {
            return Err(
                "filesystem_policy.deny is additive-only; 'remove_deny' is forbidden so overlays cannot strip deny masks"
                    .to_string(),
            );
        }
        let rm_ro = take_string_list(fs_ov, "remove_read_only", "policy.filesystem_policy")?;
        let rm_rw = take_string_list(fs_ov, "remove_read_write", "policy.filesystem_policy")?;
        let rm_mounts = take_string_list(fs_ov, "remove_mounts", "policy.filesystem_policy")?;
        let add_ro = fs_ov.remove("read_only");
        let add_rw = fs_ov.remove("read_write");
        let add_deny = fs_ov.remove("deny");
        let add_mounts = fs_ov.remove("mounts");

        let fs_entry = base_obj
            .entry("filesystem_policy".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let fs_base = as_object_mut(fs_entry, "policy.filesystem_policy")?;

        if add_ro.is_some() || !rm_ro.is_empty() {
            merge_unique_strings(
                fs_base,
                "read_only",
                add_ro,
                &rm_ro,
                "policy.filesystem_policy",
            )?;
        }
        if add_rw.is_some() || !rm_rw.is_empty() {
            merge_unique_strings(
                fs_base,
                "read_write",
                add_rw,
                &rm_rw,
                "policy.filesystem_policy",
            )?;
        }
        if add_deny.is_some() {
            merge_unique_strings(fs_base, "deny", add_deny, &[], "policy.filesystem_policy")?;
        }
        if add_mounts.is_some() || !rm_mounts.is_empty() {
            upsert_objects_by_key(
                fs_base,
                "mounts",
                "guest",
                add_mounts,
                &rm_mounts,
                "policy.filesystem_policy",
            )?;
        }
        for (k, v) in fs_ov.iter() {
            fs_base.insert(k.clone(), v.clone());
        }
    }

    for section in ["landlock", "resources", "gvisor"] {
        if let Some(sec_val) = ov_obj.remove(section) {
            merge_shallow_object_field(base_obj, section, sec_val, "policy")?;
        }
    }

    if let Some(mut env_ov_val) = ov_obj.remove("env") {
        let env_ov = as_object_mut(&mut env_ov_val, "policy overlay env")?;
        let rm_pt = take_string_list(env_ov, "remove_pass_through", "policy.env")?;
        let add_pt = env_ov.remove("pass_through");
        let add_set = env_ov.remove("set");

        let env_entry = base_obj
            .entry("env".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let env_base = as_object_mut(env_entry, "policy.env")?;

        if add_pt.is_some() || !rm_pt.is_empty() {
            merge_unique_strings(env_base, "pass_through", add_pt, &rm_pt, "policy.env")?;
        }
        if let Some(set_val) = add_set {
            let set_ov = set_val
                .as_object()
                .ok_or_else(|| "policy overlay env.set must be a mapping".to_string())?;
            let dst_entry = env_base
                .entry("set".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            let dst_set = as_object_mut(dst_entry, "policy.env.set")?;
            for (k, v) in set_ov {
                if v.is_null() {
                    dst_set.remove(k);
                } else {
                    dst_set.insert(k.clone(), v.clone());
                }
            }
        }
        for (k, v) in env_ov.iter() {
            env_base.insert(k.clone(), v.clone());
        }
    }

    if let Some(np_val) = ov_obj.remove("network_policies") {
        let np_ov = np_val
            .as_object()
            .ok_or_else(|| "policy overlay network_policies must be a mapping".to_string())?;
        let np_entry = base_obj
            .entry("network_policies".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let np_base = as_object_mut(np_entry, "policy.network_policies")?;
        for (rule_key, rule_val) in np_ov {
            if rule_val.is_null() {
                np_base.remove(rule_key);
                continue;
            }
            let mut rule_owned = rule_val.clone();
            let ctx = format!("policy.network_policies.{rule_key}");
            let rule_ov = as_object_mut(&mut rule_owned, &ctx)?;
            let replace = rule_ov
                .remove("replace")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if replace || !np_base.contains_key(rule_key) {
                np_base.insert(rule_key.clone(), rule_owned);
                continue;
            }
            let add_eps = rule_ov.remove("endpoints");
            let add_bins = rule_ov.remove("binaries");
            let dst_entry = np_base
                .entry(rule_key.clone())
                .or_insert_with(|| Value::Object(Map::new()));
            let dst_rule = as_object_mut(dst_entry, &ctx)?;
            if add_eps.is_some() {
                merge_endpoints(dst_rule, add_eps, &ctx)?;
            }
            if add_bins.is_some() {
                merge_binary_rules(dst_rule, add_bins, &ctx)?;
            }
            for (k, v) in rule_ov.iter() {
                dst_rule.insert(k.clone(), v.clone());
            }
        }
    }

    if let Some(cred_val) = ov_obj.remove("credentials") {
        let cred_ov = cred_val
            .as_object()
            .ok_or_else(|| "policy overlay credentials must be a mapping".to_string())?;
        let cred_entry = base_obj
            .entry("credentials".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let cred_base = as_object_mut(cred_entry, "policy.credentials")?;
        for (prov_key, prov_val) in cred_ov {
            if prov_val.is_null() {
                cred_base.remove(prov_key);
                continue;
            }
            let mut prov_owned = prov_val.clone();
            let ctx = format!("policy.credentials.{prov_key}");
            let prov_ov = as_object_mut(&mut prov_owned, &ctx)?;
            let replace = prov_ov
                .remove("replace")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if replace || !cred_base.contains_key(prov_key) {
                cred_base.insert(prov_key.clone(), prov_owned);
                continue;
            }
            let add_bins = prov_ov.remove("binaries");
            let dst_entry = cred_base
                .entry(prov_key.clone())
                .or_insert_with(|| Value::Object(Map::new()));
            let dst_prov = as_object_mut(dst_entry, &ctx)?;
            if add_bins.is_some() {
                merge_binary_rules(dst_prov, add_bins, &ctx)?;
            }
            for (k, v) in prov_ov.iter() {
                dst_prov.insert(k.clone(), v.clone());
            }
        }
    }

    if let Some(mcp_val) = ov_obj.remove("mcp_servers") {
        let mcp_ov = mcp_val
            .as_object()
            .ok_or_else(|| "policy overlay mcp_servers must be a mapping".to_string())?;
        let mcp_entry = base_obj
            .entry("mcp_servers".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let mcp_base = as_object_mut(mcp_entry, "policy.mcp_servers")?;
        for (srv_key, srv_val) in mcp_ov {
            if srv_val.is_null() {
                mcp_base.remove(srv_key);
                continue;
            }
            let mut srv_owned = srv_val.clone();
            let ctx = format!("policy.mcp_servers.{srv_key}");
            let srv_ov = as_object_mut(&mut srv_owned, &ctx)?;
            let replace = srv_ov
                .remove("replace")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if replace || !mcp_base.contains_key(srv_key) {
                mcp_base.insert(srv_key.clone(), srv_owned);
                continue;
            }
            let add_headers = srv_ov.remove("headers");
            let add_auth = srv_ov.remove("auth");
            let add_isolation = srv_ov.remove("isolation");
            let dst_entry = mcp_base
                .entry(srv_key.clone())
                .or_insert_with(|| Value::Object(Map::new()));
            let dst_srv = as_object_mut(dst_entry, &ctx)?;
            if let Some(hdr_val) = add_headers {
                let hdr_ov = hdr_val
                    .as_object()
                    .ok_or_else(|| format!("{ctx}.headers overlay must be a mapping"))?;
                let dst_hdr_entry = dst_srv
                    .entry("headers".to_string())
                    .or_insert_with(|| Value::Object(Map::new()));
                let dst_hdrs = as_object_mut(dst_hdr_entry, &format!("{ctx}.headers"))?;
                for (k, v) in hdr_ov {
                    if v.is_null() {
                        dst_hdrs.remove(k);
                    } else {
                        dst_hdrs.insert(k.clone(), v.clone());
                    }
                }
            }
            if let Some(auth_val) = add_auth {
                merge_shallow_object_field(dst_srv, "auth", auth_val, &ctx)?;
            }
            if let Some(iso_val) = add_isolation {
                if iso_val.is_null() {
                    dst_srv.remove("isolation");
                } else {
                    let iso_ov = iso_val
                        .as_object()
                        .ok_or_else(|| format!("{ctx}.isolation overlay must be a mapping"))?;
                    let dst_iso_entry = dst_srv
                        .entry("isolation".to_string())
                        .or_insert_with(|| Value::Object(Map::new()));
                    let dst_iso = as_object_mut(dst_iso_entry, &format!("{ctx}.isolation"))?;
                    for (k, v) in iso_ov {
                        if v.is_null() {
                            dst_iso.remove(k);
                        } else {
                            dst_iso.insert(k.clone(), v.clone());
                        }
                    }
                }
            }
            for (k, v) in srv_ov.iter() {
                dst_srv.insert(k.clone(), v.clone());
            }
        }
    }

    if let Some(kube_val) = ov_obj.remove("kubernetes") {
        let mut kube_owned = kube_val;
        let kube_ov = as_object_mut(&mut kube_owned, "policy overlay kubernetes")?;
        let replace_all = kube_ov
            .remove("replace")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if replace_all {
            let mut next_kube = kube_ov.clone();
            if let Some(ctxs_val) = next_kube.get_mut("contexts")
                && let Some(ctxs_obj) = ctxs_val.as_object_mut()
            {
                ctxs_obj.remove("replace");
                ctxs_obj.retain(|_, v| !v.is_null());
            }
            base_obj.insert("kubernetes".to_string(), Value::Object(next_kube));
        } else {
            let add_contexts = kube_ov.remove("contexts");
            let kube_entry = base_obj
                .entry("kubernetes".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            let dst_kube = as_object_mut(kube_entry, "policy.kubernetes")?;
            if let Some(ctxs_val) = add_contexts {
                if ctxs_val.is_null() {
                    dst_kube.remove("contexts");
                } else {
                    let mut ctxs_owned = ctxs_val;
                    let ctxs_ov = as_object_mut(&mut ctxs_owned, "policy.kubernetes.contexts")?;
                    let replace_ctxs = ctxs_ov
                        .remove("replace")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if replace_ctxs {
                        ctxs_ov.retain(|_, v| !v.is_null());
                        dst_kube.insert("contexts".to_string(), Value::Object(ctxs_ov.clone()));
                    } else {
                        let ctxs_entry = dst_kube
                            .entry("contexts".to_string())
                            .or_insert_with(|| Value::Object(Map::new()));
                        let dst_ctxs = as_object_mut(ctxs_entry, "policy.kubernetes.contexts")?;
                        for (pat, mode_val) in ctxs_ov.iter() {
                            if mode_val.is_null() {
                                dst_ctxs.remove(pat);
                            } else {
                                dst_ctxs.insert(pat.clone(), mode_val.clone());
                            }
                        }
                    }
                }
            }
            for (k, v) in kube_ov.iter() {
                dst_kube.insert(k.clone(), v.clone());
            }
        }
    }

    if let Some(orca_val) = ov_obj.remove("orca_bot") {
        let mut orca_owned = orca_val;
        let orca_ov = as_object_mut(&mut orca_owned, "policy overlay orca_bot")?;
        let replace_all = orca_ov
            .remove("replace")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if replace_all {
            let mut next_orca = orca_ov.clone();
            for list_key in [
                "allow_methods",
                "deny_methods",
                "allow_mcp_ids",
                "deny_mcp_ids",
            ] {
                if let Some(val) = next_orca.remove(list_key) {
                    let mut tmp = Map::new();
                    merge_unique_strings(&mut tmp, list_key, Some(val), &[], "policy.orca_bot")?;
                    if let Some(deduped) = tmp.remove(list_key) {
                        next_orca.insert(list_key.to_string(), deduped);
                    }
                }
            }
            base_obj.insert("orca_bot".to_string(), Value::Object(next_orca));
        } else {
            let orca_entry = base_obj
                .entry("orca_bot".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            let dst_orca = as_object_mut(orca_entry, "policy.orca_bot")?;
            for list_key in [
                "allow_methods",
                "deny_methods",
                "allow_mcp_ids",
                "deny_mcp_ids",
            ] {
                let add_list = orca_ov.remove(list_key);
                if add_list.is_some() {
                    merge_unique_strings(dst_orca, list_key, add_list, &[], "policy.orca_bot")?;
                }
            }
            for (k, v) in orca_ov.iter() {
                dst_orca.insert(k.clone(), v.clone());
            }
        }
    }

    if let Some(gc_val) = ov_obj.remove("git_credentials") {
        let mut gc_owned = gc_val;
        let gc_ov = as_object_mut(&mut gc_owned, "policy overlay git_credentials")?;
        let replace_all = gc_ov
            .remove("replace")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if replace_all {
            let mut next_gc = gc_ov.clone();
            for list_key in ["allow_hosts", "deny_hosts"] {
                if let Some(val) = next_gc.remove(list_key) {
                    let mut tmp = Map::new();
                    merge_unique_strings(
                        &mut tmp,
                        list_key,
                        Some(val),
                        &[],
                        "policy.git_credentials",
                    )?;
                    if let Some(deduped) = tmp.remove(list_key) {
                        next_gc.insert(list_key.to_string(), deduped);
                    }
                }
            }
            base_obj.insert("git_credentials".to_string(), Value::Object(next_gc));
        } else {
            let gc_entry = base_obj
                .entry("git_credentials".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            let dst_gc = as_object_mut(gc_entry, "policy.git_credentials")?;
            for list_key in ["allow_hosts", "deny_hosts"] {
                let add_list = gc_ov.remove(list_key);
                if add_list.is_some() {
                    merge_unique_strings(
                        dst_gc,
                        list_key,
                        add_list,
                        &[],
                        "policy.git_credentials",
                    )?;
                }
            }
            for (k, v) in gc_ov.iter() {
                dst_gc.insert(k.clone(), v.clone());
            }
        }
    }

    if let Some(pw_val) = ov_obj.remove("playwright") {
        let mut pw_owned = pw_val;
        let pw_ov = as_object_mut(&mut pw_owned, "policy overlay playwright")?;
        let replace_all = pw_ov
            .remove("replace")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let dedup_ports =
            |dst: &mut Map<String, Value>, add_val: Option<Value>| -> Result<(), String> {
                let Some(val) = add_val else {
                    return Ok(());
                };
                let arr = val
                    .as_array()
                    .ok_or_else(|| "policy.playwright.allow_ports must be a list".to_string())?;
                let mut merged: Vec<u64> = dst
                    .get("allow_ports")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_u64).collect())
                    .unwrap_or_default();
                for item in arr {
                    let p = item.as_u64().ok_or_else(|| {
                        "policy.playwright.allow_ports entries must be integers".to_string()
                    })?;
                    if !merged.contains(&p) {
                        merged.push(p);
                    }
                }
                dst.insert(
                    "allow_ports".to_string(),
                    Value::Array(merged.into_iter().map(Value::from).collect()),
                );
                Ok(())
            };
        if replace_all {
            let mut next_pw = pw_ov.clone();
            for list_key in ["allow_cidrs", "allow_fqdns", "deny_cidrs"] {
                if let Some(val) = next_pw.remove(list_key) {
                    let mut tmp = Map::new();
                    merge_unique_strings(&mut tmp, list_key, Some(val), &[], "policy.playwright")?;
                    if let Some(deduped) = tmp.remove(list_key) {
                        next_pw.insert(list_key.to_string(), deduped);
                    }
                }
            }
            if let Some(ports_val) = next_pw.remove("allow_ports") {
                dedup_ports(&mut next_pw, Some(ports_val))?;
            }
            if let Some(bins_val) = next_pw.remove("binaries") {
                let mut tmp = Map::new();
                merge_binary_rules(&mut tmp, Some(bins_val), "policy.playwright")?;
                if let Some(deduped) = tmp.remove("binaries") {
                    next_pw.insert("binaries".to_string(), deduped);
                }
            }
            base_obj.insert("playwright".to_string(), Value::Object(next_pw));
        } else {
            let pw_entry = base_obj
                .entry("playwright".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            let dst_pw = as_object_mut(pw_entry, "policy.playwright")?;
            for list_key in ["allow_cidrs", "allow_fqdns", "deny_cidrs"] {
                let add_list = pw_ov.remove(list_key);
                if add_list.is_some() {
                    merge_unique_strings(dst_pw, list_key, add_list, &[], "policy.playwright")?;
                }
            }
            let add_ports = pw_ov.remove("allow_ports");
            dedup_ports(dst_pw, add_ports)?;
            let add_bins = pw_ov.remove("binaries");
            if add_bins.is_some() {
                merge_binary_rules(dst_pw, add_bins, "policy.playwright")?;
            }
            for (k, v) in pw_ov.iter() {
                dst_pw.insert(k.clone(), v.clone());
            }
        }
    }

    for (k, v) in ov_obj.iter() {
        base_obj.insert(k.clone(), v.clone());
    }

    Ok(base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_capability_token;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "gshell-layer-{tag}-{}",
            generate_capability_token().expect("rand")
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn test_merge_tools_upsert_remove_and_agents() {
        let base = parse_yaml(
            r#"
version: 1
base_image:
  registry: nvcr.io
  repository: nvidia/base/ubuntu
  tag: "24.04"
  digest: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
apt:
  - curl
  - git
pip: []
binaries:
  - name: tool-a
    version: "1.0"
host_overlays:
  - name: gshell-guest
    target_path: /usr/local/bin/gshell-guest
    required: true
agents:
  claude:
    npm:
      - "@anthropic-ai/claude-code"
"#,
        )
        .expect("parse base");
        let ov = parse_yaml(
            r#"
apt:
  - git
  - shellcheck
remove_apt:
  - curl
pip:
  - ruff
binaries:
  - name: tool-a
    version: "2.0"
  - name: tool-b
    version: "1.0"
host_overlays:
  - name: aia
    target_path: /usr/local/bin/aia
    required: false
agents:
  claude:
    npm:
      - "@example/extra"
"#,
        )
        .expect("parse overlay");

        let merged = merge_tools_values(base, ov).expect("merge tools");
        assert_eq!(merged["apt"], serde_json::json!(["git", "shellcheck"]));
        assert_eq!(merged["pip"], serde_json::json!(["ruff"]));
        assert_eq!(merged["binaries"][0]["version"], "2.0");
        assert_eq!(merged["binaries"][1]["name"], "tool-b");
        assert_eq!(merged["host_overlays"].as_array().expect("arr").len(), 2);
        assert_eq!(
            merged["agents"]["claude"]["npm"],
            serde_json::json!(["@anthropic-ai/claude-code", "@example/extra"])
        );
    }

    #[test]
    fn test_merge_policy_deny_additive_only_and_rule_merge() {
        let base = parse_yaml(
            r#"
version: 1
filesystem_policy:
  read_only: [/usr, /etc]
  deny: [/org/secret]
  mounts:
    - host: ~/.a
      guest: /mnt/a
      read_only: true
env:
  pass_through: [TERM]
  set:
    FOO: "1"
    BAR: "2"
network_policies:
  github:
    name: github
    endpoints:
      - host: github.com
        port: 443
    binaries:
      - path: /usr/bin/git
"#,
        )
        .expect("parse base");

        let bad_ov = parse_yaml(
            r#"
filesystem_policy:
  remove_deny: [/org/secret]
"#,
        )
        .expect("parse bad");
        assert!(
            merge_policy_values(base.clone(), bad_ov)
                .expect_err("must reject remove_deny")
                .contains("additive-only")
        );

        let good_ov = parse_yaml(
            r#"
filesystem_policy:
  deny: [/user/secret]
  mounts:
    - host: ~/.a-override
      guest: /mnt/a
      read_only: false
    - host: ~/.b
      guest: /mnt/b
      read_only: true
env:
  pass_through: [LANG]
  set:
    BAR: null
    BAZ: "3"
network_policies:
  github:
    endpoints:
      - host: api.github.com
        port: 443
    binaries:
      - path: /usr/bin/gh
"#,
        )
        .expect("parse good");
        let merged = merge_policy_values(base, good_ov).expect("merge policy");
        assert_eq!(
            merged["filesystem_policy"]["deny"],
            serde_json::json!(["/org/secret", "/user/secret"])
        );
        assert_eq!(merged["filesystem_policy"]["mounts"][0]["read_only"], false);
        assert_eq!(merged["filesystem_policy"]["mounts"][1]["guest"], "/mnt/b");
        assert_eq!(
            merged["env"]["set"],
            serde_json::json!({"FOO": "1", "BAZ": "3"})
        );
        assert_eq!(
            merged["network_policies"]["github"]["endpoints"]
                .as_array()
                .expect("eps")
                .len(),
            2
        );
        assert_eq!(
            merged["network_policies"]["github"]["binaries"]
                .as_array()
                .expect("bins")
                .len(),
            2
        );
    }

    #[test]
    fn test_discover_and_extends_cycle_detection() {
        let root = temp_dir("discover");
        let org_dir = root.join("org");
        let user_dir = root.join("user");
        fs::create_dir_all(org_dir.join("tools.d")).expect("mkdir org tools.d");
        fs::create_dir_all(user_dir.join("tools.d")).expect("mkdir user tools.d");

        let base = user_dir.join("tools.yaml");
        fs::write(&base, "version: 1\napt: [curl]\n").expect("write base");
        fs::write(org_dir.join("tools.yaml"), "apt: [git]\n").expect("write org");
        fs::write(org_dir.join("tools.d/10-a.yaml"), "apt: [jq]\n").expect("write org dropin");
        fs::write(user_dir.join("tools.d/20-b.yml"), "apt: [ripgrep]\n")
            .expect("write user dropin");
        fs::write(user_dir.join("tools.local.yaml"), "apt: [vim]\n").expect("write local");

        let found = discover_overlay_files(&base, LayerKind::Tools, Some(&org_dir))
            .expect("discover overlays");
        assert_eq!(found.len(), 4);
        assert!(found[0].ends_with("org/tools.yaml"));
        assert!(found[1].ends_with("org/tools.d/10-a.yaml"));
        assert!(found[2].ends_with("user/tools.d/20-b.yml"));
        assert!(found[3].ends_with("user/tools.local.yaml"));

        let merged = load_layered_yaml(&base, &found, merge_tools_values).expect("load layered");
        assert_eq!(
            merged["apt"],
            serde_json::json!(["curl", "git", "jq", "ripgrep", "vim"])
        );

        let cyc_a = root.join("a.yaml");
        let cyc_b = root.join("b.yaml");
        fs::write(&cyc_a, "extends: b.yaml\napt: [a]\n").expect("write a");
        fs::write(&cyc_b, "extends: a.yaml\napt: [b]\n").expect("write b");
        assert!(
            load_yaml_with_extends(&cyc_a, merge_tools_values)
                .expect_err("must detect cycle")
                .contains("circular extends")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_merge_policy_mcp_servers_add_override_and_remove() {
        let base = parse_yaml(
            r#"
version: 1
mcp_servers:
  github:
    transport: http
    url: https://api.githubcopilot.com/mcp/
    readonly: false
    headers:
      X-MCP-Toolsets: repos,issues
      X-Drop-Me: "1"
    auth:
      mode: github_oauth2
  obsolete:
    transport: http
    url: https://old.example.com/mcp
"#,
        )
        .expect("parse base");
        let ov = parse_yaml(
            r#"
mcp_servers:
  github:
    readonly: true
    headers:
      X-MCP-Toolsets: repos,pull_requests
      X-Drop-Me: null
    auth:
      secret_key: CUSTOM_GH_TOKEN
  local_api:
    transport: http
    url: http://127.0.0.1:8088/mcp
    allow_private: true
  obsolete: null
"#,
        )
        .expect("parse overlay");
        let merged = merge_policy_values(base, ov).expect("merge mcp_servers");
        assert_eq!(merged["mcp_servers"]["github"]["readonly"], true);
        assert_eq!(
            merged["mcp_servers"]["github"]["url"],
            "https://api.githubcopilot.com/mcp/"
        );
        assert_eq!(
            merged["mcp_servers"]["github"]["headers"],
            serde_json::json!({"X-MCP-Toolsets": "repos,pull_requests"})
        );
        assert_eq!(
            merged["mcp_servers"]["github"]["auth"]["mode"],
            "github_oauth2"
        );
        assert_eq!(
            merged["mcp_servers"]["github"]["auth"]["secret_key"],
            "CUSTOM_GH_TOKEN"
        );
        assert_eq!(merged["mcp_servers"]["local_api"]["allow_private"], true);
        assert!(merged["mcp_servers"].get("obsolete").is_none());
    }

    #[test]
    fn test_merge_policy_mcp_isolation_partial_and_reset() {
        let base = parse_yaml(
            r#"
version: 1
mcp_servers:
  ollama:
    transport: stdio
    command: ~/.claude/mcp/ollama/.venv/bin/python3
    args: [~/.claude/mcp/ollama/mcp-server.py]
    isolation:
      mode: os
      fs_ro: [~/.claude/mcp/ollama]
      allow_loopback: true
      allow_tcp_ports: [11434]
"#,
        )
        .expect("parse base");
        let ov_partial = parse_yaml(
            r#"
mcp_servers:
  ollama:
    isolation:
      mode: host
      allow_tcp_ports: null
"#,
        )
        .expect("parse partial");
        let merged = merge_policy_values(base.clone(), ov_partial).expect("merge partial");
        assert_eq!(
            merged["mcp_servers"]["ollama"]["command"],
            "~/.claude/mcp/ollama/.venv/bin/python3"
        );
        assert_eq!(merged["mcp_servers"]["ollama"]["isolation"]["mode"], "host");
        assert_eq!(
            merged["mcp_servers"]["ollama"]["isolation"]["fs_ro"],
            serde_json::json!(["~/.claude/mcp/ollama"])
        );
        assert!(
            merged["mcp_servers"]["ollama"]["isolation"]
                .get("allow_tcp_ports")
                .is_none()
        );

        let ov_reset = parse_yaml(
            r#"
mcp_servers:
  ollama:
    isolation: null
"#,
        )
        .expect("parse reset");
        let reset = merge_policy_values(base, ov_reset).expect("merge reset");
        assert!(reset["mcp_servers"]["ollama"].get("isolation").is_none());
    }

    #[test]
    fn test_merge_policy_kubernetes_contexts_override_and_remove() {
        let base = parse_yaml(
            r#"
version: 1
kubernetes:
  enabled: true
  default_access: deny
  contexts:
    "*alpha*": read_write
    "*gamma*": read_only
    "old-ctx": read_only
"#,
        )
        .expect("parse base");
        let ov = parse_yaml(
            r#"
kubernetes:
  deny_secrets_on_readonly: true
  contexts:
    "*gamma*": deny
    "old-ctx": null
    "local-*": read_write
"#,
        )
        .expect("parse overlay");
        let merged = merge_policy_values(base.clone(), ov).expect("merge kube");
        assert_eq!(merged["kubernetes"]["enabled"], true);
        assert_eq!(merged["kubernetes"]["deny_secrets_on_readonly"], true);
        assert_eq!(merged["kubernetes"]["contexts"]["*alpha*"], "read_write");
        assert_eq!(merged["kubernetes"]["contexts"]["*gamma*"], "deny");
        assert_eq!(merged["kubernetes"]["contexts"]["local-*"], "read_write");
        assert!(merged["kubernetes"]["contexts"].get("old-ctx").is_none());

        let ov_replace = parse_yaml(
            r#"
kubernetes:
  contexts:
    replace: true
    "only-alpha": read_write
"#,
        )
        .expect("parse replace");
        let replaced = merge_policy_values(base, ov_replace).expect("replace contexts");
        assert_eq!(
            replaced["kubernetes"]["contexts"],
            serde_json::json!({ "only-alpha": "read_write" })
        );
    }

    #[test]
    fn test_merge_policy_orca_bot_dedup_and_replace() {
        let base = parse_yaml(
            r#"
version: 1
orca_bot:
  enabled: true
  allow_bot_mcps: true
  allow_methods:
    - "status.get"
    - "bots.*"
  deny_methods:
    - "terminal.*"
"#,
        )
        .expect("parse base");
        let ov = parse_yaml(
            r#"
orca_bot:
  allow_methods:
    - "bots.*"
    - "slack.*"
  deny_methods:
    - "computer.*"
  allow_mcp_ids:
    - "slack-*"
    - "slack-*"
"#,
        )
        .expect("parse overlay");
        let merged = merge_policy_values(base.clone(), ov).expect("merge orca_bot");
        assert_eq!(merged["orca_bot"]["enabled"], true);
        assert_eq!(merged["orca_bot"]["allow_bot_mcps"], true);
        assert_eq!(
            merged["orca_bot"]["allow_methods"],
            serde_json::json!(["status.get", "bots.*", "slack.*"])
        );
        assert_eq!(
            merged["orca_bot"]["deny_methods"],
            serde_json::json!(["terminal.*", "computer.*"])
        );
        assert_eq!(
            merged["orca_bot"]["allow_mcp_ids"],
            serde_json::json!(["slack-*"])
        );

        let ov_replace = parse_yaml(
            r#"
orca_bot:
  replace: true
  enabled: true
  allow_bot_mcps: false
  allow_methods:
    - "status.get"
    - "status.get"
"#,
        )
        .expect("parse replace");
        let replaced = merge_policy_values(base, ov_replace).expect("replace orca_bot");
        assert_eq!(replaced["orca_bot"]["allow_bot_mcps"], false);
        assert_eq!(
            replaced["orca_bot"]["allow_methods"],
            serde_json::json!(["status.get"])
        );
        assert!(replaced["orca_bot"].get("deny_methods").is_none());
    }

    #[test]
    fn test_discover_overlay_files_respects_disable_plugins_flag() {
        let root = temp_dir("plugins-flag");
        let cache = root.join("cache");
        let gshell_cache = cache.join("gshell");
        fs::create_dir_all(&gshell_cache).expect("mkdir cache");
        fs::write(
            gshell_cache.join("flags.json"),
            r#"{"flags":{"gshell.disable-plugins":true}}"#,
        )
        .expect("write flags");

        let org_dir = root.join("org");
        let user_dir = root.join("user");
        fs::create_dir_all(org_dir.join("policy.d")).expect("mkdir org");
        fs::create_dir_all(user_dir.join("policy.d")).expect("mkdir user");
        let base = user_dir.join("agent-policy.yaml");
        fs::write(&base, "version: 1\n").expect("write base");
        fs::write(
            user_dir.join("policy.d/10-profile-keep.yaml"),
            "version: 1\n",
        )
        .expect("write 10-profile");
        fs::write(
            user_dir.join("policy.d/15-profile-skip.yaml"),
            "version: 1\n",
        )
        .expect("write 15-profile");
        fs::write(
            user_dir.join("policy.d/30-plugin-skip.yaml"),
            "version: 1\n",
        )
        .expect("write 30-plugin");
        fs::write(
            user_dir.join("policy.d/50-windows-host.yaml"),
            "version: 1\n",
        )
        .expect("write 50-windows");
        fs::write(
            user_dir.join("policy.d/90-mcp-overrides.yaml"),
            "version: 1\n",
        )
        .expect("write 90-mcp");

        let prev = env::var_os("XDG_CACHE_HOME");
        #[allow(unsafe_code)] // Test-scoped env var override in Rust 2024.
        unsafe {
            env::set_var("XDG_CACHE_HOME", &cache);
        }
        let found =
            discover_overlay_files(&base, LayerKind::Policy, Some(&org_dir)).expect("discover");
        #[allow(unsafe_code)] // Restore test-scoped env var override in Rust 2024.
        match prev {
            Some(v) => unsafe { env::set_var("XDG_CACHE_HOME", v) },
            None => unsafe { env::remove_var("XDG_CACHE_HOME") },
        }

        let names: Vec<String> = found
            .iter()
            .filter_map(|p| p.file_name().and_then(|s| s.to_str()).map(String::from))
            .collect();
        assert_eq!(
            names,
            vec![
                "10-profile-keep.yaml",
                "50-windows-host.yaml",
                "90-mcp-overrides.yaml"
            ]
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_merge_policy_git_credentials_dedup_and_replace() {
        let base = parse_yaml(
            r#"
version: 1
git_credentials:
  enabled: true
  allow_hosts:
    - "github.com"
    - "gist.github.com"
  deny_hosts:
    - "blocked.example"
  allow_host_git_credential_fill: false
"#,
        )
        .expect("parse base");
        let ov = parse_yaml(
            r#"
git_credentials:
  allow_hosts:
    - "github.com"
    - "git.corp.example"
  deny_hosts:
    - "evil.example"
    - "evil.example"
"#,
        )
        .expect("parse overlay");
        let merged = merge_policy_values(base.clone(), ov).expect("merge git_credentials");
        assert_eq!(
            merged["git_credentials"]["allow_hosts"],
            serde_json::json!(["github.com", "gist.github.com", "git.corp.example"])
        );
        assert_eq!(
            merged["git_credentials"]["deny_hosts"],
            serde_json::json!(["blocked.example", "evil.example"])
        );

        let ov_replace = parse_yaml(
            r#"
git_credentials:
  replace: true
  enabled: true
  allow_hosts:
    - "github.com"
    - "github.com"
"#,
        )
        .expect("parse replace");
        let replaced = merge_policy_values(base, ov_replace).expect("replace git_credentials");
        assert_eq!(
            replaced["git_credentials"]["allow_hosts"],
            serde_json::json!(["github.com"])
        );
        assert!(replaced["git_credentials"].get("deny_hosts").is_none());
    }

    #[test]
    fn test_merge_policy_playwright_dedup_and_replace() {
        let base = parse_yaml(
            r#"
version: 1
playwright:
  enabled: true
  allow_cidrs:
    - "127.0.0.0/8"
  allow_fqdns:
    - "localhost"
  allow_ports:
    - 80
    - 443
  deny_cidrs:
    - "169.254.0.0/16"
"#,
        )
        .expect("parse base");
        let ov = parse_yaml(
            r#"
playwright:
  allow_cidrs:
    - "127.0.0.0/8"
    - "::1/128"
  allow_fqdns:
    - "*.app.local"
  allow_ports:
    - 443
    - 3000
  deny_cidrs:
    - "10.0.0.0/8"
"#,
        )
        .expect("parse overlay");
        let merged = merge_policy_values(base.clone(), ov).expect("merge playwright");
        assert_eq!(
            merged["playwright"]["allow_cidrs"],
            serde_json::json!(["127.0.0.0/8", "::1/128"])
        );
        assert_eq!(
            merged["playwright"]["allow_fqdns"],
            serde_json::json!(["localhost", "*.app.local"])
        );
        assert_eq!(
            merged["playwright"]["allow_ports"],
            serde_json::json!([80, 443, 3000])
        );
        assert_eq!(
            merged["playwright"]["deny_cidrs"],
            serde_json::json!(["169.254.0.0/16", "10.0.0.0/8"])
        );

        let ov_replace = parse_yaml(
            r#"
playwright:
  replace: true
  enabled: true
  allow_fqdns:
    - "localhost"
    - "localhost"
"#,
        )
        .expect("parse replace");
        let replaced = merge_policy_values(base, ov_replace).expect("replace playwright");
        assert_eq!(
            replaced["playwright"]["allow_fqdns"],
            serde_json::json!(["localhost"])
        );
        assert!(replaced["playwright"].get("deny_cidrs").is_none());
    }
}
