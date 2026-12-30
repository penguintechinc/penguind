//! Durable on-disk state for `penguin-ai-sandbox`: cached policy/sync state,
//! bounded audit queue, and sandbox inventory.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::error::AiSandboxError;
use crate::policy::EffectivePolicy;

/// Maximum number of audit events in a single `POST /agent/audit` upload.
pub const MAX_AUDIT_BATCH_EVENTS: usize = 500;
/// Conservative body byte ceiling for `POST /agent/audit` (below 2 MiB).
pub const MAX_AUDIT_BATCH_BYTES: usize = 1_800_000;
/// One egress audit event recorded by the user-side egress proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Canonical lowercase UUID v4.
    pub event_id: String,
    /// ISO-8601 timestamp with offset (`Z` or `±hh:mm`).
    pub occurred_at: String,
    /// Sandbox ID that generated this event.
    pub sandbox_id: String,
    /// Destination host, or `None`.
    pub host: Option<String>,
    /// Destination TCP port (`1..=65535`).
    pub port: u16,
    /// Whether the connection was allowed.
    pub allowed: bool,
    /// Denial or allow reason, or `None`.
    pub reason: Option<String>,
    /// Client binary path from `/proc`, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    /// Matched policy rule, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
}

/// Persistent policy state: the managed flag and the last good managed policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CachedPolicyState {
    /// Set once a managed policy has been accepted from penguind's config.
    /// A managed machine stays managed until an administrator resets it.
    #[serde(default)]
    pub managed: bool,
    /// Legacy enrollment flag from state files written before the direct
    /// WaddleAI connection was removed. Read only, so an old file cannot
    /// silently turn a managed machine into an unmanaged one.
    #[serde(default, rename = "enrolled")]
    pub legacy_enrolled: bool,
    /// Last good managed policy compiled from the config.
    #[serde(default)]
    pub policy: Option<EffectivePolicy>,
    /// `policy_etag` the last good policy was accepted with.
    #[serde(default)]
    pub policy_etag: Option<String>,
    /// Sandbox IDs with pending stop requests.
    #[serde(default)]
    pub pending_stops: BTreeSet<String>,
}

impl CachedPolicyState {
    /// True when this machine is governed by a managed policy (fail closed).
    pub fn is_managed(&self) -> bool {
        self.managed || self.legacy_enrolled
    }

    /// Loads cached policy state from `dir/policy_state.json`, or returns default
    /// if the file does not exist yet.
    pub fn load(dir: &Path) -> Result<Self, AiSandboxError> {
        let path = dir.join("policy_state.json");
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e.into()),
        };
        let state: Self = serde_json::from_slice(&bytes)?;
        Ok(state)
    }

    /// Atomically persists the state to `dir/policy_state.json` with `0600` perms.
    pub fn save(&self, dir: &Path) -> Result<(), AiSandboxError> {
        let path = dir.join("policy_state.json");
        let bytes = serde_json::to_vec_pretty(self)?;
        write_atomic_private(&path, &bytes)
    }
}

/// Persisted metadata for the append-only audit queue.
#[derive(Debug, Default, Serialize, Deserialize)]
struct AuditMetaDisk {
    dropped: u32,
}

/// Bounded on-disk audit event queue that survives daemon restarts.
///
/// Uses an append-only JSONL log (`audit_queue.jsonl`) for O(1) `push`
/// operations. Compacts only when capacity is reached, evicting a block of
/// the oldest events at once, and when load trims or skips lines.
#[derive(Debug)]
pub struct AuditQueue {
    log_path: PathBuf,
    meta_path: PathBuf,
    capacity: usize,
    events: VecDeque<AuditEvent>,
    dropped: u32,
}

impl AuditQueue {
    /// Loads the audit queue from `dir/audit_queue.jsonl` and `dir/audit_meta.json`.
    pub fn load(dir: &Path, capacity: usize) -> Result<Self, AiSandboxError> {
        let cap = capacity.max(1);
        let log_path = dir.join("audit_queue.jsonl");
        let meta_path = dir.join("audit_meta.json");

        // A corrupt meta file is refused: its dropped count cannot be recovered,
        // so silently resetting it would under-report loss.
        let mut meta: AuditMetaDisk = if meta_path.exists() {
            let bytes = fs::read(&meta_path)?;
            serde_json::from_slice(&bytes)?
        } else {
            AuditMetaDisk::default()
        };

        let mut events = VecDeque::new();
        let mut skipped_any = false;
        if log_path.exists() {
            let raw = fs::read_to_string(&log_path)?;
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match serde_json::from_str::<AuditEvent>(trimmed) {
                    Ok(ev) => events.push_back(ev),
                    // Unreadable lines are lost events and count as dropped.
                    Err(_) => {
                        meta.dropped = meta.dropped.saturating_add(1).min(i32::MAX as u32);
                        skipped_any = true;
                    }
                }
            }
        }

        let mut trimmed_any = skipped_any;
        while events.len() > cap {
            events.pop_front();
            meta.dropped = meta.dropped.saturating_add(1).min(i32::MAX as u32);
            trimmed_any = true;
        }

        let queue = Self {
            log_path,
            meta_path,
            capacity: cap,
            events,
            dropped: meta.dropped,
        };
        if trimmed_any {
            queue.compact()?;
        }
        Ok(queue)
    }

    /// Appends `event` in O(1) time, dropping the oldest event (and compacting)
    /// only when at capacity. Returns `true` if an old event was dropped.
    pub fn push(&mut self, event: AuditEvent) -> Result<bool, AiSandboxError> {
        if self.events.len() >= self.capacity {
            // Evict a block of the oldest events so the full-log rewrite below
            // happens once per block rather than once per event.
            let block = (self.capacity / 10).max(1);
            for _ in 0..block {
                if self.events.pop_front().is_some() {
                    self.dropped = self.dropped.saturating_add(1).min(i32::MAX as u32);
                }
            }
            self.events.push_back(event);
            self.compact()?;
            return Ok(true);
        }

        if let Some(parent) = self.log_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut line = serde_json::to_vec(&event)?;
        line.push(b'\n');
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(&line)?;
        self.events.push_back(event);
        Ok(false)
    }

    /// Counts one event that could not be stored.
    pub fn record_lost(&mut self) {
        self.dropped = self.dropped.saturating_add(1).min(i32::MAX as u32);
    }

    /// Returns a batch of up to `MAX_AUDIT_BATCH_EVENTS` fitting within
    /// `MAX_AUDIT_BATCH_BYTES`, along with the current `dropped` counter.
    pub fn peek_batch(&self) -> (Vec<AuditEvent>, u32) {
        self.peek_batch_limited(MAX_AUDIT_BATCH_EVENTS, MAX_AUDIT_BATCH_BYTES)
    }

    /// Returns a batch capped by caller-supplied `max_events` and `max_bytes`
    /// (used to split batches on `413 Payload Too Large`).
    pub fn peek_batch_limited(
        &self,
        max_events: usize,
        max_bytes: usize,
    ) -> (Vec<AuditEvent>, u32) {
        let mut batch = Vec::new();
        let mut approx_bytes = 64usize;
        for ev in &self.events {
            if batch.len() >= max_events.min(MAX_AUDIT_BATCH_EVENTS) {
                break;
            }
            let item_bytes = serde_json::to_vec(ev).map(|v| v.len() + 2).unwrap_or(512);
            if !batch.is_empty() && approx_bytes + item_bytes > max_bytes {
                break;
            }
            approx_bytes += item_bytes;
            batch.push(ev.clone());
        }
        (batch, self.dropped)
    }

    /// Current number of queued events.
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Returns `true` when the queue has no events.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Number of dropped events since the last `200` upload.
    pub fn dropped(&self) -> u32 {
        self.dropped
    }

    fn compact(&self) -> Result<(), AiSandboxError> {
        let mut buf = Vec::new();
        for ev in &self.events {
            let line = serde_json::to_vec(ev)?;
            buf.extend_from_slice(&line);
            buf.push(b'\n');
        }
        write_atomic_private(&self.log_path, &buf)?;
        let meta = serde_json::to_vec(&AuditMetaDisk {
            dropped: self.dropped,
        })?;
        write_atomic_private(&self.meta_path, &meta)
    }
}

/// Tracked sandbox entry in the module's local inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxRecord {
    /// Sandbox ID (`[a-z0-9][a-z0-9._-]{0,127}`).
    pub sandbox_id: String,
    /// Agent profile name (`claude`, `codex`, `agy`, `opencode`, ...).
    pub agent: String,
    /// `"running"`, `"stopping"` (stop requested, proxy closed, end not yet
    /// confirmed) or `"stopped"` (end confirmed by the owning component).
    pub state: String,
    /// ISO-8601 UTC start timestamp.
    pub started_at: String,
    /// Host PID of the sandbox process, if known.
    pub pid: Option<u32>,
    /// Whether WaddleAI or an operator requested a stop.
    pub pending_stop: bool,
    /// Kernel UID of the IPC peer that registered this sandbox. Only that UID
    /// may update, audit or confirm the end of the sandbox.
    #[serde(default)]
    pub owner_uid: Option<u32>,
}

/// In-memory + persisted inventory of sandboxes on this machine.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct SandboxInventory {
    entries: BTreeMap<String, SandboxRecord>,
}

impl SandboxInventory {
    /// Loads inventory from `dir/sandboxes.json` or returns empty.
    pub fn load(dir: &Path) -> Result<Self, AiSandboxError> {
        let path = dir.join("sandboxes.json");
        if !path.exists() {
            return Ok(Self::default());
        }
        let bytes = fs::read(&path)?;
        let inv: Self = serde_json::from_slice(&bytes)?;
        Ok(inv)
    }

    /// Persists inventory atomically to `dir/sandboxes.json`.
    pub fn save(&self, dir: &Path) -> Result<(), AiSandboxError> {
        let path = dir.join("sandboxes.json");
        let bytes = serde_json::to_vec_pretty(self)?;
        write_atomic_private(&path, &bytes)
    }

    /// Inserts or updates a sandbox record.
    pub fn upsert(&mut self, record: SandboxRecord) {
        self.entries.insert(record.sandbox_id.clone(), record);
    }

    /// Marks a sandbox as `"stopped"` and clears `pending_stop`.
    pub fn mark_stopped(&mut self, sandbox_id: &str) -> bool {
        if let Some(rec) = self.entries.get_mut(sandbox_id) {
            rec.state = "stopped".to_string();
            rec.pending_stop = false;
            true
        } else {
            false
        }
    }

    /// Moves a running sandbox to `"stopping"` with `pending_stop = true`.
    /// The sandbox is not `"stopped"` until its owner confirms the end.
    pub fn begin_stop(&mut self, sandbox_id: &str) -> bool {
        if let Some(rec) = self.entries.get_mut(sandbox_id)
            && rec.state == "running"
        {
            rec.state = "stopping".to_string();
            rec.pending_stop = true;
            return true;
        }
        false
    }

    /// Returns the record for `sandbox_id`, if any.
    pub fn get(&self, sandbox_id: &str) -> Option<&SandboxRecord> {
        self.entries.get(sandbox_id)
    }

    /// Returns `true` when `sandbox_id` is tracked and owned by `uid`.
    pub fn is_owned_by(&self, sandbox_id: &str, uid: u32) -> bool {
        self.entries
            .get(sandbox_id)
            .is_some_and(|rec| rec.owner_uid == Some(uid))
    }

    /// Returns all tracked records.
    pub fn list(&self) -> Vec<SandboxRecord> {
        self.entries.values().cloned().collect()
    }

    /// Count of currently running sandboxes.
    pub fn running_count(&self) -> usize {
        self.entries
            .values()
            .filter(|r| r.state == "running")
            .count()
    }
}

/// Writes `bytes` to `path` via a temp file in the same directory and `0600`
/// permissions on Unix.
pub(crate) fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), AiSandboxError> {
    let parent = path
        .parent()
        .ok_or_else(|| AiSandboxError::Config("path has no parent directory".to_string()))?;
    fs::create_dir_all(parent)?;
    let suffix = rand::rng().next_u64();
    let tmp = parent.join(format!(
        ".{}.tmp.{suffix:016x}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("state")
    ));
    {
        let mut f = fs::File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_event(id: &str) -> AuditEvent {
        AuditEvent {
            event_id: id.to_string(),
            occurred_at: "2026-12-26T10:00:00Z".to_string(),
            sandbox_id: "sbx-1".to_string(),
            host: Some("api.github.com".to_string()),
            port: 443,
            allowed: false,
            reason: Some("no_matching_endpoint_rule".to_string()),
            binary_path: None,
            matched_rule: None,
        }
    }

    #[test]
    fn audit_queue_drops_oldest_and_persists_across_reload() {
        let dir = TempDir::new().unwrap();
        let mut q = AuditQueue::load(dir.path(), 2).unwrap();
        assert!(
            !q.push(sample_event("00000000-0000-4000-8000-000000000001"))
                .unwrap()
        );
        assert!(
            !q.push(sample_event("00000000-0000-4000-8000-000000000002"))
                .unwrap()
        );
        assert!(
            q.push(sample_event("00000000-0000-4000-8000-000000000003"))
                .unwrap()
        );
        assert_eq!(q.len(), 2);
        assert_eq!(q.dropped(), 1);

        let reloaded = AuditQueue::load(dir.path(), 2).unwrap();
        let (batch, dropped) = reloaded.peek_batch();
        assert_eq!(dropped, 1);
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].event_id, "00000000-0000-4000-8000-000000000002");
    }

    #[test]
    fn audit_queue_evicts_in_blocks_at_capacity() {
        let dir = TempDir::new().unwrap();
        let mut q = AuditQueue::load(dir.path(), 20).unwrap();
        for i in 1..=20u32 {
            q.push(sample_event(&format!("00000000-0000-4000-8000-{i:012}")))
                .unwrap();
        }
        // One push past capacity evicts a block (capacity / 10 = 2), so the
        // full-log rewrite is amortised over many pushes.
        q.push(sample_event("00000000-0000-4000-8000-000000000021"))
            .unwrap();
        assert_eq!(q.len(), 19);
        assert_eq!(q.dropped(), 2);
    }

    #[test]
    fn audit_queue_counts_corrupt_lines_as_dropped() {
        let dir = TempDir::new().unwrap();
        let good =
            serde_json::to_string(&sample_event("00000000-0000-4000-8000-000000000001")).unwrap();
        fs::write(
            dir.path().join("audit_queue.jsonl"),
            format!("{good}\n{{not json\n"),
        )
        .unwrap();
        let q = AuditQueue::load(dir.path(), 10).unwrap();
        assert_eq!(q.len(), 1);
        assert_eq!(q.dropped(), 1);
    }
}
