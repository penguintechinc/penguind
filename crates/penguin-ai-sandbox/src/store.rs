//! Durable on-disk state for `penguin-ai-sandbox`: cached policy/sync state,
//! bounded audit queue, and sandbox inventory.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::client::{AuditEvent, SandboxStatusItem};
use crate::config::{DEFAULT_MAX_STALE_S, DEFAULT_POLL_INTERVAL_S};
use crate::error::AiSandboxError;
use crate::policy::{EffectivePolicy, sanitize_unsafe_chars};

/// Maximum number of audit events in a single `POST /agent/audit` upload.
pub const MAX_AUDIT_BATCH_EVENTS: usize = 500;
/// Conservative body byte ceiling for `POST /agent/audit` (below 2 MiB).
pub const MAX_AUDIT_BATCH_BYTES: usize = 1_800_000;
/// Maximum number of sandboxes in a `POST /agent/status` snapshot.
pub const MAX_STATUS_SANDBOXES: usize = 200;

/// Persistent state for enrollment, last-known policy, and sync status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedPolicyState {
    /// Whether this machine has enrolled with WaddleAI.
    pub enrolled: bool,
    /// Assigned machine UUID from WaddleAI.
    pub machine_id: Option<String>,
    /// WaddleAI base URL used at enrollment.
    pub server_url: Option<String>,
    /// Policy-only SHA-256 hex digest (`applied_etag`).
    pub etag: Option<String>,
    /// HTTP `ETag` header from the last `200` sync response.
    pub http_etag: Option<String>,
    /// Last good effective policy received from WaddleAI.
    pub policy: Option<EffectivePolicy>,
    /// UNIX epoch seconds of the last successful `200` or `304` sync.
    pub last_sync_epoch_s: Option<i64>,
    /// Poll interval advertised by WaddleAI.
    pub poll_interval_s: u64,
    /// Staleness ceiling advertised by WaddleAI.
    pub max_stale_s: u64,
    /// Set to `true` when WaddleAI returns `410 Machine revoked`.
    pub revoked: bool,
    /// Last error summary (sanitized, max 500 chars).
    pub last_error: Option<String>,
    /// Sandbox IDs with pending stop requests from WaddleAI.
    #[serde(default)]
    pub pending_stops: BTreeSet<String>,
    /// UNIX epoch seconds when the current machine credential expires.
    #[serde(default)]
    pub credential_expires_at_epoch_s: Option<i64>,
}

impl Default for CachedPolicyState {
    fn default() -> Self {
        Self {
            enrolled: false,
            machine_id: None,
            server_url: None,
            etag: None,
            http_etag: None,
            policy: None,
            last_sync_epoch_s: None,
            poll_interval_s: DEFAULT_POLL_INTERVAL_S,
            max_stale_s: DEFAULT_MAX_STALE_S,
            revoked: false,
            last_error: None,
            pending_stops: BTreeSet::new(),
            credential_expires_at_epoch_s: None,
        }
    }
}

impl CachedPolicyState {
    /// Loads cached policy state from `dir/policy_state.json`, or returns default
    /// if the file does not exist yet.
    pub fn load(dir: &Path) -> Result<Self, AiSandboxError> {
        let path = dir.join("policy_state.json");
        if !path.exists() {
            return Ok(Self::default());
        }
        let bytes = fs::read(&path)?;
        let state: Self = serde_json::from_slice(&bytes)?;
        Ok(state)
    }

    /// Atomically persists the state to `dir/policy_state.json` with `0600` perms.
    pub fn save(&self, dir: &Path) -> Result<(), AiSandboxError> {
        let path = dir.join("policy_state.json");
        let bytes = serde_json::to_vec_pretty(self)?;
        write_atomic_private(&path, &bytes)
    }

    /// Returns `true` if `enrolled` and the time since `last_sync_epoch_s`
    /// exceeds `max_stale_s`.
    pub fn is_stale_at(&self, now_epoch_s: i64) -> bool {
        if !self.enrolled {
            return false;
        }
        match self.last_sync_epoch_s {
            Some(last) => now_epoch_s.saturating_sub(last) > self.max_stale_s as i64,
            None => true,
        }
    }

    /// Checks whether a new sandbox may be started at `now_epoch_s`.
    pub fn can_start_new_sandbox(&self, now_epoch_s: i64) -> Result<(), AiSandboxError> {
        if self.revoked {
            return Err(AiSandboxError::Revoked);
        }
        if self.enrolled {
            if self.policy.is_none() {
                return Err(AiSandboxError::Policy(
                    "enrolled machine has no cached policy yet".to_string(),
                ));
            }
            if self.is_stale_at(now_epoch_s) {
                return Err(AiSandboxError::PolicyStale {
                    max_stale_s: self.max_stale_s,
                });
            }
        }
        Ok(())
    }

    /// Sets `last_error`, scrubbing unsafe chars and capping at 500 chars.
    pub fn set_last_error(&mut self, msg: Option<&str>) {
        self.last_error = msg.map(|m| sanitize_unsafe_chars(m, 500));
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
/// operations and compacts only on `ack_batch` or capacity eviction.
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

        let mut meta: AuditMetaDisk = if meta_path.exists() {
            let bytes = fs::read(&meta_path)?;
            serde_json::from_slice(&bytes).unwrap_or_default()
        } else {
            AuditMetaDisk::default()
        };

        let mut events = VecDeque::new();
        if log_path.exists() {
            let raw = fs::read_to_string(&log_path)?;
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(ev) = serde_json::from_str::<AuditEvent>(trimmed) {
                    events.push_back(ev);
                }
            }
        }

        let mut trimmed_any = false;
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
            self.events.pop_front();
            self.dropped = self.dropped.saturating_add(1).min(i32::MAX as u32);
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
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        f.write_all(&line)?;
        self.events.push_back(event);
        Ok(false)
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

    /// Removes `count` acknowledged events from the front, resets `dropped` to
    /// `0` (unless `preserve_dropped` is true, e.g. when discarding a `400`-rejected
    /// malformed batch), and compacts the on-disk log.
    pub fn ack_batch(&mut self, count: usize) -> Result<(), AiSandboxError> {
        let remove_n = count.min(self.events.len());
        for _ in 0..remove_n {
            self.events.pop_front();
        }
        self.dropped = 0;
        self.compact()
    }

    /// Discards `count` permanently-rejected events (`400 Invalid request field`)
    /// so one bad event cannot block the rest of the queue, counting them as dropped.
    pub fn drop_rejected_batch(&mut self, count: usize) -> Result<(), AiSandboxError> {
        let remove_n = count.min(self.events.len());
        for _ in 0..remove_n {
            self.events.pop_front();
            self.dropped = self.dropped.saturating_add(1).min(i32::MAX as u32);
        }
        self.compact()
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
    /// `"running"` or `"stopped"`.
    pub state: String,
    /// ISO-8601 UTC start timestamp.
    pub started_at: String,
    /// Host PID of the sandbox process, if known.
    pub pid: Option<u32>,
    /// Whether WaddleAI or an operator requested a stop.
    pub pending_stop: bool,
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

    /// Flags a running sandbox as `pending_stop = true`.
    pub fn request_stop(&mut self, sandbox_id: &str) -> bool {
        if let Some(rec) = self.entries.get_mut(sandbox_id)
            && rec.state == "running"
        {
            rec.pending_stop = true;
            return true;
        }
        false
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

    /// Builds a `POST /agent/status` snapshot (running sandboxes first, capped
    /// at [`MAX_STATUS_SANDBOXES`]).
    pub fn status_snapshot(&self) -> Vec<SandboxStatusItem> {
        let mut items: Vec<&SandboxRecord> = self.entries.values().collect();
        items.sort_by_key(|r| r.state != "running");
        items
            .into_iter()
            .take(MAX_STATUS_SANDBOXES)
            .map(|r| SandboxStatusItem {
                sandbox_id: r.sandbox_id.clone(),
                agent: r.agent.clone(),
                state: r.state.clone(),
                started_at: r.started_at.clone(),
            })
            .collect()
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
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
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
    fn stale_and_revoked_gates_refuse_new_sandboxes() {
        let mut st = CachedPolicyState::default();
        // Unenrolled (unmanaged) allows starting.
        assert!(st.can_start_new_sandbox(1_000_000).is_ok());

        st.enrolled = true;
        st.policy = Some(EffectivePolicy::default());
        st.last_sync_epoch_s = Some(1_000);
        st.max_stale_s = 604_800;
        assert!(st.can_start_new_sandbox(1_000 + 604_800).is_ok());
        assert!(matches!(
            st.can_start_new_sandbox(1_000 + 604_801),
            Err(AiSandboxError::PolicyStale { .. })
        ));

        st.revoked = true;
        assert!(matches!(
            st.can_start_new_sandbox(1_000),
            Err(AiSandboxError::Revoked)
        ));
    }
}
