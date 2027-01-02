//! Durable on-disk state for `penguin-ai-sandbox`: cached policy/sync state,
//! bounded audit queue, and sandbox inventory.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::error::AiSandboxError;
#[cfg(any(unix, test))]
use crate::policy::validate_sandbox_id;
use crate::policy::{EffectivePolicy, OrcaMetadata, sanitize_unsafe_chars};
use crate::policy::{is_unsafe_char, parse_iso8601_utc_secs};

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

/// Default ceiling on the bytes the audit queue holds.
pub const DEFAULT_AUDIT_QUEUE_MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_EVENT_HOST: usize = 255;
const MAX_EVENT_REASON: usize = 255;
const MAX_EVENT_RULE: usize = 300;
const MAX_EVENT_BINARY: usize = 4096;
#[cfg(any(unix, test))]
/// How far ahead of this machine's clock a timestamp may be.
const MAX_CLOCK_SKEW_SECS: i64 = 24 * 60 * 60;

#[cfg(any(unix, test))]
/// Parses a timestamp with offset that is at most 24 hours in the future.
pub(crate) fn valid_timestamp(text: &str) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    parse_iso8601_utc_secs(text).is_some_and(|t| t <= now + MAX_CLOCK_SKEW_SECS)
}

#[cfg(any(unix, test))]
fn is_canonical_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        })
}

#[cfg(any(unix, test))]
/// Checks an event supplied over IPC. Events the proxy creates are bounded
/// with [`bound_audit_strings`] so they pass the same rules.
pub(crate) fn validate_audit_event(event: &AuditEvent) -> Result<(), &'static str> {
    let text = |value: &Option<String>, max: usize| {
        value
            .as_deref()
            .is_none_or(|v| v.len() <= max && !v.chars().any(is_unsafe_char))
    };
    if !is_canonical_uuid(&event.event_id) {
        Err("event_id")
    } else if !valid_timestamp(&event.occurred_at) {
        Err("occurred_at")
    } else if !validate_sandbox_id(&event.sandbox_id) {
        Err("sandbox_id")
    } else if event.port == 0 {
        Err("port")
    } else if !text(&event.host, MAX_EVENT_HOST) {
        Err("host")
    } else if !text(&event.reason, MAX_EVENT_REASON) {
        Err("reason")
    } else if !text(&event.binary_path, MAX_EVENT_BINARY) {
        Err("binary_path")
    } else if !text(&event.matched_rule, MAX_EVENT_RULE) {
        Err("matched_rule")
    } else {
        Ok(())
    }
}

/// Replaces unsafe characters and truncates every free-text field.
pub(crate) fn bound_audit_strings(event: &mut AuditEvent) {
    let bound = |value: &mut Option<String>, max: usize| {
        if let Some(v) = value {
            // Cut by bytes first, on a character boundary.
            let mut clean = sanitize_unsafe_chars(v, max);
            while clean.len() > max {
                clean.pop();
            }
            *v = clean;
        }
    };
    bound(&mut event.host, MAX_EVENT_HOST);
    bound(&mut event.reason, MAX_EVENT_REASON);
    bound(&mut event.binary_path, MAX_EVENT_BINARY);
    bound(&mut event.matched_rule, MAX_EVENT_RULE);
}

/// Persisted metadata for the append-only audit queue.
#[derive(Debug, Default, Serialize, Deserialize)]
struct AuditMetaDisk {
    dropped: u32,
    /// Set once the previous metadata was damaged: an unknown number of
    /// events may have been lost without being counted.
    #[serde(default)]
    loss_unknown: bool,
}

/// Bounded on-disk audit event queue that survives daemon restarts.
///
/// Uses an append-only JSONL log (`audit_queue.jsonl`) for O(1) `push`
/// operations. Compacts only when the event or byte ceiling is reached,
/// evicting a block of the oldest events at once, and when load trims or
/// skips lines.
#[derive(Debug)]
pub struct AuditQueue {
    log_path: PathBuf,
    meta_path: PathBuf,
    capacity: usize,
    max_bytes: usize,
    events: VecDeque<Queued>,
    bytes: usize,
    /// Shared with the egress proxies, which count events they cannot hand
    /// over.
    dropped: Arc<AtomicU64>,
    loss_unknown: bool,
}

/// One queued event.
#[derive(Debug)]
struct Queued {
    event: AuditEvent,
    /// Size of its log line.
    len: usize,
    /// The user whose share of the queue it takes, where known.
    owner: Option<u32>,
}

fn line_len(event: &AuditEvent) -> Result<usize, AiSandboxError> {
    Ok(serde_json::to_vec(event)?.len() + 1)
}

impl AuditQueue {
    /// Loads the audit queue from `dir/audit_queue.jsonl` and `dir/audit_meta.json`
    /// with the default byte ceiling.
    pub fn load(dir: &Path, capacity: usize) -> Result<Self, AiSandboxError> {
        Self::load_bounded(dir, capacity, DEFAULT_AUDIT_QUEUE_MAX_BYTES)
    }

    /// [`Self::load`] with a caller-chosen byte ceiling.
    pub fn load_bounded(
        dir: &Path,
        capacity: usize,
        max_bytes: usize,
    ) -> Result<Self, AiSandboxError> {
        let cap = capacity.max(1);
        let log_path = dir.join("audit_queue.jsonl");
        let meta_path = dir.join("audit_meta.json");

        let mut rewrite = false;
        let meta: AuditMetaDisk = match fs::read(&meta_path) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(meta) => meta,
                Err(err) => {
                    // Losing a counter is not losing policy: keep the damaged
                    // file for inspection and record that loss is unknown.
                    let aside = dir.join("audit_meta.json.corrupt");
                    tracing::warn!(error = %err, "audit metadata is corrupt; setting it aside");
                    fs::rename(&meta_path, aside)?;
                    rewrite = true;
                    AuditMetaDisk {
                        dropped: 0,
                        loss_unknown: true,
                    }
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => AuditMetaDisk::default(),
            Err(e) => return Err(e.into()),
        };

        let mut queue = Self {
            log_path,
            meta_path,
            capacity: cap,
            max_bytes,
            events: VecDeque::new(),
            bytes: 0,
            dropped: Arc::new(AtomicU64::new(u64::from(meta.dropped))),
            loss_unknown: meta.loss_unknown,
        };

        if queue.log_path.exists() {
            for line in fs::read(&queue.log_path)?.split(|b| *b == b'\n') {
                if line.trim_ascii().is_empty() {
                    continue;
                }
                match serde_json::from_slice::<AuditEvent>(line) {
                    Ok(ev) => {
                        let len = line_len(&ev)?;
                        queue.bytes += len;
                        queue.events.push_back(Queued {
                            event: ev,
                            len,
                            owner: None,
                        });
                    }
                    // Unreadable lines are lost events and count as dropped.
                    Err(_) => {
                        queue.add_dropped(1);
                        rewrite = true;
                    }
                }
            }
        }

        while queue.events.len() > cap || queue.bytes > max_bytes {
            queue.evict_oldest();
            rewrite = true;
        }
        if rewrite {
            queue.compact()?;
        }
        Ok(queue)
    }

    fn add_dropped(&self, n: u64) {
        self.dropped.fetch_add(n, Ordering::Relaxed);
    }

    fn evict_oldest(&mut self) {
        if let Some(oldest) = self.events.pop_front() {
            self.bytes -= oldest.len;
            self.add_dropped(1);
        }
    }

    /// Names the owner of each event loaded from disk, which does not record it.
    pub(crate) fn assign_owners(&mut self, owner_of: impl Fn(&str) -> Option<u32>) {
        for queued in &mut self.events {
            queued.owner = owner_of(&queued.event.sandbox_id);
        }
    }

    /// [`Self::push_for`] an event of no particular user.
    pub fn push(&mut self, event: AuditEvent) -> Result<bool, AiSandboxError> {
        self.push_for(None, event)
    }

    /// Drops the oldest events of `owner` when another of `len` bytes would
    /// take that user past three quarters of the queue, so that one user's
    /// flood leaves room for everyone else's events.
    fn hold_to_share(&mut self, owner: u32, len: usize) -> Result<bool, AiSandboxError> {
        let share = |ceiling: usize| (ceiling - ceiling / 4).max(1);
        let (max_count, max_bytes) = (share(self.capacity), share(self.max_bytes));
        // Below both, no user can be over its share.
        if self.events.len() < max_count && self.bytes + len <= max_bytes {
            return Ok(false);
        }
        let own = self.events.iter().filter(|q| q.owner == Some(owner));
        let (mut count, mut bytes) = own.fold((0, 0), |(n, b), q| (n + 1, b + q.len));
        if count < max_count && bytes + len <= max_bytes {
            return Ok(false);
        }
        // A block at once, so the log is rewritten once per block.
        let keep_count = max_count.saturating_sub((max_count / 10).max(1));
        let keep_bytes = (max_bytes - max_bytes / 10).saturating_sub(len);
        let mut dropped = 0;
        self.events.retain(|q| {
            let go = q.owner == Some(owner) && (count > keep_count || bytes > keep_bytes);
            if go {
                count -= 1;
                bytes -= q.len;
                self.bytes -= q.len;
                dropped += 1;
            }
            !go
        });
        self.add_dropped(dropped);
        self.compact()?;
        Ok(dropped > 0)
    }

    /// Appends `event` of the user `owner` in O(1) time, evicting the oldest
    /// events (and compacting) only at a ceiling. Returns `true` if an event
    /// was dropped.
    pub(crate) fn push_for(
        &mut self,
        owner: Option<u32>,
        event: AuditEvent,
    ) -> Result<bool, AiSandboxError> {
        let len = line_len(&event)?;
        if len > self.max_bytes {
            self.add_dropped(1);
            return Ok(true);
        }
        let trimmed = match owner {
            Some(owner) => self.hold_to_share(owner, len)?,
            None => false,
        };
        let over_count = self.events.len() >= self.capacity;
        let over_bytes = self.bytes + len > self.max_bytes;
        if over_count || over_bytes {
            // Evict a block of the oldest events so the full-log rewrite below
            // happens once per block rather than once per event.
            let keep = if over_count {
                self.events
                    .len()
                    .saturating_sub((self.capacity / 10).max(1))
            } else {
                self.events.len()
            };
            let target = if over_bytes {
                (self.max_bytes - self.max_bytes / 10).saturating_sub(len)
            } else {
                self.max_bytes
            };
            while !self.events.is_empty() && (self.events.len() > keep || self.bytes > target) {
                self.evict_oldest();
            }
            self.bytes += len;
            self.events.push_back(Queued { event, len, owner });
            if let Err(err) = self.compact() {
                // The caller is told it was not stored, so it must not be.
                self.events.pop_back();
                self.bytes -= len;
                return Err(err);
            }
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
        self.bytes += len;
        self.events.push_back(Queued { event, len, owner });
        Ok(trimmed)
    }

    /// Whether `event` is small enough to be queued at all.
    pub(crate) fn takes(&self, event: &AuditEvent) -> bool {
        line_len(event).is_ok_and(|len| len <= self.max_bytes)
    }

    /// Counts one event that could not be stored.
    pub fn record_lost(&mut self) {
        self.add_dropped(1);
    }

    /// The dropped-event counter, for producers that lose events before they
    /// reach the queue.
    pub fn drop_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.dropped)
    }

    /// `true` when damaged metadata left an unknown number of losses.
    pub fn loss_unknown(&self) -> bool {
        self.loss_unknown
    }

    /// Persists the dropped count and loss marker.
    pub fn flush(&self) -> Result<(), AiSandboxError> {
        let meta = serde_json::to_vec(&AuditMetaDisk {
            dropped: self.dropped(),
            loss_unknown: self.loss_unknown,
        })?;
        write_atomic_private(&self.meta_path, &meta)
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
        for Queued { event: ev, len, .. } in &self.events {
            if batch.len() >= max_events.min(MAX_AUDIT_BATCH_EVENTS) {
                break;
            }
            let item_bytes = len + 1;
            if !batch.is_empty() && approx_bytes + item_bytes > max_bytes {
                break;
            }
            approx_bytes += item_bytes;
            batch.push(ev.clone());
        }
        (batch, self.dropped())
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
        self.dropped.load(Ordering::Relaxed).min(i32::MAX as u64) as u32
    }

    /// Returns recent audit events strictly owned by `owner_uid`, most recent
    /// first, optionally filtered to `sandbox_id`. `limit` is clamped to
    /// `<= 1000` (0 selects the default of 100).
    pub fn recent_for_uid(
        &self,
        owner_uid: u32,
        sandbox_id: Option<&str>,
        limit: usize,
    ) -> Vec<AuditEvent> {
        let cap = if limit == 0 { 100 } else { limit.min(1000) };
        self.events
            .iter()
            .rev()
            .filter(|q| q.owner == Some(owner_uid))
            .filter(|q| sandbox_id.is_none_or(|sid| q.event.sandbox_id == sid))
            .take(cap)
            .map(|q| q.event.clone())
            .collect()
    }

    fn compact(&self) -> Result<(), AiSandboxError> {
        let mut buf = Vec::new();
        for Queued { event: ev, .. } in &self.events {
            let line = serde_json::to_vec(ev)?;
            buf.extend_from_slice(&line);
            buf.push(b'\n');
        }
        write_atomic_private(&self.log_path, &buf)?;
        self.flush()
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
    /// Boot of the machine the sandbox was registered in, where known.
    #[serde(default)]
    pub boot_id: Option<String>,
    /// Set when the daemon saw `pid` alive at registration, so that its
    /// absence later means the process ended.
    #[serde(default)]
    pub pid_seen: bool,
    /// When `pid` started, where the system says (Linux: clock ticks since
    /// boot). A process with this `pid` that started at another time is a
    /// different one.
    #[serde(default)]
    pub pid_started: Option<u64>,
    /// Optional human-readable session name.
    #[serde(default)]
    pub name: Option<String>,
    /// Optional workspace directory path.
    #[serde(default)]
    pub workdir: Option<String>,
    /// Optional Orca UI association metadata (sanitized).
    #[serde(default)]
    pub orca: Option<OrcaMetadata>,
    /// Optional `gshell` client version string.
    #[serde(default)]
    pub gshell_version: Option<String>,
    /// Optional guest rootfs/image fingerprint.
    #[serde(default)]
    pub guest_fingerprint: Option<String>,
    /// Optional enabled sandbox feature tags.
    #[serde(default)]
    pub features: Vec<String>,
}

const MAX_RECORD_NAME_BYTES: usize = 255;
const MAX_RECORD_WORKDIR_BYTES: usize = 4096;
const MAX_RECORD_TAG_BYTES: usize = 128;
const MAX_RECORD_FEATURES: usize = 64;

/// Sanitizes optional metadata fields on a [`SandboxRecord`] before storage.
pub(crate) fn sanitize_record(rec: &mut SandboxRecord) {
    let clean = |v: &mut Option<String>, max: usize| {
        *v = v
            .take()
            .filter(|s| !s.is_empty() && s.len() <= max && !s.chars().any(is_unsafe_char));
    };
    clean(&mut rec.name, MAX_RECORD_NAME_BYTES);
    clean(&mut rec.workdir, MAX_RECORD_WORKDIR_BYTES);
    clean(&mut rec.gshell_version, MAX_RECORD_TAG_BYTES);
    clean(&mut rec.guest_fingerprint, MAX_RECORD_TAG_BYTES);
    rec.orca = rec
        .orca
        .as_ref()
        .map(OrcaMetadata::sanitized)
        .filter(|m| !m.is_empty());
    rec.features.retain(|f| {
        !f.is_empty() && f.len() <= MAX_RECORD_TAG_BYTES && !f.chars().any(is_unsafe_char)
    });
    rec.features.truncate(MAX_RECORD_FEATURES);
}

/// What the system says about a running process. A field is `None` where it
/// does not say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ProcessFacts {
    /// Real UID of the process (Linux).
    pub(crate) uid: Option<u32>,
    /// When it started, in clock ticks since boot (Linux). With the pid this
    /// names one process: a reused pid starts at another time.
    pub(crate) started: Option<u64>,
}

/// State and start time of `pid`.
#[cfg(target_os = "linux")]
fn process_stat(pid: u32) -> Option<(char, u64)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Fields 3 and 22; the name before them may hold spaces and parentheses.
    let mut fields = stat.rsplit_once(')')?.1.split_ascii_whitespace();
    let state = fields.next()?.chars().next()?;
    Some((state, fields.nth(18)?.parse().ok()?))
}

/// The running process `pid`, or `None` if there is none or it has ended and
/// only waits to be collected.
#[cfg(target_os = "linux")]
pub(crate) fn inspect_process(pid: u32) -> Option<ProcessFacts> {
    if !process_exists(pid) {
        return None;
    }
    let Some((state, started)) = process_stat(pid) else {
        return Some(ProcessFacts::default());
    };
    if matches!(state, 'Z' | 'X') {
        return None;
    }
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok();
    let uid = status.as_deref().and_then(|text| {
        let line = text.lines().find_map(|l| l.strip_prefix("Uid:"))?;
        line.split_ascii_whitespace().next()?.parse().ok()
    });
    // The pid may have changed hands between the two reads.
    let same = process_stat(pid).is_some_and(|(_, again)| again == started);
    Some(ProcessFacts {
        uid: uid.filter(|_| same),
        started: Some(started),
    })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn inspect_process(pid: u32) -> Option<ProcessFacts> {
    process_exists(pid).then(ProcessFacts::default)
}

/// This boot of the machine, where the system names it (Linux).
pub(crate) fn current_boot_id() -> Option<String> {
    let id = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Some(id.trim().to_string()).filter(|id| !id.is_empty())
}

/// Whether process `pid` exists. Anything but "no such process" counts as
/// existing, including a process of another user or a reused pid.
#[cfg(unix)]
fn process_exists(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    pid > 0
        && nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None)
            != Err(nix::errno::Errno::ESRCH)
}

#[cfg(not(unix))]
fn process_exists(pid: u32) -> bool {
    pid > 0
}

/// Stopped sandbox records kept for listing.
const MAX_STOPPED_RECORDS: usize = 100;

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
        let mut inv: Self = serde_json::from_slice(&bytes)?;
        inv.prune_stopped(MAX_STOPPED_RECORDS);
        Ok(inv)
    }

    /// Persists inventory atomically to `dir/sandboxes.json`.
    pub fn save(&self, dir: &Path) -> Result<(), AiSandboxError> {
        let path = dir.join("sandboxes.json");
        let mut sanitized = Self::default();
        for (id, rec) in &self.entries {
            let mut copy = rec.clone();
            sanitize_record(&mut copy);
            sanitized.entries.insert(id.clone(), copy);
        }
        let bytes = serde_json::to_vec_pretty(&sanitized)?;
        write_atomic_private(&path, &bytes)
    }

    /// Inserts or updates a sandbox record after sanitizing optional metadata.
    pub fn upsert(&mut self, mut record: SandboxRecord) {
        sanitize_record(&mut record);
        self.entries.insert(record.sandbox_id.clone(), record);
    }

    /// Marks a sandbox as `"stopped"` and clears `pending_stop`.
    pub fn mark_stopped(&mut self, sandbox_id: &str) -> bool {
        if let Some(rec) = self.entries.get_mut(sandbox_id) {
            rec.state = "stopped".to_string();
            rec.pending_stop = false;
            self.prune_stopped(MAX_STOPPED_RECORDS);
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

    /// Moves every running record to `"stopping"`: nothing enforces its egress
    /// any more, and only its owner can confirm that it ended. Returns whether
    /// anything changed.
    pub fn recover(&mut self) -> bool {
        let mut changed = false;
        for rec in self.entries.values_mut() {
            if rec.state == "running" {
                rec.state = "stopping".to_string();
                rec.pending_stop = true;
                changed = true;
            }
        }
        changed
    }

    /// Marks stopped every sandbox proven to have ended: it was registered in
    /// another boot, or a process once seen alive is gone, or its pid now
    /// belongs to a process that started at another time (or, for a record
    /// without a start time, to another user). Returns their ids.
    ///
    /// Only another boot proves that nothing of the sandbox is left. In the
    /// other cases it keeps `pending_stop` until its owner confirms the end.
    pub(crate) fn reap(
        &mut self,
        boot_id: Option<&str>,
        inspect: impl Fn(u32) -> Option<ProcessFacts>,
    ) -> Vec<String> {
        let ended: Vec<(String, bool)> = self
            .entries
            .values()
            .filter(|rec| rec.state != "stopped")
            .filter_map(|rec| {
                let rebooted = matches!(
                    (rec.boot_id.as_deref(), boot_id),
                    (Some(then), Some(now)) if then != now
                );
                let gone = |pid: u32| match inspect(pid) {
                    None => true,
                    Some(now) => match (rec.pid_started, now.started) {
                        (Some(then), Some(at)) => then != at,
                        (Some(_), None) => false,
                        (None, _) => matches!(
                            (rec.owner_uid, now.uid),
                            (Some(owner), Some(uid)) if owner != uid
                        ),
                    },
                };
                let ended = rebooted || (rec.pid_seen && rec.pid.is_some_and(gone));
                ended.then(|| (rec.sandbox_id.clone(), !rebooted))
            })
            .collect();
        for (id, unconfirmed) in &ended {
            if let Some(rec) = self.entries.get_mut(id) {
                rec.state = "stopped".to_string();
                rec.pending_stop = *unconfirmed;
            }
        }
        self.prune_stopped(MAX_STOPPED_RECORDS);
        ended.into_iter().map(|(id, _)| id).collect()
    }

    /// Forgets all but the `keep` most recently started stopped records. Those
    /// still owed a stop request are counted apart and for each owner, so that
    /// one user cannot push another's out.
    /// Returns whether anything was removed.
    pub fn prune_stopped(&mut self, keep: usize) -> bool {
        let mut stopped: Vec<(&str, &str, Option<Option<u32>>)> = self
            .entries
            .values()
            .filter(|r| r.state == "stopped")
            .map(|r| {
                let owed_to = r.pending_stop.then_some(r.owner_uid);
                (r.started_at.as_str(), r.sandbox_id.as_str(), owed_to)
            })
            .collect();
        // Newest first.
        stopped.sort_unstable_by(|a, b| b.cmp(a));
        let mut kept: HashMap<Option<Option<u32>>, usize> = HashMap::new();
        let excess: Vec<String> = stopped
            .into_iter()
            .filter(|(_, _, owed_to)| {
                let count = kept.entry(*owed_to).or_default();
                *count += 1;
                *count > keep
            })
            .map(|(_, id, _)| id.to_string())
            .collect();
        for id in &excess {
            self.entries.remove(id);
        }
        !excess.is_empty()
    }

    /// Number of `uid`'s sandboxes that are not yet stopped.
    pub fn active_count(&self, uid: u32) -> usize {
        self.entries
            .values()
            .filter(|r| r.owner_uid == Some(uid) && r.state != "stopped")
            .count()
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

    /// Returns only the sandbox records owned by `uid`.
    pub fn list_for_uid(&self, uid: u32) -> Vec<SandboxRecord> {
        self.entries
            .values()
            .filter(|r| r.owner_uid == Some(uid))
            .cloned()
            .collect()
    }

    /// Prunes stopped sandbox records owned by `uid`, never touching running or
    /// stopping sandboxes or records owned by other UIDs.
    ///
    /// Returns `(examined, cleaned, skipped)`.
    pub fn clean_for_uid(
        &mut self,
        uid: u32,
        all: bool,
        max_age_secs: u64,
        now_secs: i64,
    ) -> (usize, usize, usize) {
        let mut examined = 0usize;
        let mut cleaned = 0usize;
        let mut skipped = 0usize;
        let max_age = i64::try_from(max_age_secs).unwrap_or(i64::MAX);
        self.entries.retain(|_, rec| {
            if rec.owner_uid != Some(uid) {
                return true;
            }
            examined += 1;
            if rec.state != "stopped" {
                skipped += 1;
                return true;
            }
            let eligible = if all {
                true
            } else {
                parse_iso8601_utc_secs(&rec.started_at)
                    .is_some_and(|started| now_secs.saturating_sub(started) >= max_age)
            };
            if eligible {
                cleaned += 1;
                false
            } else {
                skipped += 1;
                true
            }
        });
        (examined, cleaned, skipped)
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
    fn only_records_proven_to_have_ended_are_reaped() {
        let record = |id: &str, state: &str, boot: Option<&str>, pid: Option<u32>, seen: bool| {
            SandboxRecord {
                sandbox_id: id.to_string(),
                agent: "claude".to_string(),
                state: state.to_string(),
                started_at: "2026-12-26T10:00:00Z".to_string(),
                pid,
                pending_stop: state == "stopping",
                owner_uid: Some(1),
                boot_id: boot.map(str::to_string),
                pid_seen: seen,
                pid_started: None,
                name: None,
                workdir: None,
                orca: None,
                gshell_version: None,
                guest_fingerprint: None,
                features: Vec::new(),
            }
        };
        let mut inv = SandboxInventory::default();
        // Ended: another boot, or a pid once seen that is gone.
        inv.upsert(record("old-boot", "stopping", Some("a"), Some(7), true));
        inv.upsert(record("gone", "stopping", Some("b"), Some(9), true));
        inv.upsert(record("gone-running", "running", Some("b"), Some(9), true));
        // Not proven: alive, never seen, no pid.
        inv.upsert(record("alive", "stopping", Some("b"), Some(7), true));
        inv.upsert(record("unseen", "stopping", None, Some(9), false));
        inv.upsert(record("no-pid", "stopping", Some("b"), None, false));

        // What the machine says of a pid: its owner and when it started.
        let running = |uid, started| move |_| Some(ProcessFacts { uid, started });
        let unknown = running(None, None);
        let mut reaped = inv.reap(Some("b"), |pid| (pid == 7).then(ProcessFacts::default));
        reaped.sort();
        assert_eq!(reaped, ["gone", "gone-running", "old-boot"]);
        for id in ["alive", "unseen", "no-pid"] {
            assert_eq!(inv.get(id).unwrap().state, "stopping", "{id}");
        }
        // Only another boot needs no stop request.
        assert!(!inv.get("old-boot").unwrap().pending_stop);
        assert!(inv.get("gone").unwrap().pending_stop);
        // With no boot id to compare, a different one proves nothing.
        inv.upsert(record("old-boot", "stopping", Some("a"), Some(7), true));
        assert!(inv.reap(None, unknown).is_empty());
        // A record with neither boot id nor start time: the pid's owner tells.
        assert!(inv.reap(None, running(Some(1), Some(5))).is_empty());
        let mut reaped = inv.reap(None, running(Some(2), Some(5)));
        reaped.sort();
        assert_eq!(reaped, ["alive", "old-boot"]);

        // The pid is in use again, by a process that started at another time.
        let mut same_pid = record("reused", "running", None, Some(7), true);
        same_pid.pid_started = Some(100);
        inv.upsert(same_pid);
        assert!(inv.reap(None, running(None, Some(100))).is_empty());
        // A start time that cannot be read proves nothing.
        assert!(inv.reap(None, unknown).is_empty());
        assert_eq!(inv.reap(None, running(None, Some(101))), ["reused"]);
    }

    #[test]
    fn only_the_newest_stopped_records_are_kept() {
        let dir = TempDir::new().unwrap();
        let mut inv = SandboxInventory::default();
        let record = |n: usize, state: &str| SandboxRecord {
            sandbox_id: format!("s-{n:04}"),
            agent: "claude".to_string(),
            state: state.to_string(),
            started_at: format!("2026-12-26T10:{:02}:{:02}Z", n / 60, n % 60),
            pid: None,
            pending_stop: false,
            owner_uid: Some(1),
            boot_id: None,
            pid_seen: false,
            pid_started: None,
            name: None,
            workdir: None,
            orca: None,
            gshell_version: None,
            guest_fingerprint: None,
            features: Vec::new(),
        };
        for n in 0..MAX_STOPPED_RECORDS + 5 {
            inv.upsert(record(n, "stopped"));
        }
        inv.upsert(record(9000, "stopping"));
        inv.save(dir.path()).unwrap();
        let loaded = SandboxInventory::load(dir.path()).unwrap();
        assert_eq!(loaded.list().len(), MAX_STOPPED_RECORDS + 1);
        assert!(loaded.get("s-0004").is_none());
        assert!(loaded.get("s-0005").is_some());
        assert!(loaded.get("s-9000").is_some());
    }

    #[test]
    fn owed_stop_requests_are_capped_for_each_owner() {
        let mut inv = SandboxInventory::default();
        let record = |id: String, owner: u32, n: usize, owed: bool| SandboxRecord {
            sandbox_id: id,
            agent: "claude".to_string(),
            state: "stopped".to_string(),
            started_at: format!("2026-12-26T10:00:{n:02}Z"),
            pid: None,
            pending_stop: owed,
            owner_uid: Some(owner),
            boot_id: None,
            pid_seen: false,
            pid_started: None,
            name: None,
            workdir: None,
            orca: None,
            gshell_version: None,
            guest_fingerprint: None,
            features: Vec::new(),
        };
        // The quiet user's one record is the oldest of all.
        inv.upsert(record("quiet".to_string(), 2, 0, true));
        for n in 1..=5 {
            inv.upsert(record(format!("busy-{n}"), 1, n, true));
            inv.upsert(record(format!("done-{n}"), 1, n, false));
        }
        assert!(inv.prune_stopped(3));
        let left: Vec<_> = inv.list().iter().map(|r| r.sandbox_id.clone()).collect();
        assert_eq!(
            left,
            [
                "busy-3", "busy-4", "busy-5", "done-3", "done-4", "done-5", "quiet"
            ]
        );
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
    fn one_users_flood_leaves_the_others_events_queued() {
        let event = |sandbox: &str, n: u64| AuditEvent {
            event_id: format!("e-{n}"),
            occurred_at: format!("2026-12-26T10:00:{n:02}Z"),
            sandbox_id: sandbox.to_string(),
            host: None,
            port: 443,
            allowed: true,
            reason: None,
            matched_rule: None,
            binary_path: None,
        };
        let line = line_len(&event("mine", 0)).unwrap();
        // Held by the count, then by the bytes.
        for (capacity, max_bytes) in [(8, 1 << 20), (1000, line * 8)] {
            let dir = TempDir::new().unwrap();
            let mut queue = AuditQueue::load_bounded(dir.path(), capacity, max_bytes).unwrap();
            for n in 0..2 {
                queue.push_for(Some(2), event("mine", n)).unwrap();
            }
            for n in 0..40 {
                queue.push_for(Some(1), event("loud", n)).unwrap();
            }
            let (kept, dropped) = queue.peek_batch();
            let of = |id: &str| kept.iter().filter(|e| e.sandbox_id == id).count();
            assert_eq!(of("mine"), 2, "{capacity}/{max_bytes}: {kept:?}");
            assert!(of("loud") <= 6 && of("loud") >= 4, "{}", of("loud"));
            assert_eq!(dropped as usize, 40 - of("loud"));
            // The newest are the ones kept, and the log holds the same.
            assert_eq!(kept.last().unwrap().occurred_at, "2026-12-26T10:00:39Z");
            let again = AuditQueue::load_bounded(dir.path(), capacity, max_bytes).unwrap();
            assert_eq!(again.len(), queue.len());
        }
    }

    #[test]
    fn loaded_events_count_against_their_owner_again() {
        let dir = TempDir::new().unwrap();
        let event = AuditEvent {
            event_id: "e".to_string(),
            occurred_at: "2026-12-26T10:00:00Z".to_string(),
            sandbox_id: "loud".to_string(),
            host: None,
            port: 443,
            allowed: true,
            reason: None,
            matched_rule: None,
            binary_path: None,
        };
        let mut queue = AuditQueue::load(dir.path(), 8).unwrap();
        for _ in 0..6 {
            queue.push_for(Some(1), event.clone()).unwrap();
        }
        let mut queue = AuditQueue::load(dir.path(), 8).unwrap();
        queue.assign_owners(|_| Some(1));
        assert!(queue.push_for(Some(1), event).unwrap());
        assert!(queue.len() <= 6, "{}", queue.len());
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

    #[test]
    fn a_line_that_is_not_utf8_is_skipped_and_counted() {
        let dir = TempDir::new().unwrap();
        let good =
            serde_json::to_string(&sample_event("00000000-0000-4000-8000-000000000001")).unwrap();
        let mut bytes = b"\xff\xfe garbage\n".to_vec();
        bytes.extend_from_slice(good.as_bytes());
        bytes.push(b'\n');
        std::fs::write(dir.path().join("audit_queue.jsonl"), bytes).unwrap();
        let q = AuditQueue::load(dir.path(), 10).unwrap();
        assert_eq!((q.len(), q.dropped()), (1, 1));
    }

    /// A push that reports failure must not leave the event queued.
    #[test]
    fn an_event_whose_compaction_fails_is_not_queued() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut queue = AuditQueue::load_bounded(dir.path(), 1, 1 << 20).unwrap();
        let event = AuditEvent {
            event_id: "00000000-0000-4000-8000-000000000001".to_string(),
            occurred_at: "2026-12-26T10:00:00Z".to_string(),
            sandbox_id: "s".to_string(),
            host: None,
            port: 443,
            allowed: true,
            reason: None,
            binary_path: None,
            matched_rule: None,
        };
        queue.push(event.clone()).unwrap();
        std::fs::remove_file(&queue.log_path).unwrap();
        std::fs::create_dir(&queue.log_path).unwrap();
        assert!(queue.push(event).is_err());
        assert_eq!(queue.len(), 0, "the older one made room; this one is out");
    }

    #[test]
    fn clean_for_uid_and_recent_for_uid_isolate_owners_and_preserve_running() {
        let dir = TempDir::new().unwrap();
        let make = |id: &str, owner: u32, state: &str, started_at: &str| SandboxRecord {
            sandbox_id: id.to_string(),
            agent: "hermes".to_string(),
            state: state.to_string(),
            started_at: started_at.to_string(),
            pid: None,
            pending_stop: false,
            owner_uid: Some(owner),
            boot_id: None,
            pid_seen: false,
            pid_started: None,
            name: Some("session".to_string()),
            workdir: Some("/work".to_string()),
            orca: Some(OrcaMetadata {
                pane_key: Some("pane-1".to_string()),
                workspace_id: Some("bad\nws".to_string()),
                worktree_id: None,
                tab_id: None,
            }),
            gshell_version: Some("1.0.0".to_string()),
            guest_fingerprint: None,
            features: vec!["persist".to_string(), "bad\x00feat".to_string()],
        };
        let mut inv = SandboxInventory::default();
        inv.upsert(make("u1-run", 1, "running", "2020-01-01T00:00:00Z"));
        inv.upsert(make("u1-old", 1, "stopped", "2020-01-01T00:00:00Z"));
        inv.upsert(make("u1-new", 1, "stopped", "2026-12-26T09:59:00Z"));
        inv.upsert(make("u2-old", 2, "stopped", "2020-01-01T00:00:00Z"));

        // Metadata sanitized on upsert.
        let rec = inv.get("u1-run").unwrap();
        assert_eq!(
            rec.orca.as_ref().unwrap().pane_key.as_deref(),
            Some("pane-1")
        );
        assert!(rec.orca.as_ref().unwrap().workspace_id.is_none());
        assert_eq!(rec.features, vec!["persist".to_string()]);

        let now = parse_iso8601_utc_secs("2026-12-26T10:00:00Z").unwrap();
        assert_eq!(inv.clean_for_uid(1, false, 3600, now), (3, 1, 2));
        assert!(inv.get("u1-old").is_none());
        assert!(inv.get("u1-run").is_some());
        assert!(inv.get("u1-new").is_some());
        assert!(inv.get("u2-old").is_some());

        assert_eq!(inv.clean_for_uid(1, true, 0, now), (2, 1, 1));
        assert!(inv.get("u1-new").is_none());
        assert!(inv.get("u1-run").is_some());
        assert!(inv.get("u2-old").is_some());
        assert_eq!(inv.list_for_uid(1).len(), 1);
        assert_eq!(inv.list_for_uid(2).len(), 1);

        let mut q = AuditQueue::load(dir.path(), 16).unwrap();
        for (owner, sid, idx) in [(1, "u1-run", 1), (2, "u2-old", 2), (1, "u1-other", 3)] {
            let mut ev = sample_event(&format!("00000000-0000-4000-8000-{idx:012}"));
            ev.sandbox_id = sid.to_string();
            q.push_for(Some(owner), ev).unwrap();
        }
        let u1_all = q.recent_for_uid(1, None, 0);
        assert_eq!(u1_all.len(), 2);
        assert_eq!(u1_all[0].sandbox_id, "u1-other");
        let u1_filtered = q.recent_for_uid(1, Some("u1-run"), 10);
        assert_eq!(u1_filtered.len(), 1);
        assert!(q.recent_for_uid(1, Some("u2-old"), 10).is_empty());
        assert_eq!(q.recent_for_uid(1, None, 1).len(), 1);
    }
}
