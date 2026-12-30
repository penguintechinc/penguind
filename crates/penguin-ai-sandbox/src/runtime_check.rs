//! The cached answer to "is the installed gVisor runtime the pinned one?".
//!
//! A full check hashes every runtime file. Its result is reused while the cheap
//! identity (inode, size, mtime, ctime, mode, owner) of those files is
//! unchanged. Anything that cannot be established is a refusal.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::installer::{
    CURRENT_LINK, FileHashes, GVISOR_LINUX_RELEASE, RELEASES_DIR, RuntimeInstallStatus,
    current_linux_pin, current_release, inspect_runtime, linux_status, verify_linux_runtime,
};

/// How long a check may take before it counts as failed.
const CHECK_DEADLINE: Duration = Duration::from_secs(60);
/// A file changed this recently may change again without its timestamps
/// moving, so a check of it is not reused.
const UNSETTLED: Duration = Duration::from_secs(1);

/// The release this build accepts.
#[derive(Debug, Clone)]
pub(crate) struct Pin {
    pub release: &'static str,
    pub archive_sha256: String,
}

/// The compiled-in pin, where this platform has one.
pub(crate) fn compiled_pin() -> Option<Pin> {
    let sha = (std::env::consts::OS == "linux")
        .then(current_linux_pin)
        .flatten()?;
    Some(Pin {
        release: GVISOR_LINUX_RELEASE,
        archive_sha256: sha.to_string(),
    })
}

/// What a file looked like, without reading it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileId {
    path: PathBuf,
    /// `None`: missing or unreadable.
    stat: Option<Stat>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Stat {
    device: u64,
    inode: u64,
    size: u64,
    /// Seconds and nanoseconds.
    modified: (i64, i64),
    /// Seconds and nanoseconds; the creation time where there is no ctime.
    changed: (i64, i64),
    mode: u32,
    owner: u32,
}

#[cfg(unix)]
fn stat(meta: &std::fs::Metadata) -> Stat {
    use std::os::unix::fs::MetadataExt;
    Stat {
        device: meta.dev(),
        inode: meta.ino(),
        size: meta.size(),
        modified: (meta.mtime(), meta.mtime_nsec()),
        changed: (meta.ctime(), meta.ctime_nsec()),
        mode: meta.mode(),
        owner: meta.uid(),
    }
}

#[cfg(not(unix))]
fn stat(meta: &std::fs::Metadata) -> Stat {
    let since_epoch = |time: std::io::Result<SystemTime>| {
        time.ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or((0, 0), |d| {
                (d.as_secs() as i64, i64::from(d.subsec_nanos()))
            })
    };
    Stat {
        size: meta.len(),
        modified: since_epoch(meta.modified()),
        changed: since_epoch(meta.created()),
        ..Stat::default()
    }
}

fn file_id(path: &Path) -> FileId {
    FileId {
        path: path.to_path_buf(),
        stat: std::fs::symlink_metadata(path).ok().map(|m| stat(&m)),
    }
}

/// The identity of everything a check reads.
fn identity(bin_dir: &Path) -> Vec<FileId> {
    let mut ids = vec![
        file_id(bin_dir),
        file_id(&bin_dir.join(RELEASES_DIR)),
        file_id(&bin_dir.join(CURRENT_LINK)),
    ];
    let Some(current) = current_release(bin_dir) else {
        return ids;
    };
    let release = bin_dir.join(current);
    let helpers = release.join("gvisor-bin");
    for dir in [&release, &helpers] {
        ids.push(file_id(dir));
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
            paths.sort();
            ids.extend(paths.iter().map(|p| file_id(p)));
        }
    }
    ids
}

/// Whether every file was last changed long enough ago to trust its identity.
fn settled(ids: &[FileId]) -> bool {
    let Some(limit) = SystemTime::now()
        .checked_sub(UNSETTLED)
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
    else {
        return false;
    };
    let limit = (limit.as_secs() as i64, i64::from(limit.subsec_nanos()));
    ids.iter()
        .filter_map(|id| id.stat.as_ref())
        .all(|s| s.modified < limit && s.changed < limit)
}

#[derive(Default)]
pub(crate) struct Cache {
    /// The last answer, and the files it was given for.
    answer: Option<(Vec<FileId>, RuntimeInstallStatus)>,
    /// What the pinned archive holds: the same for as long as the pin is.
    pinned: Option<FileHashes>,
}

/// Checks the runtime under one directory and remembers the answer.
pub(crate) struct RuntimeCheck {
    bin_dir: PathBuf,
    pin: Option<Pin>,
    /// Held while checking, so that concurrent callers share one hashing.
    pub(crate) cache: Arc<tokio::sync::Mutex<Cache>>,
    /// The latest answer, for readers that must not wait.
    last: Mutex<RuntimeInstallStatus>,
    /// Full checks made.
    pub(crate) full_checks: Arc<AtomicUsize>,
}

/// `status`, refused for `reason`.
fn refused(mut status: RuntimeInstallStatus, reason: &str) -> RuntimeInstallStatus {
    status.installed = false;
    status.sha256 = None;
    status.note = Some(reason.to_string());
    status
}

impl RuntimeCheck {
    pub(crate) fn new(bin_dir: PathBuf, pin: Option<Pin>) -> Self {
        let unchecked = refused(
            RuntimeInstallStatus {
                installed: false,
                binary_name: "runsc".to_string(),
                binary_path: bin_dir.join("current/runsc").display().to_string(),
                version_ref: pin
                    .as_ref()
                    .map_or("unsupported", |p| p.release)
                    .to_string(),
                sha256: None,
                note: None,
            },
            "the gVisor runtime has not been checked yet",
        );
        Self {
            bin_dir,
            pin,
            cache: Arc::default(),
            last: Mutex::new(unchecked),
            full_checks: Arc::default(),
        }
    }

    /// The latest answer.
    pub(crate) fn last(&self) -> RuntimeInstallStatus {
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn record(&self, status: RuntimeInstallStatus) -> RuntimeInstallStatus {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = status.clone();
        status
    }

    /// Checks the runtime now, hashing it again if anything changed. The
    /// caller must hold no lock that other requests need.
    pub(crate) async fn check(&self) -> RuntimeInstallStatus {
        let Some(pin) = self.pin.clone() else {
            // Nothing to hash: this says why the platform has no runtime.
            return self.record(inspect_runtime(&self.bin_dir));
        };
        let checking = async {
            let mut cache = Arc::clone(&self.cache).lock_owned().await;
            let bin_dir = self.bin_dir.clone();
            let full_checks = Arc::clone(&self.full_checks);
            tokio::task::spawn_blocking(move || {
                let mut before = identity(&bin_dir);
                if let Some((seen, status)) = cache.answer.as_ref()
                    && *seen == before
                {
                    return status.clone();
                }
                // Twice: an install may switch releases during the first.
                for _ in 0..2 {
                    full_checks.fetch_add(1, Ordering::SeqCst);
                    let verified = verify_linux_runtime(
                        &bin_dir,
                        pin.release,
                        &pin.archive_sha256,
                        &mut cache.pinned,
                    );
                    let status = linux_status(&bin_dir, pin.release, verified);
                    let after = identity(&bin_dir);
                    if after == before {
                        cache.answer = settled(&before).then(|| (before, status.clone()));
                        return status;
                    }
                    before = after;
                }
                cache.answer = None;
                refused(
                    linux_status(&bin_dir, pin.release, Ok(String::new())),
                    "runtime files changed while being checked",
                )
            })
            .await
        };
        let status = match tokio::time::timeout(CHECK_DEADLINE, checking).await {
            Ok(Ok(status)) => status,
            Ok(Err(err)) => refused(self.last(), &format!("runtime check failed: {err}")),
            Err(_) => refused(self.last(), "runtime check did not finish in time"),
        };
        self.record(status)
    }
}
