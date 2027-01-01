//! The cached answer to "is the installed gVisor runtime the pinned one?".
//!
//! A full check hashes every runtime file. Its result is reused while the cheap
//! identity (inode, size, mtime, ctime, mode, owner) of those files is
//! unchanged. Anything that cannot be established is a refusal.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::error::AiSandboxError;
use crate::installer::{
    CURRENT_LINK, FileHashes, GVISOR_LINUX_RELEASE, RELEASES_DIR, RuntimeInstallStatus,
    current_linux_pin, current_release, inspect_runtime, linux_status, verify_linux_runtime,
};

/// How long a check may take before it counts as failed.
const CHECK_DEADLINE: Duration = Duration::from_secs(60);
/// How long a check that could not be carried out stands before the next
/// request makes another, so that failures cannot be used to burn CPU.
const RETRY_FLOOR: Duration = Duration::from_secs(5);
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
        // The check judges the directory a link leads to, so its mode and
        // owner count too.
        FileId {
            path: bin_dir.to_path_buf(),
            stat: std::fs::metadata(bin_dir).ok().map(|m| stat(&m)),
        },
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
    /// The last pass or mismatch, and the files it was given for.
    answer: Option<(Vec<FileId>, RuntimeInstallStatus)>,
    /// The last check that could not be carried out, and when.
    failed: Option<(Vec<FileId>, RuntimeInstallStatus, Instant)>,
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
    /// Where the archive is unpacked to learn what it holds.
    pub(crate) scratch: PathBuf,
    pub(crate) retry_floor: Duration,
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
            scratch: std::env::temp_dir(),
            retry_floor: RETRY_FLOOR,
            full_checks: Arc::default(),
        }
    }

    /// The release accepted.
    #[cfg(test)]
    pub(crate) fn pin(&self) -> Option<&Pin> {
        self.pin.as_ref()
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
        self.assess(false).await.0
    }

    /// [`Self::check`] that trusts no earlier answer, for right after an
    /// install.
    pub(crate) async fn refresh(&self) -> RuntimeInstallStatus {
        self.assess(true).await.0
    }

    /// The status, and whether it is a finding about the runtime. It is not
    /// when the check could not be carried out: then nothing is known.
    pub(crate) async fn assess(&self, again: bool) -> (RuntimeInstallStatus, bool) {
        let Some(pin) = self.pin.clone() else {
            // Nothing to hash: this says why the platform has no runtime.
            return (self.record(inspect_runtime(&self.bin_dir)), true);
        };
        let checking = async {
            let mut cache = Arc::clone(&self.cache).lock_owned().await;
            let bin_dir = self.bin_dir.clone();
            let (scratch, floor) = (self.scratch.clone(), self.retry_floor);
            let full_checks = Arc::clone(&self.full_checks);
            tokio::task::spawn_blocking(move || {
                if again {
                    cache.answer = None;
                    cache.failed = None;
                }
                let mut before = identity(&bin_dir);
                if let Some((seen, status)) = cache.answer.as_ref()
                    && *seen == before
                {
                    return (status.clone(), true);
                }
                if let Some((seen, status, when)) = cache.failed.as_ref()
                    && *seen == before
                    && when.elapsed() < floor
                {
                    return (status.clone(), false);
                }
                // Twice: an install may switch releases during the first.
                for _ in 0..2 {
                    full_checks.fetch_add(1, Ordering::SeqCst);
                    let verified = verify_linux_runtime(
                        &bin_dir,
                        pin.release,
                        &pin.archive_sha256,
                        &mut cache.pinned,
                        &scratch,
                    );
                    let definite = !matches!(
                        verified,
                        Err(AiSandboxError::Unavailable(_) | AiSandboxError::Storage(_))
                    );
                    let status = linux_status(&bin_dir, pin.release, verified);
                    let after = identity(&bin_dir);
                    if after == before {
                        cache.answer = (definite && settled(&before))
                            .then(|| (before.clone(), status.clone()));
                        cache.failed =
                            (!definite).then(|| (before, status.clone(), Instant::now()));
                        return (status, definite);
                    }
                    before = after;
                }
                cache.answer = None;
                let status = refused(
                    linux_status(&bin_dir, pin.release, Ok(String::new())),
                    "runtime files changed while being checked",
                );
                (status, false)
            })
            .await
        };
        let (status, definite) = match tokio::time::timeout(CHECK_DEADLINE, checking).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(err)) => {
                let why = format!("runtime check failed: {err}");
                (refused(self.last(), &why), false)
            }
            Err(_) => {
                let why = "runtime check did not finish in time";
                (refused(self.last(), why), false)
            }
        };
        (self.record(status), definite)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::installer::test_runtime::{release_dir, seed};

    #[tokio::test]
    async fn a_check_that_could_not_be_made_is_made_again() {
        let dir = tempfile::TempDir::new().unwrap();
        let bin = dir.path().join("bin");
        let mut check = RuntimeCheck::new(bin.clone(), Some(seed(&bin)));
        check.scratch = dir.path().join("scratch");
        let checks = |c: &RuntimeCheck| c.full_checks.load(Ordering::SeqCst);
        // Past the window in which no answer is kept.
        tokio::time::sleep(UNSETTLED + Duration::from_millis(100)).await;

        let (status, definite) = check.assess(false).await;
        assert!(!status.installed && !definite, "{status:?}");
        std::fs::create_dir(&check.scratch).unwrap();
        // Within the floor the failure stands, without more hashing.
        assert!(!check.check().await.installed);
        assert_eq!(checks(&check), 1);
        check.retry_floor = Duration::ZERO;
        assert!(check.check().await.installed);
        assert_eq!(checks(&check), 2);
    }

    #[tokio::test]
    async fn a_mismatch_is_kept_until_the_files_change_or_an_install_asks() {
        let dir = tempfile::TempDir::new().unwrap();
        let bin = dir.path().join("bin");
        let pin = seed(&bin);
        std::fs::write(release_dir(&bin).join("runsc"), "other").unwrap();
        let check = RuntimeCheck::new(bin, Some(pin));
        let checks = || check.full_checks.load(Ordering::SeqCst);
        tokio::time::sleep(UNSETTLED + Duration::from_millis(100)).await;

        let (status, definite) = check.assess(false).await;
        assert!(!status.installed && definite, "{status:?}");
        assert!(!check.check().await.installed);
        assert_eq!(checks(), 1);
        assert!(!check.refresh().await.installed);
        assert_eq!(checks(), 2);
    }

    #[tokio::test]
    async fn a_change_to_the_directory_behind_a_link_is_noticed() {
        let dir = tempfile::TempDir::new().unwrap();
        let (real, link) = (dir.path().join("real"), dir.path().join("link"));
        let pin = seed(&real);
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let check = RuntimeCheck::new(link, Some(pin));
        tokio::time::sleep(UNSETTLED + Duration::from_millis(100)).await;
        assert!(check.check().await.installed);
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!check.check().await.installed);
    }

    /// Being unable to look at a file says nothing about it.
    #[tokio::test]
    async fn a_file_that_cannot_be_looked_at_is_not_a_mismatch() {
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let dir = tempfile::TempDir::new().unwrap();
        let bin = dir.path().join("bin");
        let check = RuntimeCheck::new(bin.clone(), Some(seed(&bin)));
        let releases = bin.join(RELEASES_DIR);
        let mode = |m| std::fs::set_permissions(&releases, std::fs::Permissions::from_mode(m));
        mode(0o600).unwrap();
        let (status, definite) = check.assess(false).await;
        mode(0o755).unwrap();
        assert!(!status.installed && !definite, "{status:?}");
    }
}
