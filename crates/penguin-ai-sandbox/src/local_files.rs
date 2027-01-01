//! Reading the local policy and overlay files.
//!
//! The reads happen off the async runtime and within a deadline. A local
//! policy that stops reading or parsing, as when a writer is caught half way
//! through replacing it in place, keeps its last good version for [`GRACE`]
//! and then fails. Content that parses and is then rejected is not covered:
//! that is what the file says.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::fs_pool::FsPool;
use crate::policy::check_local_document;

/// How long the last good version applies after a file is first seen broken.
pub(crate) const GRACE: Duration = Duration::from_secs(10);
/// The share of the pool the daemon's own reads use. Not a real UID.
const DAEMON: u32 = u32::MAX;

struct LastGood {
    content: String,
    broken_since: Option<Instant>,
}

/// A file's content, or why it cannot be used.
pub(crate) type FileContent = Result<String, String>;

pub(crate) struct LocalFiles {
    pool: Arc<FsPool>,
    last_good: Mutex<HashMap<String, LastGood>>,
}

impl Default for LocalFiles {
    fn default() -> Self {
        Self {
            pool: Arc::new(FsPool::standard()),
            last_good: Mutex::default(),
        }
    }
}

impl LocalFiles {
    /// Reads `paths` on a blocking thread, in order.
    pub(crate) async fn read(&self, paths: Vec<String>) -> Vec<FileContent> {
        let count = paths.len();
        if count == 0 {
            return Vec::new();
        }
        self.pool
            .run(DAEMON, move || {
                paths
                    .iter()
                    .map(|path| std::fs::read_to_string(path).map_err(|e| e.to_string()))
                    .collect()
            })
            .await
            .unwrap_or_else(|| vec![Err("reading did not finish in time".to_string()); count])
    }

    /// Whether the last look at `path` found it unusable while an earlier
    /// version is on hand.
    #[cfg(test)]
    pub(crate) fn is_broken(&self, path: &str) -> bool {
        let last_good = self
            .last_good
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        last_good
            .get(path)
            .is_some_and(|g| g.broken_since.is_some())
    }

    /// Reads that have outlived the deadline.
    pub(crate) fn stuck(&self) -> usize {
        self.pool.stuck()
    }

    /// What to apply for `path`, given what was just read from it.
    pub(crate) fn or_last_good(&self, path: &str, read: FileContent) -> FileContent {
        self.settle(path, read, Instant::now())
    }

    fn settle(&self, path: &str, read: FileContent, now: Instant) -> FileContent {
        let checked = read.and_then(|content| {
            check_local_document(&content).map_err(|e| e.to_string())?;
            Ok(content)
        });
        let mut last_good = self
            .last_good
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match checked {
            Ok(content) => {
                last_good.insert(
                    path.to_string(),
                    LastGood {
                        content: content.clone(),
                        broken_since: None,
                    },
                );
                Ok(content)
            }
            Err(why) => {
                let Some(good) = last_good.get_mut(path) else {
                    return Err(why);
                };
                let since = *good.broken_since.get_or_insert(now);
                if now.duration_since(since) >= GRACE {
                    return Err(why);
                }
                tracing::warn!(path, error = %why, "keeping the last good version");
                Ok(good.content.clone())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_broken_file_is_covered_for_a_stated_time_and_no_longer() {
        let files = LocalFiles::default();
        let start = Instant::now();
        let read = |content: &str| Ok(content.to_string());
        let good = read("version: 1\n");
        // With nothing good before it, broken is broken.
        assert!(files.settle("p", read("version: ["), start).is_err());
        assert_eq!(files.settle("p", good.clone(), start), good);

        let broke = start + Duration::from_secs(60);
        for (after, covered) in [(0, true), (9, true), (10, false), (11, false)] {
            let at = broke + Duration::from_secs(after);
            let settled = files.settle("p", Err("gone".to_string()), at);
            assert_eq!(settled.is_ok(), covered, "after {after} s");
        }
        // Another path has no last good version of its own.
        assert!(files.settle("q", read(""), start).is_err());
        // A good version starts the clock afresh.
        let later = broke + Duration::from_secs(20);
        assert_eq!(files.settle("p", good.clone(), later), good);
        assert_eq!(files.settle("p", read(" \n"), later), good);
    }
}
