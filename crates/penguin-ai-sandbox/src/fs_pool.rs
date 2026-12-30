//! Bounded, time-limited execution of filesystem work done for a request.
//!
//! Resolving a path can block for ever on a hung mount. A request only waits
//! `deadline`; the thread stuck behind it keeps its permit, so at most
//! `permits` blocking-pool threads are ever lost and later requests are refused
//! without taking another.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use tokio::sync::Semaphore;

const PERMITS: usize = 8;
const DEADLINE: Duration = Duration::from_secs(5);

pub(crate) struct FsPool {
    permits: Arc<Semaphore>,
    deadline: Duration,
}

impl FsPool {
    pub(crate) fn new(permits: usize, deadline: Duration) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(permits)),
            deadline,
        }
    }

    /// The process-wide pool.
    pub(crate) fn shared() -> &'static Self {
        static SHARED: LazyLock<FsPool> = LazyLock::new(|| FsPool::new(PERMITS, DEADLINE));
        &SHARED
    }

    /// Runs `work` on a blocking thread. `None` means it did not finish in time
    /// or failed; callers must treat that as a refusal.
    pub(crate) async fn run<T, F>(&self, work: F) -> Option<T>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let permits = Arc::clone(&self.permits);
        let task = async move {
            let permit = permits.acquire_owned().await.ok()?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                work()
            })
            .await
            .ok()
        };
        tokio::time::timeout(self.deadline, task)
            .await
            .ok()
            .flatten()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    use super::*;

    #[tokio::test]
    async fn hung_work_is_refused_and_takes_no_more_than_the_permits() {
        let pool = FsPool::new(1, Duration::from_millis(100));
        assert_eq!(pool.run(|| 7).await, Some(7));
        let (release, hung) = mpsc::channel::<()>();
        assert_eq!(pool.run(move || hung.recv().is_ok()).await, None);
        let ran = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&ran);
        assert_eq!(
            pool.run(move || seen.store(true, Ordering::SeqCst)).await,
            None
        );
        assert!(!ran.load(Ordering::SeqCst), "no second thread may start");
        release.send(()).unwrap();
        assert_eq!(pool.run(|| 8).await, Some(8));
    }
}
