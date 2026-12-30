//! Bounded, time-limited execution of filesystem work done for a request.
//!
//! Resolving a path can block for ever on a hung mount. A request only waits
//! `deadline`; the thread stuck behind it keeps its permits, so at most
//! `permits` blocking-pool threads are ever lost, at most [`PERMITS_PER_UID`]
//! of them to one user, and later requests are refused without taking another.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

const PERMITS: usize = 8;
/// Workers one user's requests can occupy at once.
pub(crate) const PERMITS_PER_UID: usize = 2;
const DEADLINE: Duration = Duration::from_secs(5);

/// Start times of the work now on a blocking thread.
type Running = Arc<Mutex<HashMap<u64, Instant>>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Removes its entry when the work ends, however it ends.
struct Entry(Running, u64);

impl Drop for Entry {
    fn drop(&mut self) {
        lock(&self.0).remove(&self.1);
    }
}

#[derive(Debug)]
pub(crate) struct FsPool {
    permits: Arc<Semaphore>,
    per_uid: Mutex<HashMap<u32, Arc<Semaphore>>>,
    running: Running,
    next: AtomicU64,
    deadline: Duration,
}

impl FsPool {
    pub(crate) fn new(permits: usize, deadline: Duration) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(permits)),
            per_uid: Mutex::default(),
            running: Running::default(),
            next: AtomicU64::new(0),
            deadline,
        }
    }

    /// A pool with the sizes the daemon uses.
    pub(crate) fn standard() -> Self {
        Self::new(PERMITS, DEADLINE)
    }

    /// The pool for callers that have no module of their own.
    pub(crate) fn shared() -> &'static Arc<Self> {
        static SHARED: LazyLock<Arc<FsPool>> = LazyLock::new(|| Arc::new(FsPool::standard()));
        &SHARED
    }

    /// How much work has outlived the deadline and still holds a worker.
    pub(crate) fn stuck(&self) -> usize {
        lock(&self.running)
            .values()
            .filter(|started| started.elapsed() >= self.deadline)
            .count()
    }

    /// Runs `work` for user `uid` on a blocking thread. `None` means it did not
    /// finish in time or failed; callers must treat that as a refusal.
    pub(crate) async fn run<T, F>(&self, uid: u32, work: F) -> Option<T>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let permits = Arc::clone(&self.permits);
        let own = Arc::clone(
            lock(&self.per_uid)
                .entry(uid)
                .or_insert_with(|| Arc::new(Semaphore::new(PERMITS_PER_UID))),
        );
        let running = Arc::clone(&self.running);
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let task = async move {
            // The user's own permit first: what waits here holds no worker.
            let own = own.acquire_owned().await.ok()?;
            let permit = permits.acquire_owned().await.ok()?;
            lock(&running).insert(id, Instant::now());
            let entry = Entry(running, id);
            tokio::task::spawn_blocking(move || {
                let _held = (own, permit, entry);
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
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc;

    use super::*;

    #[tokio::test]
    async fn hung_work_is_refused_and_takes_no_more_than_the_permits() {
        let pool = FsPool::new(1, Duration::from_millis(100));
        assert_eq!(pool.run(1, || 7).await, Some(7));
        let (release, hung) = mpsc::channel::<()>();
        assert_eq!(pool.run(1, move || hung.recv().is_ok()).await, None);
        let ran = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&ran);
        assert_eq!(
            pool.run(1, move || seen.store(true, Ordering::SeqCst))
                .await,
            None
        );
        assert!(!ran.load(Ordering::SeqCst), "no second thread may start");
        release.send(()).unwrap();
        assert_eq!(pool.run(1, || 8).await, Some(8));
    }

    #[tokio::test]
    async fn one_users_hung_work_leaves_workers_for_the_others() {
        let pool = FsPool::new(4, Duration::from_millis(100));
        let mut releases = Vec::new();
        for _ in 0..PERMITS_PER_UID {
            let (release, hung) = mpsc::channel::<()>();
            assert_eq!(pool.run(1, move || hung.recv().is_ok()).await, None);
            releases.push(release);
        }
        assert_eq!(pool.run(1, || 7).await, None, "user 1 has used its share");
        assert_eq!(pool.run(2, || 7).await, Some(7));
        assert_eq!(pool.stuck(), PERMITS_PER_UID);
        for release in releases {
            release.send(()).unwrap();
        }
        assert_eq!(pool.run(1, || 7).await, Some(7));
        assert_eq!(pool.stuck(), 0);
    }
}
