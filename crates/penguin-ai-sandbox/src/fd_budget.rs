//! One budget of file descriptors for the connections of every user, so that
//! no user can leave the daemon unable to open a file or a socket.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Most descriptors budgeted, however high the process limit is.
const MAX_BUDGET: u64 = 65_536;
/// Fewest descriptors kept for everything that is not a connection.
const MIN_RESERVE: u64 = 64;
/// Descriptors of a user's share that only the IPC server may take.
const IPC_RESERVE: usize = 16;
/// Most connections whose peer is being looked up at once, over all proxies.
const LOOKUP_POOL: u64 = 64;

/// What a descriptor is taken for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FdUse {
    /// An egress proxy connection or its upstream. A sandboxed program can
    /// open these at will.
    Proxy,
    /// A connection on the IPC socket, through which a user ends sandboxes.
    #[cfg(any(unix, test))]
    Ipc,
}

/// Descriptors in use, overall and by user.
#[derive(Debug, Default)]
struct Used {
    all: usize,
    by_uid: HashMap<u32, usize>,
}

/// The shared budget.
#[derive(Debug)]
pub(crate) struct FdBudget {
    total: usize,
    per_uid: usize,
    ipc_reserve: usize,
    used: Mutex<Used>,
    /// Descriptors of connections whose peer is not yet known to be the owner.
    /// Apart from the shares, so that strangers cannot use an owner's up.
    lookups: Arc<Semaphore>,
}

/// One descriptor, given back on drop.
#[derive(Debug)]
pub(crate) struct FdPermit {
    budget: Arc<FdBudget>,
    uid: u32,
}

impl FdBudget {
    /// A budget of `total` descriptors, `per_uid` of them for any one user, of
    /// which proxies leave `ipc_reserve` to the IPC server.
    #[cfg(test)]
    pub(crate) fn new(total: usize, per_uid: usize, ipc_reserve: usize) -> Arc<Self> {
        Self::with_lookups(total, per_uid, ipc_reserve, LOOKUP_POOL as usize)
    }

    /// [`Self::new`] with a lookup pool of `lookups` descriptors.
    pub(crate) fn with_lookups(
        total: usize,
        per_uid: usize,
        ipc_reserve: usize,
        lookups: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            lookups: Arc::new(Semaphore::new(lookups)),
            total,
            per_uid,
            ipc_reserve,
            used: Mutex::default(),
        })
    }

    /// The budget under a process limit of `limit` descriptors: a quarter is
    /// kept back, a small pool is set aside for peer lookups, and one user
    /// gets half of the rest.
    fn for_limit(limit: u64) -> Arc<Self> {
        let reserve = (limit / 4).max(MIN_RESERVE);
        let shared = limit.saturating_sub(reserve).min(MAX_BUDGET);
        let lookups = (shared / 8).clamp(1, LOOKUP_POOL);
        let total = usize::try_from(shared - lookups).unwrap_or(usize::MAX);
        let per_uid = total / 2;
        let ipc_reserve = IPC_RESERVE.min(per_uid / 4);
        Self::with_lookups(total, per_uid, ipc_reserve, lookups as usize)
    }

    /// The budget of this process. The first call raises the soft descriptor
    /// limit to the hard one and reads the result.
    pub(crate) fn process() -> Arc<Self> {
        static PROCESS: OnceLock<Arc<FdBudget>> = OnceLock::new();
        Arc::clone(PROCESS.get_or_init(|| Self::for_limit(raised_limit())))
    }

    /// Waits for room to look a peer up.
    pub(crate) async fn lookup_slot(&self) -> Option<OwnedSemaphorePermit> {
        // Never closed, so this does not return `None`.
        Arc::clone(&self.lookups).acquire_owned().await.ok()
    }

    /// Takes one descriptor for `uid`, or `None` when its share or the whole
    /// budget is used up.
    pub(crate) fn take(self: &Arc<Self>, uid: u32, what: FdUse) -> Option<FdPermit> {
        let kept = match what {
            FdUse::Proxy => self.ipc_reserve,
            #[cfg(any(unix, test))]
            FdUse::Ipc => 0,
        };
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let own = used.by_uid.get(&uid).copied().unwrap_or(0);
        if own >= self.per_uid.saturating_sub(kept) || used.all >= self.total.saturating_sub(kept) {
            return None;
        }
        used.all += 1;
        used.by_uid.insert(uid, own + 1);
        Some(FdPermit {
            budget: Arc::clone(self),
            uid,
        })
    }
}

impl Drop for FdPermit {
    fn drop(&mut self) {
        let mut used = self
            .budget
            .used
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        used.all -= 1;
        if let Some(own) = used.by_uid.get_mut(&self.uid) {
            *own -= 1;
            if *own == 0 {
                used.by_uid.remove(&self.uid);
            }
        }
    }
}

/// The soft descriptor limit, after raising it to the hard one.
#[cfg(unix)]
fn raised_limit() -> u64 {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};
    let (soft, hard) = match getrlimit(Resource::RLIMIT_NOFILE) {
        Ok(limits) => limits,
        Err(err) => {
            tracing::warn!(error = %err, "cannot read the descriptor limit; assuming 1024");
            return 1024;
        }
    };
    // macOS refuses a soft limit above OPEN_MAX, whatever the hard one says.
    let ceiling = if cfg!(target_os = "macos") {
        10_240
    } else {
        hard
    };
    let wanted = hard.min(ceiling);
    if wanted <= soft {
        return soft;
    }
    match setrlimit(Resource::RLIMIT_NOFILE, wanted, hard) {
        Ok(()) => wanted,
        Err(err) => {
            tracing::warn!(error = %err, soft, "cannot raise the descriptor limit");
            soft
        }
    }
}

/// Windows has no such limit to read.
#[cfg(not(unix))]
fn raised_limit() -> u64 {
    MAX_BUDGET
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_user_is_held_to_a_share_and_everyone_to_the_total() {
        let budget = FdBudget::new(3, 2, 0);
        let first = budget.take(1, FdUse::Proxy).unwrap();
        let _second = budget.take(1, FdUse::Proxy).unwrap();
        assert!(budget.take(1, FdUse::Proxy).is_none());
        assert!(budget.take(1, FdUse::Ipc).is_none());
        let _other = budget.take(2, FdUse::Proxy).unwrap();
        assert!(budget.take(3, FdUse::Ipc).is_none());
        drop(first);
        assert!(budget.take(3, FdUse::Ipc).is_some());
    }

    #[test]
    fn proxies_leave_room_for_the_ipc_server() {
        // Per user, then overall.
        for budget in [FdBudget::new(10, 3, 1), FdBudget::new(3, 10, 1)] {
            let _held = [
                budget.take(1, FdUse::Proxy).unwrap(),
                budget.take(1, FdUse::Proxy).unwrap(),
            ];
            assert!(budget.take(1, FdUse::Proxy).is_none());
            assert!(budget.take(1, FdUse::Ipc).is_some());
        }
    }

    #[test]
    fn the_budget_stays_below_the_process_limit() {
        for limit in [256, 1024, 4096, 65_536, u64::MAX] {
            let budget = FdBudget::for_limit(limit);
            assert!(
                budget.per_uid > 0 && budget.per_uid < budget.total,
                "{limit}"
            );
            let lookups = budget.lookups.available_permits();
            assert!(lookups > 0, "{limit}");
            assert!(((budget.total + lookups) as u64) < limit, "{limit}");
            assert!(budget.total as u64 <= MAX_BUDGET, "{limit}");
        }
        assert_eq!(FdBudget::for_limit(1024).total, 704);
    }

    #[cfg(unix)]
    #[test]
    fn the_soft_limit_is_raised_to_the_hard_one() {
        use nix::sys::resource::{Resource, getrlimit, setrlimit};
        // Lowered first, so there is something to raise; still plenty for the
        // tests running beside this one.
        let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
        setrlimit(Resource::RLIMIT_NOFILE, soft.min(hard / 2).max(512), hard).unwrap();
        let limit = raised_limit();
        let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
        assert_eq!(limit, soft);
        assert!(cfg!(target_os = "macos") || soft == hard, "{soft} < {hard}");
    }
}
