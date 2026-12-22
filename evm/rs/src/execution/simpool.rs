//! Dedicated simulation thread pool and cancellation bridge for synchronous `evm2` runs.
//!
//! EVM execution and post-execution tracers read state synchronously. Running simulations on a
//! dedicated thread pool with 8 MiB stacks keeps CPU-bound execution and `block_on` state reads
//! off Tokio's async worker threads and blocking I/O pool.

use alloy_primitives::{Address, B256};
use evm2::{
    bytecode::Bytecode,
    evm::{r#async::AsyncDatabase, AccountInfo, Database},
    interpreter::Word,
};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::VecDeque,
    future::Future,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{runtime::Handle, sync::Notify};

/// Stack size per simulation worker thread (EVM frames + tracers).
const STACK_BYTES: usize = 8 * 1024 * 1024;
/// How long an idle simulation worker waits before exiting.
const IDLE: Duration = Duration::from_secs(30);

type Job = Box<dyn FnOnce() + Send + 'static>;

/// Why submitting a job to [`SimPool`] was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PoolError {
    /// All threads and queue slots are occupied.
    #[error("server busy: too many simulations in flight; retry")]
    Busy,
    /// Pool is shutting down.
    #[error("server is shutting down")]
    Closed,
}

#[derive(Default)]
struct State {
    queue: VecDeque<Job>,
    threads: usize,
    idle: usize,
    closed: bool,
}

struct Shared {
    state: Mutex<State>,
    work: Condvar,
    max_threads: usize,
    max_queue: usize,
}

struct PoolOwner {
    shared: Arc<Shared>,
}

impl Drop for PoolOwner {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock();
        state.closed = true;
        state.queue.clear();
        drop(state);
        self.shared.work.notify_all();
    }
}

/// Bounded thread pool for EVM simulations and block replay tracing.
///
/// Cheap to clone; worker threads shut down only when the last [`SimPool`] handle is dropped.
#[derive(Clone)]
pub struct SimPool {
    owner: Arc<PoolOwner>,
}

impl std::fmt::Debug for SimPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimPool")
            .field("max_threads", &self.owner.shared.max_threads)
            .field("max_queue", &self.owner.shared.max_queue)
            .finish()
    }
}

impl SimPool {
    /// Creates a pool running at most `threads` simulations concurrently with `queue` waiting slots.
    pub fn new(threads: usize, queue: usize) -> Self {
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            work: Condvar::new(),
            max_threads: threads.max(1),
            max_queue: queue,
        });
        Self {
            owner: Arc::new(PoolOwner { shared }),
        }
    }

    /// Submits `job` or fails immediately if all threads and queue slots are occupied.
    pub(crate) fn submit(&self, job: Job) -> Result<(), PoolError> {
        let shared = &self.owner.shared;
        let mut state = shared.state.lock();
        if state.closed {
            return Err(PoolError::Closed);
        }
        let waiting = state.queue.len().saturating_sub(state.idle);
        let idle_thread = state.idle > state.queue.len();
        let can_spawn = state.threads < shared.max_threads;
        if !can_spawn && !idle_thread && waiting >= shared.max_queue {
            return Err(PoolError::Busy);
        }
        let spawn_thread = can_spawn && state.idle <= state.queue.len();
        if spawn_thread {
            state.threads = state.threads.saturating_add(1);
            drop(state);
            let worker_shared = Arc::clone(shared);
            let spawned = std::thread::Builder::new()
                .name("exoware-evm-sim".into())
                .stack_size(STACK_BYTES)
                .spawn(move || work(&worker_shared));
            let mut state = shared.state.lock();
            if let Err(err) = spawned {
                tracing::error!(%err, "cannot start a simulation thread");
                state.threads = state.threads.saturating_sub(1);
                if state.threads == 0 {
                    return Err(PoolError::Busy);
                }
            }
            if state.closed {
                return Err(PoolError::Closed);
            }
            state.queue.push_back(job);
            drop(state);
        } else {
            state.queue.push_back(job);
            drop(state);
        }
        shared.work.notify_one();
        Ok(())
    }
}

fn work(shared: &Shared) {
    let mut state = shared.state.lock();
    loop {
        if state.closed {
            break;
        }
        if let Some(job) = state.queue.pop_front() {
            drop(state);
            if catch_unwind(AssertUnwindSafe(job)).is_err() {
                tracing::error!("an EVM simulation panicked");
            }
            state = shared.state.lock();
            continue;
        }
        state.idle = state.idle.saturating_add(1);
        let timed_out = shared.work.wait_for(&mut state, IDLE).timed_out();
        state.idle = state.idle.saturating_sub(1);
        if timed_out && state.queue.is_empty() {
            break;
        }
    }
    state.threads = state.threads.saturating_sub(1);
}

/// Cooperative cancellation signal checked before every state read and replayed transaction.
#[derive(Clone, Debug)]
pub struct Cancel {
    dropped: Arc<AtomicBool>,
    notify: Arc<Notify>,
    deadline: Instant,
}

impl Cancel {
    /// Creates a cancellation token expiring at `deadline`.
    pub fn new(deadline: Instant) -> Self {
        Self {
            dropped: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
            deadline,
        }
    }

    /// The token's deadline.
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }

    /// `true` if the caller dropped the request or `deadline` has passed.
    pub fn is_cancelled(&self) -> bool {
        self.dropped.load(Ordering::Acquire) || Instant::now() >= self.deadline
    }

    /// Resolves as soon as the caller drops the request.
    pub async fn wait_dropped(&self) {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.dropped.load(Ordering::Acquire) {
            return;
        }
        notified.await;
    }

    /// Returns a guard that signals cancellation on drop unless [`CancelOnDrop::disarm`] is called.
    pub fn on_drop(&self) -> CancelOnDrop {
        CancelOnDrop {
            dropped: Some((Arc::clone(&self.dropped), Arc::clone(&self.notify))),
        }
    }
}

/// Guard returned by [`Cancel::on_drop`].
#[derive(Debug)]
pub struct CancelOnDrop {
    dropped: Option<(Arc<AtomicBool>, Arc<Notify>)>,
}

impl CancelOnDrop {
    /// Prevents cancellation when dropped.
    pub fn disarm(mut self) {
        self.dropped = None;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some((dropped, notify)) = &self.dropped {
            dropped.store(true, Ordering::Release);
            notify.notify_waiters();
        }
    }
}

/// Synchronous database read error produced by [`Blocking`].
#[derive(Clone, Debug, thiserror::Error)]
#[error("{0}")]
pub struct DbError(pub String);

/// Adapts an [`AsyncDatabase`] into a synchronous [`Database`] for simulation threads,
/// honouring [`Cancel`] deadlines and caller disconnects.
#[derive(Debug)]
pub struct Blocking<D> {
    db: D,
    handle: Handle,
    cancel: Cancel,
}

impl<D> Blocking<D> {
    /// Wraps `db` with Tokio `handle` and cooperative `cancel`.
    pub const fn new(db: D, handle: Handle, cancel: Cancel) -> Self {
        Self { db, handle, cancel }
    }
}

fn block_read<T, E: std::fmt::Display>(
    handle: &Handle,
    cancel: &Cancel,
    read: impl Future<Output = Result<T, E>>,
) -> Result<T, DbError> {
    let timed_out = || DbError("request timed out".into());
    if cancel.is_cancelled() {
        return Err(timed_out());
    }
    let deadline = tokio::time::Instant::from_std(cancel.deadline());
    handle.block_on(async {
        tokio::select! {
            biased;
            () = cancel.wait_dropped() => Err(timed_out()),
            outcome = tokio::time::timeout_at(deadline, read) => {
                outcome
                    .map_err(|_| timed_out())?
                    .map_err(|err| DbError(err.to_string()))
            }
        }
    })
}

impl<D: AsyncDatabase> Database for Blocking<D> {
    type Error = DbError;

    fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, DbError> {
        block_read(&self.handle, &self.cancel, self.db.get_account(*address))
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<Bytecode, DbError> {
        block_read(
            &self.handle,
            &self.cancel,
            self.db.get_code_by_hash(*code_hash),
        )
    }

    fn get_storage(&mut self, address: &Address, key: &Word) -> Result<Word, DbError> {
        block_read(
            &self.handle,
            &self.cancel,
            self.db.get_storage(*address, *key),
        )
    }

    fn get_block_hash(&mut self, number: &Word) -> Result<B256, DbError> {
        block_read(&self.handle, &self.cancel, self.db.get_block_hash(*number))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn pool_caps_concurrency_and_recovers_from_panics() {
        let pool = SimPool::new(1, 1);
        let (release, gate) = mpsc::channel::<()>();
        let gate = Arc::new(Mutex::new(gate));
        let (started, running) = mpsc::channel();
        let (finished, done_rx) = mpsc::channel();
        let make = || {
            let (gate, started, finished) = (Arc::clone(&gate), started.clone(), finished.clone());
            Box::new(move || {
                started.send(()).unwrap();
                gate.lock().recv().unwrap();
                finished.send(()).unwrap();
            }) as Job
        };
        pool.submit(make()).unwrap();
        running.recv_timeout(Duration::from_secs(5)).unwrap();
        pool.submit(make()).unwrap();
        assert_eq!(pool.submit(make()), Err(PoolError::Busy));
        release.send(()).unwrap();
        done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        running.recv_timeout(Duration::from_secs(5)).unwrap();
        release.send(()).unwrap();
        done_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        let (panic_started, panic_rx) = mpsc::channel();
        pool.submit(Box::new(move || {
            panic_started.send(()).unwrap();
            panic!("boom");
        }))
        .unwrap();
        panic_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let (done, rx) = mpsc::channel();
        pool.submit(Box::new(move || done.send(()).unwrap()))
            .unwrap();
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
    }

    #[test]
    fn cloned_pool_stays_open_when_one_handle_drops() {
        let pool = SimPool::new(1, 2);
        let cloned = pool.clone();
        drop(cloned);
        let (done, rx) = mpsc::channel();
        pool.submit(Box::new(move || done.send(42).unwrap()))
            .unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), 42);
    }
}
