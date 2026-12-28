//! Dedicated simulation thread pool and cancellation bridge for synchronous `evm2` runs.
//!
//! EVM execution and post-execution tracers read state synchronously. Running simulations on a
//! dedicated thread pool with 8 MiB stacks keeps CPU-bound execution and `block_on` state reads
//! off Tokio's async worker threads and blocking I/O pool.
//!
//! # Threads and CPU slots
//!
//! Most of a call is waiting for the Store. So there are more threads than CPU slots, and only a
//! thread with a slot runs the EVM. It gives the slot up while it waits for a read:
//!
//! ```text
//! 2 slots       | run |      wait for the Store      | run |
//! call 1        ######...............................######
//! call 2        ######...............................      ######
//! call 3              ######..............................       ######
//! ```
//!
//! A call takes what it needs in this order, and waits for each only with those above it:
//!
//! ```text
//! held                          from                     until
//! 1 the client's call permit    before it reads state    it has ended, and no thread runs it
//! 2 the client's queue place    before the queue         a thread starts the run
//!   a place in the pool         its first run, with 2    it has ended, and no thread runs it
//! 3 a thread                    the queue                the run returns or panics
//! 4 the client's place in line  before it waits for 5    it has 5, or gives up the wait
//! 5 a CPU slot                  its turn in the line     a Store read has to wait, or the end
//!   a Store read permit         the read                 the read returns or is dropped
//! ```
//!
//! A thread gives up 5 before it waits for a read permit or a reply, and stands in line for it again
//! when the permit is gone. Nobody waits for anything with 5. So whoever holds 5 can always go on,
//! and there is no circle of waits. Threads never wait for 2, which calls hold that wait for a
//! thread. Every wait also ends when the request is dropped or its deadline passes. All of these are
//! guards, so a return, an error, and a panic give them back.
//!
//! A pool has one place for each thread and each queue slot. Nobody waits for a place: a simulation
//! that finds none at its first run is refused as busy. So no more simulations than that have a
//! thread, are in the queue, or are between two runs, and each run finds a thread or room in the
//! queue.
//!
//! A call that runs again when it has read what it missed starts at 2 each time, with the place it
//! has. In between it has only 1 and that place, and a Store read permit while it reads.
//!
//! The limits on 2 and 4 bound what a client with many calls costs the only call of another. Its
//! waiting calls take threads, but only its share of the places in the queue and in the line. Slots
//! go to the line in order. So a client alone uses every slot, and with others the slots go round:
//!
//! ```text
//! 1 slot, 1 place each    runs    in line    wait for the place of A
//!                         A1      A2  B1     A3  A4
//! A1 ends                 A2      B1  A3     A4
//! A2 ends                 B1      A3         A4
//! ```
//!
//! The call of B waited for two releases of a slot: one for the call ahead of it, and one for
//! itself. A call never has more calls of another client ahead of it than that client has places.

use crate::execution::ExecutionError;
use alloy_primitives::{Address, B256};
use evm2::{
    bytecode::Bytecode,
    evm::{r#async::AsyncDatabase, AccountInfo, Database},
    interpreter::Word,
    AnyError, DatabaseError,
};
use futures::future::poll_immediate;
use parking_lot::{Condvar, Mutex, MutexGuard};
use std::{
    collections::VecDeque,
    future::Future,
    panic::{catch_unwind, AssertUnwindSafe},
    pin::pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    runtime::Handle,
    sync::{oneshot, Notify, OwnedSemaphorePermit, Semaphore},
};

/// Stack size per simulation worker thread (EVM frames + tracers).
const STACK_BYTES: usize = 8 * 1024 * 1024;
/// How long an idle simulation worker waits before exiting.
const IDLE: Duration = Duration::from_secs(30);
/// Default threads for each CPU slot, and most threads by default.
const THREADS_PER_CPU: usize = 8;
const MAX_DEFAULT_THREADS: usize = 256;

/// Default limit on threads that use the CPU: half of the cores.
pub(crate) fn default_cpus() -> usize {
    let cores = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
    (cores / 2).clamp(2, 32)
}

/// Default threads of a pool with `cpus` CPU slots.
pub(crate) fn default_threads(cpus: usize) -> usize {
    cpus.saturating_mul(THREADS_PER_CPU)
        .min(MAX_DEFAULT_THREADS)
}

type Job = Box<dyn FnOnce() + Send + 'static>;

/// Why submitting a job to [`SimPool`] was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PoolError {
    /// Every place is taken. A pool has one for each thread and each queue slot.
    #[error("server busy: too many simulations in flight; retry")]
    Busy,
    /// Pool is shutting down.
    #[error("server is shutting down")]
    Closed,
}

#[derive(Default)]
struct State {
    /// Jobs with their numbers, in order.
    queue: VecDeque<(u64, Job)>,
    /// Number of the next job.
    next: u64,
    threads: usize,
    idle: usize,
    closed: bool,
}

struct Shared {
    state: Mutex<State>,
    work: Condvar,
    max_threads: usize,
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

/// A job that was submitted. Leaves the queue when this is dropped, if no thread has started it.
struct Queued {
    shared: Arc<Shared>,
    number: u64,
}

impl Drop for Queued {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock();
        let at = state.queue.iter().position(|(n, _)| *n == self.number);
        let job = at.and_then(|at| state.queue.remove(at));
        drop(state);
        // What the job holds is given back outside of the lock.
        drop(job);
    }
}

/// What the calls of one client may use of a pool together.
#[derive(Clone, Debug)]
pub(crate) struct Share {
    queue: Arc<Semaphore>,
    line: Arc<Semaphore>,
}

impl Share {
    /// At most `queue` calls in the queue, and `line` in the line for a CPU slot.
    pub(crate) fn new(queue: usize, line: usize) -> Self {
        Self {
            queue: Arc::new(Semaphore::new(queue)),
            line: Arc::new(Semaphore::new(line)),
        }
    }
}

/// A place in a pool. A simulation has one from its first run until it has ended and no thread runs
/// it any more, also while it has no thread between two runs.
#[derive(Clone, Debug)]
pub(crate) struct Place {
    _permit: Arc<OwnedSemaphorePermit>,
}

/// Bounded thread pool for EVM simulations and block replay tracing.
///
/// Cheap to clone; worker threads shut down only when the last [`SimPool`] handle is dropped.
#[derive(Clone)]
pub struct SimPool {
    owner: Arc<PoolOwner>,
    cpus: usize,
    cpu: Arc<Semaphore>,
    /// One for each thread and each queue slot.
    places: Arc<Semaphore>,
}

impl std::fmt::Debug for SimPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimPool")
            .field("free_cpus", &self.cpu.available_permits())
            .field("free_places", &self.places.available_permits())
            .field("max_threads", &self.owner.shared.max_threads)
            .finish()
    }
}

impl SimPool {
    /// Creates a pool of at most `threads` threads with `queue` waiting slots.
    /// Zero for `threads` or `cpus` selects one. A zero-length queue is allowed.
    ///
    /// At most `cpus` threads use the CPU at once. The others wait for the Store, or for their turn.
    /// At most `threads + queue` simulations have a thread, are in the queue, or are between two runs.
    pub fn new(cpus: usize, threads: usize, queue: usize) -> Self {
        let threads = threads.max(1);
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            work: Condvar::new(),
            max_threads: threads,
        });
        let places = threads.saturating_add(queue).min(Semaphore::MAX_PERMITS);
        let cpus = cpus.clamp(1, Semaphore::MAX_PERMITS);
        Self {
            owner: Arc::new(PoolOwner { shared }),
            cpus,
            cpu: Arc::new(Semaphore::new(cpus)),
            places: Arc::new(Semaphore::new(places)),
        }
    }

    /// Simulations that have a CPU slot now.
    pub(crate) fn running(&self) -> usize {
        self.cpus - self.cpu.available_permits()
    }

    /// Runs `job` on a thread once it has a CPU slot, within the `share` of a client if there is one.
    /// Fails at `deadline`, or as busy if the simulation has no place yet and the pool has none left.
    ///
    /// A simulation that may run again keeps its place in `kept` between its runs. Its first run puts
    /// it there. Without `kept`, only the job has the place. A job has it until its thread is done
    /// with it.
    ///
    /// When it fails or is dropped, the job is taken out of the queue, or cancelled if it runs. What
    /// the job holds is dropped by the time its thread takes another one.
    pub(crate) async fn run<T, E>(
        &self,
        kept: Option<&mut Option<Place>>,
        share: Option<Share>,
        deadline: Instant,
        job: impl FnOnce(Seat) -> Result<T, E> + Send + 'static,
    ) -> Result<T, E>
    where
        T: Send + 'static,
        E: From<ExecutionError> + Send + 'static,
    {
        let cancel = Cancel::new(deadline);
        let abandoned = cancel.on_drop();
        let run = async {
            let of_client = match &share {
                Some(share) => Arc::clone(&share.queue).acquire_owned().await.ok(),
                None => None,
            };
            // A first run takes its place only now, so that the calls of a client that wait for its
            // queue place have none.
            let held = match kept.as_deref() {
                Some(Some(place)) => place.clone(),
                _ => {
                    let place = self.enter().map_err(ExecutionError::from)?;
                    if let Some(kept) = kept {
                        *kept = Some(place.clone());
                    }
                    place
                }
            };
            let mut seat = Seat {
                cpu: Some(CpuSlot {
                    line: share.map(|share| share.line),
                    slots: Arc::clone(&self.cpu),
                    held: None,
                }),
                ..Seat::new(Handle::current(), cancel.clone())
            };
            let (done, result) = oneshot::channel();
            let job: Job = Box::new(move || {
                drop(of_client);
                let result = {
                    // Given back before the caller knows that the job has ended, also by a panic. So
                    // its next simulation finds the place.
                    let _held = held;
                    seat.start().is_ok().then(|| job(seat))
                };
                if let Some(result) = result {
                    let _ = done.send(result);
                }
            });
            // Leaves the queue if this future is dropped.
            let _queued = self.submit(job).map_err(ExecutionError::from)?;
            result.await.unwrap_or_else(|_| {
                let lost = "simulation ended without a result".into();
                Err(ExecutionError::Internal(lost).into())
            })
        };
        match tokio::time::timeout_at(deadline.into(), run).await {
            Ok(result) if result.is_ok() || !cancel.is_cancelled() => {
                abandoned.disarm();
                result
            }
            // Whatever a call fails with after its deadline is because of the deadline.
            _ => Err(ExecutionError::TimedOut.into()),
        }
    }

    /// Takes a place, or fails if all of them are taken.
    fn enter(&self) -> Result<Place, PoolError> {
        let place = Arc::clone(&self.places).try_acquire_owned();
        // The places are never closed.
        let place = place.map_err(|_| PoolError::Busy)?;
        Ok(Place {
            _permit: Arc::new(place),
        })
    }

    /// Submits `job`, which has a place. So it finds a thread, or room in the queue. Fails only if
    /// the pool is closed, or has no thread and cannot start one.
    fn submit(&self, job: Job) -> Result<Queued, PoolError> {
        let shared = &self.owner.shared;
        let mut state = shared.state.lock();
        if state.closed {
            return Err(PoolError::Closed);
        }
        let can_spawn = state.threads < shared.max_threads;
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
            return Ok(self.enqueue(state, job));
        }
        Ok(self.enqueue(state, job))
    }

    fn enqueue(&self, mut state: MutexGuard<'_, State>, job: Job) -> Queued {
        let shared = Arc::clone(&self.owner.shared);
        let number = state.next;
        state.next = number.wrapping_add(1);
        state.queue.push_back((number, job));
        drop(state);
        shared.work.notify_one();
        Queued { shared, number }
    }
}

fn work(shared: &Shared) {
    let mut state = shared.state.lock();
    loop {
        if state.closed {
            break;
        }
        if let Some((_, job)) = state.queue.pop_front() {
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

/// A CPU slot that a thread holds while it runs the EVM.
#[derive(Debug)]
struct CpuSlot {
    /// The client's places in the line for a slot, if there is a client.
    line: Option<Arc<Semaphore>>,
    /// The slots of the pool, which go to those who wait in order.
    slots: Arc<Semaphore>,
    /// `None` while the thread waits.
    held: Option<OwnedSemaphorePermit>,
}

impl CpuSlot {
    /// Stands in line for a slot. The place in line is free again once the thread has the slot, or
    /// gives up the wait.
    async fn take(&mut self) {
        // Neither is ever closed.
        let _place = match &self.line {
            Some(line) => Arc::clone(line).acquire_owned().await.ok(),
            None => None,
        };
        self.held = Arc::clone(&self.slots).acquire_owned().await.ok();
    }

    fn give_up(&mut self) {
        self.held = None;
    }
}

/// What a simulation needs from the thread it runs on: a runtime for its reads, a signal to stop, and
/// in a [`SimPool`] a CPU slot.
#[derive(Debug)]
pub struct Seat {
    handle: Handle,
    cancel: Cancel,
    cpu: Option<CpuSlot>,
}

impl Seat {
    /// A thread outside of a pool, which uses the CPU as it likes.
    pub const fn new(handle: Handle, cancel: Cancel) -> Self {
        Self {
            handle,
            cancel,
            cpu: None,
        }
    }

    pub(crate) const fn cancel(&self) -> &Cancel {
        &self.cancel
    }

    /// Waits for `work` on this thread, until the request is dropped or its deadline passes.
    fn block_on<T>(
        handle: &Handle,
        cancel: &Cancel,
        work: impl Future<Output = T>,
    ) -> Result<T, DbError> {
        let timed_out = || db_error("request timed out");
        if cancel.is_cancelled() {
            return Err(timed_out());
        }
        let deadline = tokio::time::Instant::from_std(cancel.deadline());
        handle.block_on(async {
            tokio::select! {
                biased;
                () = cancel.wait_dropped() => Err(timed_out()),
                outcome = tokio::time::timeout_at(deadline, work) => outcome.map_err(|_| timed_out()),
            }
        })
    }

    /// Waits for the first CPU slot.
    fn start(&mut self) -> Result<(), DbError> {
        match &mut self.cpu {
            Some(cpu) => Self::block_on(&self.handle, &self.cancel, cpu.take()),
            None => Ok(()),
        }
    }

    /// Makes a read without a CPU slot, unless it is answered from memory. After a read that failed,
    /// the thread has its slot again, because the caller may go on. It has none after a timeout,
    /// after which every read and every run fails at once.
    fn read<T, E: std::error::Error + Send + Sync + 'static>(
        &mut self,
        read: impl Future<Output = Result<T, E>>,
    ) -> Result<T, DbError> {
        let cpu = &mut self.cpu;
        let work = async {
            let mut read = pin!(read);
            if let Some(outcome) = poll_immediate(&mut read).await {
                return outcome;
            }
            let Some(cpu) = cpu else {
                return read.await;
            };
            cpu.give_up();
            // The Store read permit is gone when this returns.
            let outcome = read.await;
            cpu.take().await;
            outcome
        };
        Self::block_on(&self.handle, &self.cancel, work)?.map_err(|err| DbError::new(err, true))
    }
}

/// Synchronous database read error produced by [`Blocking`]. It keeps the error of the database that
/// is read, which [`DatabaseError::downcast_ref`] returns.
pub type DbError = DatabaseError;

/// A database error that is only a text.
pub(crate) fn db_error(text: impl Into<AnyError>) -> DbError {
    DbError::new(text.into(), true)
}

/// Adapts an [`AsyncDatabase`] into a synchronous [`Database`] for simulation threads,
/// honouring [`Cancel`] deadlines and caller disconnects.
#[derive(Debug)]
pub struct Blocking<D> {
    db: D,
    seat: Seat,
}

impl<D> Blocking<D> {
    /// Wraps `db` for the thread that has `seat`.
    pub const fn new(db: D, seat: Seat) -> Self {
        Self { db, seat }
    }
}

impl<D: AsyncDatabase> Database for Blocking<D> {
    type Error = DbError;

    fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, DbError> {
        self.seat.read(self.db.get_account(*address))
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<Bytecode, DbError> {
        self.seat.read(self.db.get_code_by_hash(*code_hash))
    }

    fn get_storage(&mut self, address: &Address, key: &Word) -> Result<Word, DbError> {
        self.seat.read(self.db.get_storage(*address, *key))
    }

    fn get_block_hash(&mut self, number: &Word) -> Result<B256, DbError> {
        self.seat.read(self.db.get_block_hash(*number))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{atomic::AtomicUsize, mpsc};
    use tokio::task::JoinHandle;

    const MINUTE: Duration = Duration::from_secs(60);

    /// Yields until `done` returns true. Fails after a minute, which only a broken test takes.
    async fn until(what: &str, done: impl Fn() -> bool) {
        let wait = async {
            while !done() {
                tokio::task::yield_now().await;
            }
        };
        let result = tokio::time::timeout(MINUTE, wait).await;
        result.unwrap_or_else(|_| panic!("timed out: {what}"));
    }

    /// Whether `pool` has no job, and nobody holds one of its CPU slots or places.
    fn is_idle(pool: &SimPool, cpus: usize, places: usize) -> bool {
        let state = pool.owner.shared.state.lock();
        state.queue.is_empty()
            && state.idle == state.threads
            && pool.cpu.available_permits() == cpus
            && pool.places.available_permits() == places
    }

    /// Calls that read once, then run until the test lets them end.
    struct Calls {
        /// One permit lets one read return.
        answers: Semaphore,
        /// Stands for the read permits of the Store.
        reads: Semaphore,
        /// Reads that wait for an answer, and that were answered.
        waiting: AtomicUsize,
        answered: AtomicUsize,
        /// Calls that run now, and the most that ever did.
        running: AtomicUsize,
        most: AtomicUsize,
        /// One message ends one call.
        end: Mutex<mpsc::Receiver<()>>,
    }

    const READS: usize = 100;

    impl Calls {
        fn new() -> (Arc<Self>, mpsc::Sender<()>) {
            let (sender, end) = mpsc::channel();
            let calls = Self {
                answers: Semaphore::new(0),
                reads: Semaphore::new(READS),
                waiting: AtomicUsize::new(0),
                answered: AtomicUsize::new(0),
                running: AtomicUsize::new(0),
                most: AtomicUsize::new(0),
                end: Mutex::new(end),
            };
            (Arc::new(calls), sender)
        }

        fn waiting(&self) -> usize {
            self.waiting.load(Ordering::SeqCst)
        }

        fn running(&self) -> usize {
            self.running.load(Ordering::SeqCst)
        }

        /// A job that reads, if `reads`, and then runs.
        fn job(self: &Arc<Self>, reads: bool) -> impl FnOnce(Seat) -> Outcome + Send + 'static {
            let calls = Arc::clone(self);
            move |seat| {
                let mut db = Blocking::new(Gate(Arc::clone(&calls)), seat);
                if reads {
                    db.get_storage(&Address::ZERO, &Word::ZERO)
                        .map_err(|err| ExecutionError::Internal(err.to_string()))?;
                }
                let running = calls.running.fetch_add(1, Ordering::SeqCst) + 1;
                calls.most.fetch_max(running, Ordering::SeqCst);
                let ended = calls.end.lock().recv_timeout(MINUTE);
                calls.running.fetch_sub(1, Ordering::SeqCst);
                ended.expect("the test ends each call");
                Ok(())
            }
        }
    }

    type Outcome = Result<(), ExecutionError>;

    struct Gate(Arc<Calls>);

    impl AsyncDatabase for Gate {
        type Error = DbError;

        async fn get_account(&mut self, _: Address) -> Result<Option<AccountInfo>, DbError> {
            Ok(None)
        }

        async fn get_code_by_hash(&mut self, _: B256) -> Result<Bytecode, DbError> {
            Ok(Bytecode::default())
        }

        async fn get_storage(&mut self, _: Address, _: Word) -> Result<Word, DbError> {
            struct Waiting<'a>(&'a AtomicUsize);
            impl Drop for Waiting<'_> {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                }
            }
            let _read = self.0.reads.acquire().await;
            self.0.waiting.fetch_add(1, Ordering::SeqCst);
            let _waiting = Waiting(&self.0.waiting);
            self.0.answers.acquire().await.unwrap().forget();
            self.0.answered.fetch_add(1, Ordering::SeqCst);
            Ok(Word::ZERO)
        }

        async fn get_block_hash(&mut self, _: Word) -> Result<B256, DbError> {
            Ok(B256::ZERO)
        }
    }

    fn start(
        pool: &SimPool,
        share: Option<&Share>,
        within: Duration,
        job: impl FnOnce(Seat) -> Outcome + Send + 'static,
    ) -> JoinHandle<Outcome> {
        let (pool, share) = (pool.clone(), share.cloned());
        let deadline = Instant::now() + within;
        tokio::spawn(async move { pool.run(None, share, deadline, job).await })
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn threads_and_the_queue_are_limited() {
        let pool = SimPool::new(1, 1, 1);
        let (calls, end) = Calls::new();
        let first = start(&pool, None, MINUTE, calls.job(false));
        until("the first call runs", || calls.running() == 1).await;
        let second = start(&pool, None, MINUTE, calls.job(false));
        let queued = || pool.owner.shared.state.lock().queue.len() == 1;
        until("the second call is queued", queued).await;
        let third = start(&pool, None, MINUTE, calls.job(false)).await.unwrap();
        assert!(matches!(third, Err(ExecutionError::Pool(PoolError::Busy))));
        for call in [first, second] {
            end.send(()).unwrap();
            call.await.unwrap().unwrap();
        }
        until("the pool is idle", || is_idle(&pool, 1, 2)).await;
    }

    /// A simulation keeps its place while it has no thread between two runs. So others are refused
    /// as if it had one, and it is not when it runs again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_place_is_kept_between_runs() {
        let pool = SimPool::new(1, 1, 1);
        let (calls, end) = Calls::new();
        let deadline = Instant::now() + MINUTE;
        let mut place = None;
        end.send(()).unwrap();
        let first = pool.run(Some(&mut place), None, deadline, calls.job(false));
        let first: Outcome = first.await;
        first.unwrap();
        assert_eq!(pool.places.available_permits(), 1);

        let second = start(&pool, None, MINUTE, calls.job(false));
        until("the second simulation runs", || calls.running() == 1).await;
        let third = start(&pool, None, MINUTE, calls.job(false)).await.unwrap();
        assert!(matches!(third, Err(ExecutionError::Pool(PoolError::Busy))));

        // The first one waits for the thread again, in the queue.
        let again = tokio::spawn({
            let (pool, job) = (pool.clone(), calls.job(false));
            async move { pool.run(Some(&mut place), None, deadline, job).await }
        });
        let queued = || pool.owner.shared.state.lock().queue.len() == 1;
        until("the first simulation is queued", queued).await;
        assert_eq!(pool.places.available_permits(), 0);
        for call in [second, again] {
            end.send(()).unwrap();
            call.await.unwrap().unwrap();
        }
        until("the pool is idle", || is_idle(&pool, 1, 2)).await;
    }

    /// A simulation that runs once has its place only as long as a thread or the queue has its job,
    /// whenever its caller asks for the result.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_single_run_leaves_no_place_with_its_caller() {
        let pool = SimPool::new(1, 1, 0);
        let (calls, end) = Calls::new();
        let deadline = Instant::now() + MINUTE;
        let mut run = Box::pin(pool.run(None, None, deadline, calls.job(false)));
        assert!(futures::poll!(&mut run).is_pending());
        until("the simulation runs", || calls.running() == 1).await;
        end.send(()).unwrap();
        until("the pool is idle", || is_idle(&pool, 1, 1)).await;
        let outcome: Outcome = run.await;
        outcome.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cloned_pool_stays_open_when_one_handle_drops() {
        let pool = SimPool::new(1, 1, 2);
        drop(pool.clone());
        start(&pool, None, MINUTE, |_| Ok(()))
            .await
            .unwrap()
            .unwrap();
    }

    /// Calls that wait for the Store do so at once. When they are answered at once, they still use
    /// no more than the CPU slots.
    #[tokio::test(flavor = "multi_thread")]
    async fn only_calls_with_a_slot_run() {
        const CALLS: usize = 8;
        let pool = SimPool::new(2, CALLS, 0);
        let (calls, end) = Calls::new();
        let started: Vec<_> = (0..CALLS)
            .map(|_| start(&pool, None, MINUTE, calls.job(true)))
            .collect();
        until("every call waits", || calls.waiting() == CALLS).await;
        until("no slot is held", || pool.cpu.available_permits() == 2).await;

        calls.answers.add_permits(CALLS);
        let answered = || calls.answered.load(Ordering::SeqCst) == CALLS;
        until("every call is answered", answered).await;
        // Those that wait for a slot hold no read permit.
        let free = || calls.reads.available_permits() == READS;
        until("no read permit is held", free).await;
        for left in (1..=CALLS).rev() {
            until("a slot is taken", || calls.running() == left.min(2)).await;
            end.send(()).unwrap();
            until("a call ends", || calls.running() < left).await;
        }
        for call in started {
            call.await.unwrap().unwrap();
        }
        assert_eq!(calls.most.load(Ordering::SeqCst), 2);
        until("the pool is idle", || is_idle(&pool, 2, CALLS)).await;
    }

    /// The reads that memory answers do not cost a call its turn.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_read_from_memory_keeps_the_slot() {
        let pool = SimPool::new(1, 2, 0);
        let (calls, end) = Calls::new();
        let (go, wait) = mpsc::channel::<()>();
        let gate = Gate(Arc::clone(&calls));
        let first = start(&pool, None, MINUTE, move |seat| {
            let mut db = Blocking::new(gate, seat);
            wait.recv_timeout(MINUTE).unwrap();
            db.get_account(&Address::ZERO).unwrap();
            assert_eq!(db.db.0.running(), 0, "another call got the slot");
            Ok(())
        });
        until("the first call runs", || pool.cpu.available_permits() == 0).await;
        // It waits for the slot, and would get it as soon as it is given up.
        let second = start(&pool, None, MINUTE, calls.job(false));
        let both = || pool.owner.shared.state.lock().threads == 2;
        until("the second call has a thread", both).await;
        go.send(()).unwrap();
        first.await.unwrap().unwrap();
        end.send(()).unwrap();
        second.await.unwrap().unwrap();
    }

    /// Whatever a call waits for when its request is dropped or its deadline passes, it ends, and
    /// gives back everything.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_call_ends_wherever_it_waits() {
        const SOON: Duration = Duration::from_millis(100);
        for dropped in [true, false] {
            let within = if dropped { MINUTE } else { SOON };
            let stop = async |call: JoinHandle<Outcome>| {
                if dropped {
                    call.abort();
                    assert!(call.await.unwrap_err().is_cancelled());
                } else {
                    let result = call.await.unwrap();
                    assert!(
                        matches!(result, Err(ExecutionError::TimedOut)),
                        "{result:?}"
                    );
                }
            };

            // For a read.
            let pool = SimPool::new(1, 2, 1);
            let (calls, end) = Calls::new();
            let reading = start(&pool, None, within, calls.job(true));
            until("a call reads", || calls.waiting() == 1).await;
            stop(reading).await;
            until("the pool is idle", || is_idle(&pool, 1, 3)).await;
            assert_eq!(calls.reads.available_permits(), READS);

            // For the first slot, for one after a read, and in the queue.
            let back = start(&pool, None, within, calls.job(true));
            until("a call reads", || calls.waiting() == 1).await;
            let busy = start(&pool, None, MINUTE, calls.job(false));
            until("a call has the slot", || calls.running() == 1).await;
            calls.answers.add_permits(1);
            until("the read is answered", || calls.waiting() == 0).await;
            let queued = start(&pool, None, within, calls.job(false));
            let queue = || pool.owner.shared.state.lock().queue.len();
            until("a call is queued", || queue() == 1 || queued.is_finished()).await;
            stop(queued).await;
            until("the queue is empty", || queue() == 0).await;
            stop(back).await;
            let idle = || pool.owner.shared.state.lock().idle;
            until("its thread is free", || idle() == 1).await;
            let first = start(&pool, None, within, calls.job(false));
            let started = || idle() == 0 || first.is_finished();
            until("a call waits for its first slot", started).await;
            stop(first).await;
            until("its thread is free", || idle() == 1).await;

            // None of them has run, or taken the slot from the one that has it.
            assert_eq!((calls.running(), pool.cpu.available_permits()), (1, 0));
            end.send(()).unwrap();
            busy.await.unwrap().unwrap();
            until("the pool is idle", || is_idle(&pool, 1, 3)).await;
            assert_eq!(calls.most.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_panic_gives_everything_back() {
        let pool = SimPool::new(1, 1, 0);
        let (calls, end) = Calls::new();
        let share = Share::new(1, 1);
        for after_a_read in [false, true] {
            let gate = Gate(Arc::clone(&calls));
            calls.answers.add_permits(usize::from(after_a_read));
            let call = start(&pool, Some(&share), MINUTE, move |seat| {
                let mut db = Blocking::new(gate, seat);
                if after_a_read {
                    db.get_storage(&Address::ZERO, &Word::ZERO).unwrap();
                }
                panic!("boom");
            });
            let result = call.await.unwrap();
            assert!(matches!(result, Err(ExecutionError::Internal(_))));
            until("the pool is idle", || is_idle(&pool, 1, 1)).await;
            let free = (
                share.queue.available_permits(),
                share.line.available_permits(),
            );
            assert_eq!(free, (1, 1));
        }
        // The same thread takes the next call.
        end.send(()).unwrap();
        let next = start(&pool, Some(&share), MINUTE, calls.job(false));
        next.await.unwrap().unwrap();
        assert_eq!(pool.owner.shared.state.lock().threads, 1);
    }

    /// A client alone uses every CPU slot, whatever its share. Its calls do not fill the queue.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_alone_uses_every_slot() {
        let pool = SimPool::new(2, 3, 2);
        let (many, end_many) = Calls::new();
        let (one, end_one) = Calls::new();
        let share = Share::new(1, 1);
        let started: Vec<_> = (0..3)
            .map(|_| start(&pool, Some(&share), MINUTE, many.job(false)))
            .collect();
        until("two of its calls run", || many.running() == 2).await;
        let threads = || pool.owner.shared.state.lock().threads;
        until("the third has a thread", || threads() == 3).await;

        // All threads are taken. More calls of the client leave a place in the queue.
        let more: Vec<_> = (0..4)
            .map(|_| start(&pool, Some(&share), MINUTE, many.job(false)))
            .collect();
        let queue = || pool.owner.shared.state.lock().queue.len();
        until("one of them is queued", || queue() == 1).await;
        let other = Share::new(1, 1);
        let call = start(&pool, Some(&other), MINUTE, one.job(false));
        until("another client is queued too", || queue() == 2).await;

        for _ in 0..7 {
            end_many.send(()).unwrap();
        }
        end_one.send(()).unwrap();
        for call in started.into_iter().chain(more).chain([call]) {
            call.await.unwrap().unwrap();
        }
        assert_eq!(many.most.load(Ordering::SeqCst), 2);
        until("the pool is idle", || is_idle(&pool, 2, 5)).await;
    }

    /// Slots go to the line in order, and a client has no more calls in it than it has places. So
    /// next to a client with many calls, the only call of another waits for two releases of a slot:
    /// one for the call ahead of it, and one for itself.
    #[tokio::test]
    async fn slots_go_round_the_clients() {
        let slots = Arc::new(Semaphore::new(1));
        let lines = [(); 2].map(|()| Arc::new(Semaphore::new(1)));
        let call = |client: usize| CpuSlot {
            line: Some(Arc::clone(&lines[client])),
            slots: Arc::clone(&slots),
            held: None,
        };
        let [mut a1, mut a2, mut a3, mut b] = [0, 0, 0, 1].map(call);
        a1.take().await;

        // The second call of the first client stands in line, and the other client behind it. The
        // third call waits for the place of its client.
        let mut second = Box::pin(a2.take());
        let mut third = Box::pin(a3.take());
        let mut other = Box::pin(b.take());
        assert!(futures::poll!(&mut second).is_pending());
        assert!(futures::poll!(&mut third).is_pending());
        assert!(futures::poll!(&mut other).is_pending());

        // The first release is for the call ahead. The third call stands in line now, at its end.
        a1.give_up();
        assert!(futures::poll!(&mut second).is_ready());
        assert!(futures::poll!(&mut third).is_pending());
        assert!(futures::poll!(&mut other).is_pending());
        drop(second);
        a2.give_up();
        assert!(futures::poll!(&mut other).is_ready());
        assert!(futures::poll!(&mut third).is_pending());
        drop(other);
        b.give_up();
        assert!(futures::poll!(&mut third).is_ready());
        drop(third);
        a3.give_up();

        let free = |semaphore: &Arc<Semaphore>| semaphore.available_permits();
        assert_eq!((free(&slots), lines.each_ref().map(free)), (1, [1, 1]));
    }
}
