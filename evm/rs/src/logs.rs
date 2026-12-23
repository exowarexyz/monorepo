//! Multi-index `eth_getLogs` query planner with bounded memory and streaming frame budgets.
//!
//! Each log is indexed in `LOG` (primary), `LOG_ADDRESS` (by emitter address), and `LOG_TOPIC`
//! (by topic position `0..=3` and topic hash). Because every key ends with the big-endian
//! `(block_number, log_index)` position, any single address or topic value over a block range
//! scans as one ordered contiguous range of pointers.
//!
//! Queries probe constrained dimensions, drive from the smallest complete dimension (intersecting
//! with all other complete dimensions), or fall back to the highest-selectivity dimension (with
//! one fallback to address if a topic overflows), then stream and verify matching `LOG` rows.

use crate::{
    reader::{chain_marker_range, ChainMatch, LogLimits, ReadError, Reader, Snapshot},
    schema::{self, Key, Malformed, Position, RawLogSize},
    store::{LogFrameBudget, TransportOverflow, ACTIVE_LOG_FRAME_BUDGET},
};
use alloy_rpc_types_eth::{Filter, Log};
use bytes::Bytes;
use exoware_sdk::{RangeManyRange, RangeMode};
use foldhash::{HashSet, HashSetExt as _};
use futures::{StreamExt as _, TryStreamExt as _};
use parking_lot::Mutex;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use tokio::{sync::Notify, time::Instant};

/// Default maximum logs returned by one `eth_getLogs` query.
pub const MAX_LOG_RESULTS: usize = 10_000;
/// Default maximum estimated JSON bytes returned by one `eth_getLogs` query.
pub const MAX_LOG_BYTES: usize = 25 * 1024 * 1024;
/// Default shared cap on buffered wire frames and decoded logs across concurrent queries on one
/// [`Reader`].
pub const DEFAULT_LOG_MEMORY_BYTES: usize = 64 * 1024 * 1024;
/// Maximum candidate log pointers scanned before refusing a query as too broad.
pub const MAX_LOG_CANDIDATES: usize = 100_000;

const PROBE_ROWS: usize = 1_024;
const MAX_PROBE_ROWS: usize = 16_384;
const MAX_ALTERNATIVES: usize = 256;
const RANGE_CONCURRENCY: usize = 16;
const FETCH_ROWS: usize = 64;
const FETCH_CONCURRENCY: usize = 4;
const LOG_FRAME_ROWS: usize = 8;
const LARGE_LOG_ESTIMATE: usize = 512 * 1024;
const MIN_ROW_ESTIMATE: usize = 16 * 1024;

/// External byte reservation hook for a log query (for example, an RPC response/batch budget).
///
/// Called with the estimated JSON byte cost of each matching log *before* copying its payload
/// into a decoded [`Log`]. Returning `Err` aborts the query immediately.
pub trait LogReservation: Send + Sync {
    /// Reserves `bytes` for one matching log before copying its payload.
    fn reserve(&self, bytes: usize) -> Result<(), ReserveRejected>;

    /// Upper bound on bytes that may still be reserved.
    fn remaining(&self) -> usize;

    /// Total cap of the external reservation.
    fn limit(&self) -> usize;
}

/// Why an external [`LogReservation`] rejected a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReserveRejected {
    /// The query or response exceeded its own byte cap.
    ResponseLimit {
        /// Configured cap in bytes.
        max: usize,
    },
    /// Transient per-client or server-wide in-flight memory pressure.
    InFlight(String),
}

#[derive(Debug)]
pub(crate) struct BytePool {
    cap: usize,
    used: AtomicUsize,
    high_water: AtomicUsize,
    live: AtomicUsize,
    peak_live: AtomicUsize,
    observed_row: AtomicUsize,
    freed: Notify,
}

impl BytePool {
    pub(crate) fn new(cap: usize) -> Arc<Self> {
        let cap = cap.max(1);
        Arc::new(Self {
            cap,
            used: AtomicUsize::new(0),
            high_water: AtomicUsize::new(0),
            live: AtomicUsize::new(0),
            peak_live: AtomicUsize::new(0),
            observed_row: AtomicUsize::new(
                LARGE_LOG_ESTIMATE.min(cap).max(MIN_ROW_ESTIMATE.min(cap)),
            ),
            freed: Notify::new(),
        })
    }

    pub(crate) const fn cap(&self) -> usize {
        self.cap
    }

    pub(crate) fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    pub(crate) fn high_water(&self) -> usize {
        self.high_water.load(Ordering::Acquire)
    }

    pub(crate) fn live(&self) -> usize {
        self.live.load(Ordering::Acquire)
    }

    pub(crate) fn peak_live(&self) -> usize {
        self.peak_live.load(Ordering::Acquire)
    }

    pub(crate) fn reset_peak_live(&self) {
        self.peak_live
            .store(self.live.load(Ordering::Acquire), Ordering::Release);
    }

    pub(crate) fn add_live(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let prev = self.live.fetch_add(bytes, Ordering::AcqRel);
        self.peak_live
            .fetch_max(prev.saturating_add(bytes), Ordering::AcqRel);
    }

    pub(crate) fn sub_live(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let _ = self
            .live
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                Some(current.saturating_sub(bytes))
            });
    }

    fn estimated_row_bytes(&self) -> usize {
        self.observed_row.load(Ordering::Relaxed)
    }

    pub(crate) fn observe_row_bytes(&self, bytes: usize) {
        let sample = bytes.max(MIN_ROW_ESTIMATE);
        let _ = self
            .observed_row
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |prev| {
                let next = if sample >= prev {
                    sample
                } else {
                    prev.saturating_sub(prev.saturating_sub(sample) / 16)
                        .max(MIN_ROW_ESTIMATE)
                };
                Some(next)
            });
    }

    fn try_take(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let Ok(prev) = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current
                    .checked_add(bytes)
                    .filter(|total| *total <= self.cap)
            })
        else {
            return false;
        };
        self.high_water
            .fetch_max(prev.saturating_add(bytes), Ordering::AcqRel);
        true
    }

    fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let _ = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                Some(current.saturating_sub(bytes))
            });
        self.freed.notify_waiters();
    }

    fn try_reserve(self: &Arc<Self>, bytes: usize) -> Option<BytePermit> {
        self.try_take(bytes).then(|| BytePermit {
            pool: Arc::clone(self),
            bytes,
        })
    }

    async fn wait_reserve(self: &Arc<Self>, bytes: usize) -> Option<BytePermit> {
        if bytes > self.cap {
            return None;
        }
        loop {
            let notified = self.freed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(permit) = self.try_reserve(bytes) {
                return Some(permit);
            }
            notified.await;
        }
    }
}

#[derive(Debug)]
pub(crate) struct BytePermit {
    pool: Arc<BytePool>,
    bytes: usize,
}

impl BytePermit {
    pub(crate) fn empty(pool: &Arc<BytePool>) -> Self {
        Self {
            pool: Arc::clone(pool),
            bytes: 0,
        }
    }

    pub(crate) const fn bytes(&self) -> usize {
        self.bytes
    }

    pub(crate) fn try_grow(&mut self, extra: usize) -> bool {
        if !self.pool.try_take(extra) {
            return false;
        }
        self.bytes = self.bytes.saturating_add(extra);
        true
    }

    pub(crate) fn shrink(&mut self, to: usize) {
        if let Some(excess) = self.bytes.checked_sub(to) {
            if excess > 0 {
                self.pool.release(excess);
                self.bytes = to;
            }
        }
    }

    pub(crate) fn resize(&mut self, target: usize) -> bool {
        if target <= self.bytes {
            self.shrink(target);
            true
        } else {
            self.try_grow(target.saturating_sub(self.bytes))
        }
    }

    pub(crate) fn split(&mut self, amount: usize) -> Self {
        let moved = self.bytes.min(amount);
        self.bytes = self.bytes.saturating_sub(moved);
        Self {
            pool: Arc::clone(&self.pool),
            bytes: moved,
        }
    }

    fn absorb(&mut self, mut other: Self) {
        debug_assert!(Arc::ptr_eq(&self.pool, &other.pool));
        self.bytes = self.bytes.saturating_add(other.bytes);
        other.bytes = 0;
    }
}

impl Drop for BytePermit {
    fn drop(&mut self) {
        self.pool.release(self.bytes);
    }
}

#[derive(Debug)]
pub(crate) struct LiveBytesGuard {
    pool: Arc<BytePool>,
    bytes: usize,
}

impl LiveBytesGuard {
    pub(crate) fn empty(pool: &Arc<BytePool>) -> Self {
        Self {
            pool: Arc::clone(pool),
            bytes: 0,
        }
    }

    pub(crate) const fn bytes(&self) -> usize {
        self.bytes
    }

    pub(crate) fn take(&mut self) -> Self {
        let moved = self.bytes;
        self.bytes = 0;
        Self {
            pool: Arc::clone(&self.pool),
            bytes: moved,
        }
    }

    pub(crate) fn add(&mut self, extra: usize) {
        if extra > 0 {
            self.pool.add_live(extra);
            self.bytes = self.bytes.saturating_add(extra);
        }
    }

    pub(crate) fn sub(&mut self, amount: usize) {
        let drop_bytes = self.bytes.min(amount);
        if drop_bytes > 0 {
            self.bytes = self.bytes.saturating_sub(drop_bytes);
            self.pool.sub_live(drop_bytes);
        }
    }

    pub(crate) fn clear(&mut self) {
        self.sub(self.bytes);
    }

    pub(crate) fn transfer_to(&mut self, other: &mut Self, amount: usize) {
        debug_assert!(Arc::ptr_eq(&self.pool, &other.pool));
        let moved = self.bytes.min(amount);
        self.bytes = self.bytes.saturating_sub(moved);
        other.bytes = other.bytes.saturating_add(moved);
    }

    fn absorb(&mut self, mut other: Self) {
        debug_assert!(Arc::ptr_eq(&self.pool, &other.pool));
        self.bytes = self.bytes.saturating_add(other.bytes);
        other.bytes = 0;
    }
}

impl Drop for LiveBytesGuard {
    fn drop(&mut self) {
        self.pool.sub_live(self.bytes);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LogMode {
    Collect,
    CountOnly,
}

struct Dimension {
    ranges: Vec<(Key, Key)>,
    rank: u8,
}

struct Probed {
    positions: Vec<Position>,
    complete: bool,
}

#[derive(Clone, Debug)]
enum LimitAbort {
    TooManyResults(usize),
    TooManyBytes(usize),
    FrameTooLarge(usize),
    ResponseLimit(usize),
    InFlight(String),
}

impl LimitAbort {
    fn into_error(self) -> ReadError {
        match self {
            Self::TooManyResults(max) => ReadError::TooManyResults { max },
            Self::TooManyBytes(max) | Self::FrameTooLarge(max) => ReadError::TooManyBytes { max },
            Self::ResponseLimit(max) => ReadError::ResponseLimit { max },
            Self::InFlight(msg) => ReadError::InFlight(msg),
        }
    }

    const fn is_query_limit(&self) -> bool {
        matches!(self, Self::TooManyResults(_) | Self::TooManyBytes(_))
    }
}

struct QueryBudget<'a> {
    limits: LogLimits,
    memory: &'a Arc<BytePool>,
    external: Option<&'a dyn LogReservation>,
    results: AtomicUsize,
    json_bytes: AtomicUsize,
    aborted: AtomicBool,
    confirmed_abort: AtomicBool,
    confirmed_query_limit: AtomicBool,
    first_abort: Mutex<Option<LimitAbort>>,
}

impl<'a> QueryBudget<'a> {
    fn new(
        limits: LogLimits,
        memory: &'a Arc<BytePool>,
        external: Option<&'a dyn LogReservation>,
    ) -> Self {
        Self {
            limits,
            memory,
            external,
            results: AtomicUsize::new(0),
            json_bytes: AtomicUsize::new(0),
            aborted: AtomicBool::new(false),
            confirmed_abort: AtomicBool::new(false),
            confirmed_query_limit: AtomicBool::new(false),
            first_abort: Mutex::new(None),
        }
    }

    fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::Acquire)
    }

    fn is_confirmed_aborted(&self) -> bool {
        self.confirmed_abort.load(Ordering::Acquire)
    }

    fn exceeded_query_limits(&self) -> bool {
        self.first_abort
            .lock()
            .as_ref()
            .is_some_and(LimitAbort::is_query_limit)
    }

    fn query_limit_confirmed(&self) -> bool {
        self.confirmed_query_limit.load(Ordering::Acquire)
    }

    fn confirm_abort(&self, err: &ReadError) {
        match err {
            ReadError::TooManyResults { max } => {
                let _ = self.record_abort(LimitAbort::TooManyResults(*max));
                self.confirmed_abort.store(true, Ordering::Release);
                if self.exceeded_query_limits() {
                    self.confirmed_query_limit.store(true, Ordering::Release);
                }
            }
            ReadError::TooManyBytes { max } => {
                let is_query_limit = {
                    let mut slot = self.first_abort.lock();
                    slot.get_or_insert(LimitAbort::TooManyBytes(*max))
                        .is_query_limit()
                };
                self.aborted.store(true, Ordering::Release);
                self.confirmed_abort.store(true, Ordering::Release);
                if is_query_limit {
                    self.confirmed_query_limit.store(true, Ordering::Release);
                }
            }
            ReadError::ResponseLimit { max } => {
                let _ = self.record_abort(LimitAbort::ResponseLimit(*max));
                self.confirmed_abort.store(true, Ordering::Release);
            }
            ReadError::InFlight(msg) => {
                let _ = self.record_abort(LimitAbort::InFlight(msg.clone()));
                self.confirmed_abort.store(true, Ordering::Release);
            }
            ReadError::ChainMismatch { .. }
            | ReadError::VersionMismatch { .. }
            | ReadError::NotAvailable { .. }
            | ReadError::QueryTooBroad { .. }
            | ReadError::MissingCode(_)
            | ReadError::Malformed(_)
            | ReadError::Store(_)
            | ReadError::Transport(_) => {
                if self.is_aborted() {
                    self.confirmed_abort.store(true, Ordering::Release);
                }
            }
        }
    }

    fn record_abort(&self, abort: LimitAbort) -> ReadError {
        let mut slot = self.first_abort.lock();
        let chosen = slot.get_or_insert(abort).clone();
        self.aborted.store(true, Ordering::Release);
        chosen.into_error()
    }

    fn abort_error(&self) -> ReadError {
        self.first_abort.lock().clone().map_or(
            ReadError::TooManyBytes {
                max: self.limits.bytes,
            },
            LimitAbort::into_error,
        )
    }

    fn in_flight_error(&self) -> ReadError {
        let max = self.memory.cap();
        self.record_abort(LimitAbort::InFlight(format!(
            "server busy: too many log bytes in flight (limit {max}); retry"
        )))
    }

    fn remaining_bytes(&self) -> usize {
        let query_rem = self
            .limits
            .bytes
            .saturating_sub(self.json_bytes.load(Ordering::Acquire));
        self.external
            .map_or(query_rem, |ext| query_rem.min(ext.remaining()))
    }

    fn effective_cap(&self) -> usize {
        self.remaining_bytes().min(self.memory.cap())
    }

    fn commit_verified_counts(&self, results: usize, json_bytes: usize) -> Result<(), ReadError> {
        if self.is_confirmed_aborted() {
            return Err(self.abort_error());
        }
        if results > 0 {
            let count = self
                .results
                .fetch_add(results, Ordering::AcqRel)
                .saturating_add(results);
            if count > self.limits.results {
                let err = self.record_abort(LimitAbort::TooManyResults(self.limits.results));
                self.confirm_abort(&err);
                return Err(err);
            }
        }
        if json_bytes > 0 {
            let prev = self.json_bytes.fetch_add(json_bytes, Ordering::AcqRel);
            if prev.saturating_add(json_bytes) > self.limits.bytes {
                let err = self.record_abort(LimitAbort::TooManyBytes(self.limits.bytes));
                self.confirm_abort(&err);
                return Err(err);
            }
        }
        Ok(())
    }

    fn reserve_external(&self, json_bytes: usize) -> Result<(), ReadError> {
        if json_bytes == 0 {
            return Ok(());
        }
        if let Some(ext) = self.external {
            if let Err(rejected) = ext.reserve(json_bytes) {
                let abort = match rejected {
                    ReserveRejected::ResponseLimit { max } => LimitAbort::ResponseLimit(max),
                    ReserveRejected::InFlight(msg) => LimitAbort::InFlight(msg),
                };
                let err = self.record_abort(abort);
                self.confirm_abort(&err);
                return Err(err);
            }
        }
        Ok(())
    }

    fn reserve_count(&self, size: RawLogSize) -> Result<(), ReadError> {
        if self.is_aborted() {
            return Err(self.abort_error());
        }
        let count = self
            .results
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        if count > self.limits.results {
            return Err(self.record_abort(LimitAbort::TooManyResults(self.limits.results)));
        }
        let prev = self.json_bytes.fetch_add(size.json_bytes, Ordering::AcqRel);
        if prev.saturating_add(size.json_bytes) > self.limits.bytes {
            return Err(self.record_abort(LimitAbort::TooManyBytes(self.limits.bytes)));
        }
        Ok(())
    }

    fn reserve_match(
        &self,
        size: RawLogSize,
        decoded_permit: &mut BytePermit,
        decoded_live: &mut LiveBytesGuard,
    ) -> Result<(), ReadError> {
        self.reserve_count(size)?;
        if !decoded_permit.try_grow(size.decoded_bytes) {
            if decoded_permit.bytes().saturating_add(size.decoded_bytes) > self.memory.cap() {
                let max = self.limits.bytes.min(self.memory.cap());
                return Err(self.record_abort(LimitAbort::FrameTooLarge(max)));
            }
            return Err(self.in_flight_error());
        }
        decoded_live.add(size.decoded_bytes);
        if let Some(ext) = self.external {
            if let Err(rejected) = ext.reserve(size.json_bytes) {
                let abort = match rejected {
                    ReserveRejected::ResponseLimit { max } => LimitAbort::ResponseLimit(max),
                    ReserveRejected::InFlight(msg) => LimitAbort::InFlight(msg),
                };
                return Err(self.record_abort(abort));
            }
        }
        Ok(())
    }
}

fn classify_stream_error(
    err: exoware_sdk::ClientError,
    frame_budget: &LogFrameBudget,
    budget: &QueryBudget<'_>,
    decoded_bytes: usize,
) -> ReadError {
    match frame_budget.overflow() {
        Some(TransportOverflow::CompressedFrame) => {
            ReadError::Store(exoware_sdk::ClientError::WireFormat(
                "received compressed log frame despite identity encoding".into(),
            ))
        }
        Some(TransportOverflow::PoolExhausted { frame_bytes }) => {
            let self_bytes = decoded_bytes
                .saturating_add(frame_budget.retained_bytes())
                .saturating_add(frame_bytes);
            if self_bytes > budget.memory.cap() {
                let max = budget.limits.bytes.min(budget.memory.cap());
                budget.record_abort(LimitAbort::FrameTooLarge(max))
            } else {
                budget.in_flight_error()
            }
        }
        None => ReadError::Store(err),
    }
}

fn log_frame_rows(effective_cap: usize) -> usize {
    const TWO_LARGE_LOGS: usize = LARGE_LOG_ESTIMATE * 2;
    (effective_cap / TWO_LARGE_LOGS).clamp(1, LOG_FRAME_ROWS)
}

fn prefetch_allowance(memory: &BytePool, frame_rows: usize, min_row: usize) -> usize {
    let cap = memory.cap();
    let max_share = (cap / 2).max(1).min(cap);
    let per_row = memory
        .estimated_row_bytes()
        .max(min_row)
        .max(MIN_ROW_ESTIMATE)
        .max(1);
    frame_rows.saturating_mul(per_row).min(max_share)
}

/// Reads the logs of blocks `from..=to`. Fails if `to` is above the head of `snapshot`.
pub(crate) async fn get_logs(
    snapshot: &Snapshot,
    filter: &Filter,
    from: u64,
    to: u64,
    reservation: Option<&dyn LogReservation>,
) -> Result<Vec<Log>, ReadError> {
    snapshot.require(to)?;
    if from > to {
        return Ok(Vec::new());
    }
    let reader = snapshot.reader();
    let deadline = reader.store().read_deadline();
    let budget = QueryBudget::new(reader.log_limits, reader.log_memory(), reservation);
    let span = (
        Position {
            number: from,
            index: 0,
        },
        Position {
            number: to,
            index: u32::MAX,
        },
    );
    let dims = dimensions(filter, span);
    if dims.is_empty() {
        return scan(reader, filter, span, &budget, LogMode::Collect, deadline).await;
    }
    let cands = candidates(reader, &dims, to, deadline).await?;
    if cands.is_empty() {
        return Ok(Vec::new());
    }
    fetch(reader, filter, cands, &budget, LogMode::Collect, deadline).await
}

pub(crate) async fn logs_exceed_limits(
    snapshot: &Snapshot,
    filter: &Filter,
    from: u64,
    to: u64,
    max_results: usize,
    max_bytes: usize,
) -> Result<bool, ReadError> {
    snapshot.require(to)?;
    if from > to {
        return Ok(false);
    }
    let reader = snapshot.reader();
    let deadline = reader.store().read_deadline();
    let budget = QueryBudget::new(
        LogLimits {
            results: max_results,
            bytes: max_bytes,
        },
        reader.log_memory(),
        None,
    );
    let span = (
        Position {
            number: from,
            index: 0,
        },
        Position {
            number: to,
            index: u32::MAX,
        },
    );
    let dims = dimensions(filter, span);
    let result = if dims.is_empty() {
        scan(reader, filter, span, &budget, LogMode::CountOnly, deadline)
            .await
            .map(|_| ())
    } else {
        let cands = candidates(reader, &dims, to, deadline).await?;
        if cands.is_empty() {
            return Ok(false);
        }
        fetch(reader, filter, cands, &budget, LogMode::CountOnly, deadline)
            .await
            .map(|_| ())
    };
    match result {
        Ok(()) => Ok(false),
        Err(ReadError::TooManyResults { .. } | ReadError::TooManyBytes { .. })
            if budget.query_limit_confirmed() =>
        {
            Ok(true)
        }
        Err(err) => Err(err),
    }
}

fn dimensions(filter: &Filter, (first, last): (Position, Position)) -> Vec<Dimension> {
    let mut dims = Vec::new();
    if !filter.address.is_empty() && filter.address.len() <= MAX_ALTERNATIVES {
        let ranges = filter
            .address
            .iter()
            .map(|address| {
                (
                    schema::log_address(*address, first),
                    schema::log_address(*address, last),
                )
            })
            .collect();
        dims.push(Dimension { ranges, rank: 1 });
    }
    for (slot, topics) in (0u8..).zip(&filter.topics) {
        if topics.is_empty() || topics.len() > MAX_ALTERNATIVES {
            continue;
        }
        let ranges = topics
            .iter()
            .map(|topic| {
                (
                    schema::log_topic(slot, *topic, first),
                    schema::log_topic(slot, *topic, last),
                )
            })
            .collect();
        let rank = if slot == 0 { 0 } else { slot.saturating_add(1) };
        dims.push(Dimension { ranges, rank });
    }
    dims
}

fn verify_chain_range(reader: &Reader, rows: Vec<(Key, Bytes)>, to: u64) -> Result<(), ReadError> {
    if rows.len() > 1 {
        return Err(Malformed(format!("chain marker range returned {} rows", rows.len())).into());
    }
    let marker = rows.into_iter().next().map(|(_, value)| value);
    if reader.verify_chain_marker(marker.as_deref())? == ChainMatch::Uninitialized {
        return Err(ReadError::NotAvailable {
            block: to,
            published: None,
        });
    }
    Ok(())
}

async fn pointers(
    reader: &Reader,
    ranges: &[(Key, Key)],
    budget: usize,
    to: u64,
    deadline: Instant,
) -> Result<Probed, ReadError> {
    let read = AtomicUsize::new(0);
    let reads: Vec<_> = ranges
        .iter()
        .map(|(start, end)| pointers_of(reader, start, end, budget, to, &read, deadline))
        .collect();
    let found: Vec<Vec<Position>> = futures::stream::iter(reads)
        .buffer_unordered(RANGE_CONCURRENCY)
        .try_collect()
        .await?;
    let complete = read.load(Ordering::Relaxed) <= budget;
    Ok(Probed {
        positions: found.into_iter().flatten().collect(),
        complete,
    })
}

async fn pointers_of(
    reader: &Reader,
    start: &Key,
    end: &Key,
    budget: usize,
    to: u64,
    read: &AtomicUsize,
    deadline: Instant,
) -> Result<Vec<Position>, ReadError> {
    let mut positions = Vec::new();
    if read.load(Ordering::Relaxed) > budget {
        return Ok(positions);
    }
    let ranges = [
        chain_marker_range(),
        RangeManyRange {
            start: start.clone(),
            end: end.clone(),
            limit: budget.saturating_add(1),
            mode: RangeMode::Forward,
        },
    ];
    let mut stream = reader
        .store()
        .range_many_stream_framed_until(&ranges, 4_096, deadline)
        .await?;
    let mut chain_checked = false;
    let mut over_budget = false;
    while let Some(chunk) = stream.next_chunk().await? {
        let (marker_rows, data_rows) = split_two_range_chunk(chunk.results)?;
        if let Some(rows) = marker_rows {
            verify_chain_range(reader, rows, to)?;
            chain_checked = true;
        }
        if !over_budget && !data_rows.is_empty() {
            let count = data_rows.len();
            for (key, _) in &data_rows {
                positions.push(schema::decode_position(key)?);
            }
            let before = read.fetch_add(count, Ordering::Relaxed);
            if before.saturating_add(count) > budget {
                over_budget = true;
            }
        }
        if over_budget && chain_checked {
            break;
        }
    }
    if !chain_checked {
        return Err(Malformed(
            "range_many stream ended without reporting chain marker range".into(),
        )
        .into());
    }
    Ok(positions)
}

type TwoRangeChunk = (Option<Vec<(Key, Bytes)>>, Vec<(Key, Bytes)>);

fn split_two_range_chunk(
    results: Vec<(usize, Vec<(Key, Bytes)>)>,
) -> Result<TwoRangeChunk, ReadError> {
    let mut marker = None;
    let mut data = Vec::new();
    for (range_idx, rows) in results {
        match range_idx {
            0 => match &mut marker {
                None => marker = Some(rows),
                Some(existing) => existing.extend(rows),
            },
            1 => {
                if data.is_empty() {
                    data = rows;
                } else {
                    data.extend(rows);
                }
            }
            other => {
                return Err(Malformed(format!(
                    "range_many returned unexpected range index {other}"
                ))
                .into());
            }
        }
    }
    Ok((marker, data))
}

async fn candidates(
    reader: &Reader,
    dims: &[Dimension],
    to: u64,
    deadline: Instant,
) -> Result<Vec<Position>, ReadError> {
    if let [only] = dims {
        let all = pointers(reader, &only.ranges, MAX_LOG_CANDIDATES, to, deadline).await?;
        if !all.complete {
            return Err(ReadError::QueryTooBroad {
                max: MAX_LOG_CANDIDATES,
            });
        }
        let mut positions = all.positions;
        if only.ranges.len() > 1 {
            positions.sort_unstable();
            positions.dedup();
        }
        return Ok(positions);
    }
    let probes = futures::future::try_join_all(dims.iter().map(|dimension| {
        let budget = PROBE_ROWS
            .saturating_mul(dimension.ranges.len())
            .min(MAX_PROBE_ROWS);
        pointers(reader, &dimension.ranges, budget, to, deadline)
    }))
    .await?;
    let smallest_idx = probes
        .iter()
        .enumerate()
        .filter(|(_, probe)| probe.complete)
        .min_by_key(|(_, probe)| probe.positions.len())
        .map(|(idx, _)| idx);
    let mut positions = if let Some(idx) = smallest_idx {
        intersect_probes(probes, idx)
    } else {
        drop(probes);
        fallback_candidates(reader, dims, to, deadline).await?
    };
    positions.sort_unstable();
    positions.dedup();
    Ok(positions)
}

async fn fallback_candidates(
    reader: &Reader,
    dims: &[Dimension],
    to: u64,
    deadline: Instant,
) -> Result<Vec<Position>, ReadError> {
    let mut ordered: Vec<&Dimension> = dims.iter().collect();
    ordered.sort_by_key(|a| std::cmp::Reverse(a.rank));
    for dim in ordered {
        let all = pointers(reader, &dim.ranges, MAX_LOG_CANDIDATES, to, deadline).await?;
        if all.complete {
            return Ok(all.positions);
        }
    }
    Err(ReadError::QueryTooBroad {
        max: MAX_LOG_CANDIDATES,
    })
}

fn intersect_probes(mut probes: Vec<Probed>, smallest_idx: usize) -> Vec<Position> {
    let mut positions = probes
        .get_mut(smallest_idx)
        .map_or_else(Vec::new, |p| std::mem::take(&mut p.positions));
    if positions.is_empty() {
        return positions;
    }
    for (idx, other) in probes.into_iter().enumerate() {
        if idx == smallest_idx || !other.complete {
            continue;
        }
        let mut held = HashSet::with_capacity(positions.len());
        held.extend(positions.iter().copied());
        let mut next = Vec::with_capacity(positions.len().min(other.positions.len()));
        for pos in other.positions {
            if held.contains(&pos) {
                next.push(pos);
            }
        }
        positions = next;
        if positions.is_empty() {
            break;
        }
    }
    positions
}

struct FetchedChunk {
    logs: Vec<Log>,
    permit: BytePermit,
    live: LiveBytesGuard,
    max_row_bytes: usize,
}

async fn fetch(
    reader: &Reader,
    filter: &Filter,
    positions: Vec<Position>,
    budget: &QueryBudget<'_>,
    mode: LogMode,
    deadline: Instant,
) -> Result<Vec<Log>, ReadError> {
    if positions.is_empty() {
        return Ok(Vec::new());
    }
    let first_frame = log_frame_rows(budget.effective_cap());
    let first_rows = first_frame
        .saturating_mul(4)
        .clamp(4, FETCH_ROWS)
        .min(positions.len());
    let (first, rest) = positions.split_at(first_rows);
    let initial = wait_stream_permit(budget, first_frame, deadline).await?;
    let first_batch = fetch_chunk(
        reader,
        filter,
        first,
        first_frame,
        budget,
        mode,
        Some(initial),
        0,
        deadline,
    )
    .await?;
    let mut logs = first_batch.logs;
    let mut held_permit = first_batch.permit;
    let mut held_live = first_batch.live;
    if rest.is_empty() {
        return Ok(logs);
    }
    let (chunk_rows, frame_rows, concurrency) = plan_rest(budget, first_batch.max_row_bytes);
    let min_row = first_batch.max_row_bytes;
    let reads: Vec<_> = rest
        .chunks(chunk_rows)
        .map(|chunk| {
            fetch_chunk(
                reader, filter, chunk, frame_rows, budget, mode, None, min_row, deadline,
            )
        })
        .collect();
    let mut batches = futures::stream::iter(reads).buffered(concurrency);
    while let Some(batch) = batches.try_next().await? {
        held_permit.absorb(batch.permit);
        held_live.absorb(batch.live);
        logs.extend(batch.logs);
    }
    Ok(logs)
}

fn plan_rest(budget: &QueryBudget<'_>, first_max_row: usize) -> (usize, usize, usize) {
    let effective = budget.effective_cap();
    let frame_rows = log_frame_rows(effective);
    let row_scale = first_max_row
        .max(budget.memory.estimated_row_bytes())
        .max(LARGE_LOG_ESTIMATE);
    let pipeline_budget = row_scale
        .saturating_mul(frame_rows)
        .saturating_mul(FETCH_CONCURRENCY);
    if effective < LARGE_LOG_ESTIMATE.saturating_mul(4) || pipeline_budget > effective {
        let chunk_rows = frame_rows.saturating_mul(4).clamp(1, FETCH_ROWS);
        (chunk_rows, frame_rows, 1)
    } else {
        (FETCH_ROWS, frame_rows, FETCH_CONCURRENCY)
    }
}

async fn wait_stream_permit(
    budget: &QueryBudget<'_>,
    frame_rows: usize,
    deadline: Instant,
) -> Result<BytePermit, ReadError> {
    let allowance = prefetch_allowance(budget.memory, frame_rows, 0);
    tokio::time::timeout_at(deadline, budget.memory.wait_reserve(allowance))
        .await
        .map_err(|_| {
            ReadError::Store(exoware_sdk::ClientError::Rpc(Box::new(
                exoware_sdk::ConnectError::deadline_exceeded(
                    "log query timed out waiting for memory budget",
                ),
            )))
        })?
        .ok_or_else(|| budget.in_flight_error())
}

struct FetchChunkState {
    decoded_permit: BytePermit,
    decoded_live: LiveBytesGuard,
    decoded: Vec<(Position, Log)>,
    seen: Vec<bool>,
    seen_count: usize,
    max_row_bytes: usize,
    chain_checked: bool,
    unverified_results: usize,
    unverified_json_bytes: usize,
    deferred_err: Option<ReadError>,
}

#[allow(clippy::too_many_arguments)]
async fn fetch_chunk(
    reader: &Reader,
    filter: &Filter,
    positions: &[Position],
    frame_rows: usize,
    budget: &QueryBudget<'_>,
    mode: LogMode,
    initial_permit: Option<BytePermit>,
    min_row: usize,
    deadline: Instant,
) -> Result<FetchedChunk, ReadError> {
    if budget.is_confirmed_aborted() {
        return Err(budget.abort_error());
    }
    let permit = if let Some(permit) = initial_permit {
        permit
    } else {
        let allowance = prefetch_allowance(budget.memory, frame_rows, min_row);
        budget
            .memory
            .try_reserve(allowance)
            .ok_or_else(|| budget.in_flight_error())?
    };
    let frame_budget = LogFrameBudget::new(budget.memory, permit);
    let chain_key = schema::meta_chain();
    let mut keys: Vec<Key> = Vec::with_capacity(positions.len().saturating_add(1));
    keys.push(chain_key.clone());
    keys.extend(positions.iter().map(|position| schema::log(*position)));
    let mut stream = ACTIVE_LOG_FRAME_BUDGET
        .scope(
            Arc::clone(&frame_budget),
            reader
                .store()
                .get_many_stream_until(&keys, frame_rows, deadline),
        )
        .await
        .map_err(|err| classify_stream_error(err, &frame_budget, budget, 0))?;
    let mut state = FetchChunkState {
        decoded_permit: BytePermit::empty(budget.memory),
        decoded_live: LiveBytesGuard::empty(budget.memory),
        decoded: Vec::new(),
        seen: vec![false; positions.len()],
        seen_count: 0,
        max_row_bytes: min_row,
        chain_checked: false,
        unverified_results: 0,
        unverified_json_bytes: 0,
        deferred_err: None,
    };
    while let Some(chunk) = stream.next_chunk().await.map_err(|err| {
        classify_stream_error(err, &frame_budget, budget, state.decoded_permit.bytes())
    })? {
        process_get_many_chunk(
            reader,
            filter,
            positions,
            &chain_key,
            chunk.entries,
            budget,
            mode,
            &mut state,
        )?;
        if state.chain_checked {
            if let Some(err) = state.deferred_err.take() {
                budget.confirm_abort(&err);
                return Err(err);
            }
            if budget.is_confirmed_aborted() {
                return Err(budget.abort_error());
            }
        }
        let next_allowance = if state.seen_count >= positions.len() && state.chain_checked {
            1_024usize.min(
                budget
                    .memory
                    .cap()
                    .saturating_sub(state.decoded_permit.bytes()),
            )
        } else {
            prefetch_allowance(budget.memory, frame_rows, state.max_row_bytes).min(
                budget
                    .memory
                    .cap()
                    .saturating_sub(state.decoded_permit.bytes()),
            )
        };
        frame_budget.release_frame(next_allowance);
    }
    drop(stream);
    drop(frame_budget);
    if !state.chain_checked && reader.verify_chain_marker(None)? == ChainMatch::Uninitialized {
        return Err(ReadError::NotAvailable {
            block: positions.last().map_or(0, |position| position.number),
            published: None,
        });
    }
    if let Some(err) = state.deferred_err {
        budget.confirm_abort(&err);
        return Err(err);
    }
    check_all_seen(positions, &state.seen)?;
    if !state.decoded.windows(2).all(|w| w[0].0 <= w[1].0) {
        state.decoded.sort_unstable_by_key(|(pos, _)| *pos);
    }
    let logs = state.decoded.into_iter().map(|(_, log)| log).collect();
    Ok(FetchedChunk {
        logs,
        permit: state.decoded_permit,
        live: state.decoded_live,
        max_row_bytes: state.max_row_bytes,
    })
}

#[allow(clippy::too_many_arguments)]
fn process_get_many_chunk(
    reader: &Reader,
    filter: &Filter,
    positions: &[Position],
    chain_key: &Key,
    entries: Vec<(Key, Option<Bytes>)>,
    budget: &QueryBudget<'_>,
    mode: LogMode,
    state: &mut FetchChunkState,
) -> Result<(), ReadError> {
    let was_checked = state.chain_checked;
    let log_entries = extract_chain_and_logs(
        reader,
        positions,
        chain_key,
        entries,
        &mut state.chain_checked,
    )?;
    if !was_checked && state.chain_checked {
        if let Some(err) = state.deferred_err.take() {
            budget.confirm_abort(&err);
            return Err(err);
        }
        let pending_results = std::mem::take(&mut state.unverified_results);
        let pending_bytes = std::mem::take(&mut state.unverified_json_bytes);
        if pending_results > 0 || pending_bytes > 0 {
            budget.commit_verified_counts(pending_results, pending_bytes)?;
            if mode == LogMode::Collect {
                budget.reserve_external(pending_bytes)?;
            }
        }
    }
    if state.deferred_err.is_some() || log_entries.is_empty() {
        return Ok(());
    }
    match consume_get_many_frame(filter, positions, log_entries, budget, mode, state) {
        Ok(frame_max) => {
            state.max_row_bytes = state.max_row_bytes.max(frame_max);
            Ok(())
        }
        Err(err) if state.chain_checked => {
            budget.confirm_abort(&err);
            Err(err)
        }
        Err(err) => {
            state.deferred_err = Some(err);
            Ok(())
        }
    }
}

fn extract_chain_and_logs(
    reader: &Reader,
    positions: &[Position],
    chain_key: &Key,
    entries: Vec<(Key, Option<Bytes>)>,
    chain_checked: &mut bool,
) -> Result<Vec<(Key, Option<Bytes>)>, ReadError> {
    let mut log_entries = Vec::with_capacity(entries.len());
    let mut saw_marker = false;
    let mut marker_bytes = None;
    for (key, value) in entries {
        if key == *chain_key {
            saw_marker = true;
            marker_bytes = value;
        } else {
            log_entries.push((key, value));
        }
    }
    if saw_marker {
        if reader.verify_chain_marker(marker_bytes.as_deref())? == ChainMatch::Uninitialized {
            return Err(ReadError::NotAvailable {
                block: positions.last().map_or(0, |position| position.number),
                published: None,
            });
        }
        *chain_checked = true;
    }
    Ok(log_entries)
}

fn consume_get_many_frame(
    filter: &Filter,
    positions: &[Position],
    entries: Vec<(Key, Option<Bytes>)>,
    budget: &QueryBudget<'_>,
    mode: LogMode,
    state: &mut FetchChunkState,
) -> Result<usize, ReadError> {
    let mut max_row_bytes = 0usize;
    for (key, value) in entries {
        let position = schema::decode_position(&key)?;
        let idx = positions.binary_search(&position).map_err(|_| {
            Malformed(format!(
                "unexpected log {} of block {} in get_many response",
                position.index, position.number
            ))
        })?;
        let slot = state
            .seen
            .get_mut(idx)
            .ok_or_else(|| Malformed("log position index out of range".into()))?;
        if *slot {
            return Err(Malformed(format!(
                "duplicate log {} of block {} in get_many response",
                position.index, position.number
            ))
            .into());
        }
        *slot = true;
        state.seen_count = state.seen_count.saturating_add(1);
        let raw = value.ok_or_else(|| {
            Malformed(format!(
                "log {} of block {} is indexed but missing",
                position.index, position.number
            ))
        })?;
        let row_bytes = key.len().saturating_add(raw.len());
        budget.memory.observe_row_bytes(row_bytes);
        max_row_bytes = max_row_bytes.max(row_bytes);
        if let Some(size) = schema::match_raw_log(filter, &raw)? {
            if state.chain_checked {
                match mode {
                    LogMode::Collect => {
                        budget.reserve_match(
                            size,
                            &mut state.decoded_permit,
                            &mut state.decoded_live,
                        )?;
                        state
                            .decoded
                            .push((position, schema::decode_log(position, &raw)?));
                    }
                    LogMode::CountOnly => budget.commit_verified_counts(1, size.json_bytes)?,
                }
            } else {
                record_unverified_match(position, &raw, size, budget, mode, state)?;
            }
        }
    }
    Ok(max_row_bytes)
}

fn record_unverified_match(
    position: Position,
    raw: &Bytes,
    size: RawLogSize,
    budget: &QueryBudget<'_>,
    mode: LogMode,
    state: &mut FetchChunkState,
) -> Result<(), ReadError> {
    state.unverified_results = state.unverified_results.saturating_add(1);
    state.unverified_json_bytes = state.unverified_json_bytes.saturating_add(size.json_bytes);
    if state.unverified_results > budget.limits.results {
        return Err(ReadError::TooManyResults {
            max: budget.limits.results,
        });
    }
    if state.unverified_json_bytes > budget.limits.bytes {
        return Err(ReadError::TooManyBytes {
            max: budget.limits.bytes,
        });
    }
    if mode != LogMode::Collect {
        return Ok(());
    }
    if !state.decoded_permit.try_grow(size.decoded_bytes) {
        if state
            .decoded_permit
            .bytes()
            .saturating_add(size.decoded_bytes)
            > budget.memory.cap()
        {
            let max = budget.limits.bytes.min(budget.memory.cap());
            return Err(ReadError::TooManyBytes { max });
        }
        let max = budget.memory.cap();
        return Err(ReadError::InFlight(format!(
            "server busy: too many log bytes in flight (limit {max}); retry"
        )));
    }
    state.decoded_live.add(size.decoded_bytes);
    if let Some(ext) = budget.external {
        if state.unverified_json_bytes > ext.remaining() {
            return Err(ReadError::ResponseLimit { max: ext.limit() });
        }
    }
    state
        .decoded
        .push((position, schema::decode_log(position, raw)?));
    Ok(())
}

fn check_all_seen(positions: &[Position], seen: &[bool]) -> Result<(), ReadError> {
    for (position, was_seen) in positions.iter().zip(seen) {
        if !was_seen {
            return Err(Malformed(format!(
                "log {} of block {} is indexed but missing",
                position.index, position.number
            ))
            .into());
        }
    }
    Ok(())
}

struct ScanState {
    decoded_permit: BytePermit,
    decoded_live: LiveBytesGuard,
    logs: Vec<Log>,
    read: usize,
    max_row_bytes: usize,
    chain_checked: bool,
    deferred_err: Option<ReadError>,
}

async fn scan(
    reader: &Reader,
    filter: &Filter,
    (first, last): (Position, Position),
    budget: &QueryBudget<'_>,
    mode: LogMode,
    deadline: Instant,
) -> Result<Vec<Log>, ReadError> {
    let unfiltered = filter.address.is_empty() && !filter.has_topics();
    let cap = if unfiltered {
        budget.limits.results.min(MAX_LOG_CANDIDATES)
    } else {
        MAX_LOG_CANDIDATES
    };
    let frame_rows = log_frame_rows(budget.effective_cap());
    let initial = wait_stream_permit(budget, frame_rows, deadline).await?;
    let frame_budget = LogFrameBudget::new(budget.memory, initial);
    let ranges = [
        chain_marker_range(),
        RangeManyRange {
            start: schema::log(first),
            end: schema::log(last),
            limit: cap.saturating_add(1),
            mode: RangeMode::Forward,
        },
    ];
    let mut stream = ACTIVE_LOG_FRAME_BUDGET
        .scope(
            Arc::clone(&frame_budget),
            reader
                .store()
                .range_many_stream_framed_until(&ranges, frame_rows, deadline),
        )
        .await
        .map_err(|err| classify_stream_error(err, &frame_budget, budget, 0))?;
    let mut state = ScanState {
        decoded_permit: BytePermit::empty(budget.memory),
        decoded_live: LiveBytesGuard::empty(budget.memory),
        logs: Vec::new(),
        read: 0,
        max_row_bytes: 0,
        chain_checked: false,
        deferred_err: None,
    };
    while let Some(chunk) = stream.next_chunk().await.map_err(|err| {
        classify_stream_error(err, &frame_budget, budget, state.decoded_permit.bytes())
    })? {
        let updated_ranges = non_empty_range_indices(&chunk.results);
        frame_budget.commit_range_many_frame(&updated_ranges);
        process_scan_chunk(
            reader,
            filter,
            last.number,
            unfiltered,
            budget,
            mode,
            chunk.results,
            &mut state,
        )?;
        if state.chain_checked {
            if let Some(err) = state.deferred_err.take() {
                budget.confirm_abort(&err);
                return Err(err);
            }
        }
        let headroom = budget
            .memory
            .cap()
            .saturating_sub(state.decoded_permit.bytes())
            .saturating_sub(frame_budget.retained_bytes());
        let next_allowance =
            prefetch_allowance(budget.memory, frame_rows, state.max_row_bytes).min(headroom);
        frame_budget.prepare_next_frame(next_allowance);
    }
    drop(stream);
    drop(frame_budget);
    if !state.chain_checked {
        return Err(Malformed(
            "range_many stream ended without reporting chain marker range".into(),
        )
        .into());
    }
    if let Some(err) = state.deferred_err {
        budget.confirm_abort(&err);
        return Err(err);
    }
    Ok(state.logs)
}

fn non_empty_range_indices(results: &[(usize, Vec<(Key, Bytes)>)]) -> Vec<usize> {
    results
        .iter()
        .filter_map(|(range_idx, rows)| (!rows.is_empty()).then_some(*range_idx))
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn process_scan_chunk(
    reader: &Reader,
    filter: &Filter,
    to: u64,
    unfiltered: bool,
    budget: &QueryBudget<'_>,
    mode: LogMode,
    results: Vec<(usize, Vec<(Key, Bytes)>)>,
    state: &mut ScanState,
) -> Result<(), ReadError> {
    let (marker_rows, log_rows) = split_two_range_chunk(results)?;
    if let Some(rows) = marker_rows {
        verify_chain_range(reader, rows, to)?;
        state.chain_checked = true;
    }
    if state.deferred_err.is_some() || log_rows.is_empty() {
        return Ok(());
    }
    let outcome = consume_scan_rows(filter, unfiltered, log_rows, budget, mode, state);
    match outcome {
        Ok(()) => Ok(()),
        Err(err) if state.chain_checked => {
            budget.confirm_abort(&err);
            Err(err)
        }
        Err(err) => {
            state.deferred_err = Some(err);
            Ok(())
        }
    }
}

fn consume_scan_rows(
    filter: &Filter,
    unfiltered: bool,
    rows: Vec<(Key, Bytes)>,
    budget: &QueryBudget<'_>,
    mode: LogMode,
    state: &mut ScanState,
) -> Result<(), ReadError> {
    state.read = state.read.saturating_add(rows.len());
    if unfiltered && state.read > budget.limits.results {
        return Err(budget.record_abort(LimitAbort::TooManyResults(budget.limits.results)));
    }
    if state.read > MAX_LOG_CANDIDATES {
        return Err(ReadError::QueryTooBroad {
            max: MAX_LOG_CANDIDATES,
        });
    }
    for (key, value) in rows {
        let row_bytes = key.len().saturating_add(value.len());
        budget.memory.observe_row_bytes(row_bytes);
        state.max_row_bytes = state.max_row_bytes.max(row_bytes);
        if let Some(size) = schema::match_raw_log(filter, &value)? {
            match mode {
                LogMode::Collect => {
                    budget.reserve_match(
                        size,
                        &mut state.decoded_permit,
                        &mut state.decoded_live,
                    )?;
                    state
                        .logs
                        .push(schema::decode_log(schema::decode_position(&key)?, &value)?);
                }
                LogMode::CountOnly => budget.reserve_count(size)?,
            }
        }
    }
    Ok(())
}
