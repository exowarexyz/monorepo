//! Response frames for `store.query.v1.ReduceMany`.
//!
//! Each range of a request runs its own reduction over one cursor of a
//! [`Query::range_scan_many`](crate::Query::range_scan_many) call, and results go out in
//! request order: all of range 0, then all of range 1, and so on.
//!
//! On a multi-thread tokio runtime, a request with several ranges runs each reduction in its
//! own task, so it can use several cores, as separate Reduce requests do. At most
//! `concurrency` run at once. A scalar reduction gives up its slot as soon as it has its one
//! result, which then waits its turn, so a slow range does not stop later scalar ranges from
//! running. Waiting results are bounded by count and by bytes. A grouped reduction keeps its
//! slot until its groups are sent, since unsent groups can be large. Once any range fails, no
//! new range starts and ranges after it stop. Without a multi-thread runtime, or for a request
//! with one range, reductions are polled inline, one after another.

use crate::{
    connect::{query_detail, reduce_error},
    reduce::{decode_group, run_reduce, RangeError, ReducePlan, REDUCE_BATCH_ROWS},
    RangeScan,
};
use buffa::Message;
use connectrpc::ConnectError;
use datafusion::{common::runtime::SpawnedTask, execution::context::TaskContext};
use exoware_sdk::query::{RangeReduceGroup, RangeReduceResult, ReduceManyFrame, ReduceManyResult};
use futures::{future, stream, Stream, StreamExt, TryStreamExt};
use std::{
    collections::VecDeque,
    pin::Pin,
    sync::{
        atomic::{AtomicU32, AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Poll},
};
use tokio::{
    runtime::{Handle, RuntimeFlavor},
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
};

/// Bytes counted per group or result beyond its encoded size, for tags and length prefixes.
/// An empty range's report counts this much.
const RESULT_OVERHEAD_BYTES: usize = 16;

/// What one reduction produced next.
enum Piece {
    /// The one result set of a scalar reduction and its counted bytes. Nothing follows it.
    Results(Vec<RangeReduceResult>, usize),
    /// Some groups of a grouped reduction, in emission order.
    Groups(VecDeque<RangeReduceGroup>),
    /// A grouped reduction finished.
    End,
}

type Item = (u32, Piece);
type Pieces = Pin<Box<dyn Stream<Item = Result<Item, RangeError>> + Send>>;

/// Whether `item` is the last a reduction sends.
const fn ends_range(item: &Result<Item, RangeError>) -> bool {
    matches!(item, Err(_) | Ok((_, Piece::Results(..) | Piece::End)))
}

/// State the reductions of one request share with its frame stream.
#[derive(Debug)]
struct Shared {
    /// The lowest range that failed, or `u32::MAX`. Later ranges are no use once it is set,
    /// since its error ends the stream.
    failed_at: AtomicU32,
    /// Bytes of scalar results computed and not yet put in a frame.
    waiting_bytes: AtomicUsize,
}

impl Shared {
    fn failed(&self) -> bool {
        self.failed_at.load(Ordering::Relaxed) != u32::MAX
    }

    /// Whether `range` comes after a failed range.
    fn after_failure(&self, range: u32) -> bool {
        range > self.failed_at.load(Ordering::Relaxed)
    }
}

/// One range of a ReduceMany request with the plan of its params.
pub(crate) struct Reduction<S> {
    pub(crate) plan: Arc<ReducePlan>,
    pub(crate) scan: S,
}

/// Decoded results of one reduction: one [`Piece::Results`] for a scalar reduction, or
/// [`Piece::Groups`] then [`Piece::End`] for a grouped one. `share` is how many reductions
/// can run at once, which splits each one's input budget.
fn range_pieces<S: RangeScan + 'static>(
    range: u32,
    reduction: Reduction<S>,
    context: Arc<TaskContext>,
    share: usize,
    shared: Arc<Shared>,
) -> Pieces {
    let Reduction { plan, scan } = reduction;
    // Frames carry the sequence number only, as RangeMany's do, so each cursor's batch
    // metadata is not kept.
    let batches = match run_reduce(&plan, scan, None, Some(share), context) {
        Ok(batches) => batches,
        Err(error) => return Box::pin(stream::once(future::ready(Err(error)))),
    };
    if plan.group_count() == 0 {
        // A scalar aggregate emits exactly one row in all. Checking the total, not each
        // batch, keeps a range from ever reporting twice.
        return Box::pin(stream::once(async move {
            let batches = batches.try_collect::<Vec<_>>().await?;
            let rows = batches.iter().map(|batch| batch.num_rows()).sum::<usize>();
            let Some(batch) = batches.iter().find(|batch| batch.num_rows() == 1) else {
                return Err(RangeError::Backend(format!(
                    "scalar reduction produced {rows} rows"
                )));
            };
            if rows != 1 {
                return Err(RangeError::Backend(format!(
                    "scalar reduction produced {rows} rows"
                )));
            }
            let results = decode_group(batch, 0, 0, plan.result_kinds())?.results;
            let bytes = results
                .iter()
                .map(|result| result.encoded_len() as usize)
                .sum::<usize>()
                + RESULT_OVERHEAD_BYTES;
            shared.waiting_bytes.fetch_add(bytes, Ordering::Relaxed);
            Ok((range, Piece::Results(results, bytes)))
        }));
    }
    let groups = batches.filter_map(move |batch| {
        let plan = plan.clone();
        future::ready(match batch {
            Err(error) => Some(Err(RangeError::from(error))),
            Ok(batch) if batch.num_rows() == 0 => None,
            Ok(batch) => Some(
                (0..batch.num_rows())
                    .map(|row| decode_group(&batch, row, plan.group_count(), plan.result_kinds()))
                    .collect::<Result<VecDeque<_>, _>>()
                    .map(|groups| (range, Piece::Groups(groups)))
                    .map_err(RangeError::from),
            ),
        })
    });
    Box::pin(groups.chain(stream::once(future::ready(Ok((range, Piece::End))))))
}

/// Build and run a reduction's pieces in its own task. The returned stream ends with the
/// task's last piece, and reports a task that died before finishing (a panic or an abort)
/// as an error, so a lost task can never look like a finished range. Dropping the stream
/// aborts the task.
///
/// `slot` is the reduction's share of the request's concurrency. A scalar reduction frees
/// it once it has its result. A grouped one keeps it until it has queued its End, which is
/// after its last group was taken.
fn spawn_pieces(
    range: u32,
    pieces: impl FnOnce() -> Pieces + Send + 'static,
    slot: OwnedSemaphorePermit,
    shared: Arc<Shared>,
) -> Pieces {
    let (sender, receiver) = mpsc::channel(1);
    let task = SpawnedTask::spawn(async move {
        let mut slot = Some(slot);
        // Planning and executing the reduction happen here too, off the response task.
        let mut pieces = pieces();
        // Wait for room before computing the next piece, so the task holds at most one.
        while let Ok(room) = sender.reserve().await {
            // A failed earlier range ends the stream before this one is reached. The stream
            // never asks for the missing End.
            if shared.after_failure(range) {
                return;
            }
            let Some(item) = pieces.next().await else {
                return;
            };
            let last = ends_range(&item);
            match &item {
                Ok((_, Piece::Results(..))) => slot = None,
                Err(_) => {
                    shared.failed_at.fetch_min(range, Ordering::Relaxed);
                }
                Ok(_) => {}
            }
            room.send(item);
            if last {
                return;
            }
        }
        drop(slot);
    });
    Box::pin(stream::unfold(Some((receiver, task)), |state| async move {
        let (mut receiver, task) = state?;
        // A finished result is ready to take. Outside tokio's cooperative budget, a frame
        // of ready results is not cut at about 128 receives.
        match tokio::task::unconstrained(receiver.recv()).await {
            Some(item) => {
                let last = ends_range(&item);
                Some((item, (!last).then_some((receiver, task))))
            }
            None => {
                let error = match task.join().await {
                    Err(error) if error.is_panic() => "reduction task panicked",
                    Err(_) => "reduction task was cancelled",
                    Ok(()) => "reduction task ended without finishing",
                };
                Some((Err(RangeError::Backend(error.to_string())), None))
            }
        }
    }))
}

/// A reduction polled on the response task. It holds `slot` until its last piece is taken.
fn inline_pieces(pieces: Pieces, slot: OwnedSemaphorePermit) -> Pieces {
    Box::pin(pieces.map(move |item| {
        let _slot = &slot;
        item
    }))
}

/// Starts reductions as slots free up and yields their pieces in range order. Unlike
/// `buffered(..).flatten()`, which only starts ranges between ranges, it keeps starting them
/// while the earliest one is still running.
struct InOrder {
    starts: Pin<Box<dyn Stream<Item = Pieces> + Send>>,
    /// Started ranges in order. The front one is the next to send.
    started: VecDeque<Pieces>,
    /// The most ranges started and not yet sent.
    window: usize,
    /// No new range starts while waiting scalar results hold more bytes than this.
    waiting_bytes: usize,
    shared: Arc<Shared>,
    starts_done: bool,
}

impl InOrder {
    /// Whether another range may start. The front range always may, so the stream makes
    /// progress whatever the budgets.
    fn may_start(&self) -> bool {
        !self.starts_done
            && (self.started.is_empty()
                || (self.started.len() < self.window
                    && self.shared.waiting_bytes.load(Ordering::Relaxed) < self.waiting_bytes
                    && !self.shared.failed()))
    }
}

impl Stream for InOrder {
    type Item = Result<Item, RangeError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        loop {
            while this.may_start() {
                match this.starts.poll_next_unpin(cx) {
                    Poll::Ready(Some(pieces)) => this.started.push_back(pieces),
                    Poll::Ready(None) => this.starts_done = true,
                    Poll::Pending => break,
                }
            }
            let Some(front) = this.started.front_mut() else {
                return if this.starts_done {
                    Poll::Ready(None)
                } else {
                    Poll::Pending
                };
            };
            match front.poll_next_unpin(cx) {
                Poll::Ready(Some(item)) => return Poll::Ready(Some(item)),
                // That range freed its slot, so more may start.
                Poll::Ready(None) => {
                    this.started.pop_front();
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Whether reductions should run in their own tasks: only on a multi-thread runtime, where
/// a task can run on another core. This is the rule DataFusion uses for its own spawns.
fn spawn_reductions() -> bool {
    Handle::try_current().is_ok_and(|handle| handle.runtime_flavor() == RuntimeFlavor::MultiThread)
}

/// The frame stream of one ReduceMany response.
pub(crate) struct ReduceManyFrames {
    items: Pieces,
    shared: Arc<Shared>,
    sequence_number: u64,
    target_bytes: usize,
    /// Groups a full frame could not take.
    carry: Option<Item>,
    /// The range whose results were sent or folded last.
    last_reported: Option<u32>,
    /// An error to send after the frame that was being built when it arrived.
    error: Option<ConnectError>,
    done: bool,
}

/// Frames for the reductions of one request, one per range, at `sequence_number`. At most
/// `concurrency` reductions run at once, and it must be positive.
pub(crate) fn reduce_many_frames<S: RangeScan + 'static>(
    reductions: Vec<Reduction<S>>,
    sequence_number: u64,
    context: Arc<TaskContext>,
    concurrency: usize,
    target_bytes: usize,
) -> ReduceManyFrames {
    // One range gains nothing from its own task, and the handoff costs a one-point
    // aggregate about 10% on a multi-thread runtime.
    let spawn = reductions.len() > 1 && spawn_reductions();
    // How many reductions can run at once, which splits the input budget.
    let share = if spawn {
        concurrency.min(reductions.len())
    } else {
        1
    };
    let shared = Arc::new(Shared {
        failed_at: AtomicU32::new(u32::MAX),
        waiting_bytes: AtomicUsize::new(0),
    });
    let slots = Arc::new(Semaphore::new(concurrency));
    let starts = {
        let shared = shared.clone();
        stream::iter(reductions.into_iter().enumerate())
            // Slots are taken in range order, so every held slot belongs to the front range
            // or a later one, and the front range never waits for a slot.
            .then(move |(range, reduction)| {
                let slots = slots.clone();
                async move {
                    let slot = slots.acquire_owned().await.expect("never closed");
                    (range, reduction, slot)
                }
            })
            .map(move |(range, reduction, slot)| {
                // The server validates at most MAX_REDUCE_MANY_RANGES ranges, so indexes fit.
                let range = range as u32;
                let context = context.clone();
                let pieces = {
                    let shared = shared.clone();
                    move || range_pieces(range, reduction, context, share, shared)
                };
                if spawn {
                    spawn_pieces(range, pieces, slot, shared.clone())
                } else {
                    inline_pieces(pieces(), slot)
                }
            })
    };
    let items = InOrder {
        starts: Box::pin(starts),
        started: VecDeque::new(),
        // Enough finished scalar results to fill a frame can wait for their turn. Running
        // reductions are bounded by `slots`.
        window: concurrency.max(REDUCE_BATCH_ROWS),
        waiting_bytes: target_bytes.saturating_mul(2),
        shared: shared.clone(),
        starts_done: false,
    };
    ReduceManyFrames {
        items: Box::pin(items),
        shared,
        sequence_number,
        target_bytes,
        carry: None,
        last_reported: None,
        error: None,
        done: false,
    }
}

#[derive(Default)]
struct Frame {
    results: Vec<ReduceManyResult>,
    items: usize,
    bytes: usize,
}

impl Frame {
    /// A frame always takes its first item, so one large group still gets sent.
    const fn fits(&self, bytes: usize, target_bytes: usize) -> bool {
        self.items == 0 || (self.items < REDUCE_BATCH_ROWS && self.bytes + bytes <= target_bytes)
    }

    /// The result of `range` to add to, merging consecutive pieces of one range.
    fn result(&mut self, range: u32, bytes: usize) -> &mut ReduceManyResult {
        self.items += 1;
        self.bytes += bytes;
        if self
            .results
            .last()
            .is_none_or(|result| result.range != range)
        {
            self.results.push(ReduceManyResult {
                range,
                ..Default::default()
            });
        }
        self.results.last_mut().expect("just pushed")
    }
}

impl ReduceManyFrames {
    fn frame(&self, results: Vec<ReduceManyResult>) -> ReduceManyFrame {
        ReduceManyFrame {
            results,
            detail: Some(query_detail(self.sequence_number, Default::default())).into(),
            ..Default::default()
        }
    }

    /// Move what fits of `item` into `frame`. Returns what is left.
    fn fold(&mut self, frame: &mut Frame, (range, piece): Item) -> Option<Item> {
        match piece {
            Piece::End => {
                // A range with no groups reports once, with none.
                if self.last_reported != Some(range) {
                    if !frame.fits(RESULT_OVERHEAD_BYTES, self.target_bytes) {
                        return Some((range, Piece::End));
                    }
                    frame.result(range, RESULT_OVERHEAD_BYTES);
                    self.last_reported = Some(range);
                }
                None
            }
            Piece::Results(results, bytes) => {
                if !frame.fits(bytes, self.target_bytes) {
                    return Some((range, Piece::Results(results, bytes)));
                }
                frame.result(range, bytes).results = results;
                self.shared
                    .waiting_bytes
                    .fetch_sub(bytes, Ordering::Relaxed);
                self.last_reported = Some(range);
                None
            }
            Piece::Groups(mut groups) => {
                while let Some(group) = groups.front() {
                    let bytes = group.encoded_len() as usize + RESULT_OVERHEAD_BYTES;
                    if !frame.fits(bytes, self.target_bytes) {
                        break;
                    }
                    let group = groups.pop_front().expect("front exists");
                    frame.result(range, bytes).groups.push(group);
                    self.last_reported = Some(range);
                }
                (!groups.is_empty()).then_some((range, Piece::Groups(groups)))
            }
        }
    }
}

impl Stream for ReduceManyFrames {
    type Item = Result<ReduceManyFrame, ConnectError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if let Some(error) = this.error.take() {
            this.done = true;
            return Poll::Ready(Some(Err(error)));
        }
        if this.done {
            return Poll::Ready(None);
        }
        let mut frame = Frame::default();
        loop {
            let item = match this.carry.take() {
                Some(item) => item,
                None => match this.items.poll_next_unpin(cx) {
                    Poll::Ready(Some(Ok(item))) => item,
                    Poll::Ready(Some(Err(error))) => {
                        let error = reduce_error(error);
                        this.done = true;
                        // Stop every other reduction now rather than when the client
                        // drops the response.
                        this.items = Box::pin(stream::empty());
                        if frame.results.is_empty() {
                            return Poll::Ready(Some(Err(error)));
                        }
                        this.error = Some(error);
                        break;
                    }
                    Poll::Ready(None) => {
                        this.done = true;
                        if frame.results.is_empty() {
                            return Poll::Ready(None);
                        }
                        break;
                    }
                    // Send what is ready rather than wait for later ranges.
                    Poll::Pending if frame.results.is_empty() => return Poll::Pending,
                    Poll::Pending => break,
                },
            };
            if let Some(rest) = this.fold(&mut frame, item) {
                this.carry = Some(rest);
                break;
            }
        }
        Poll::Ready(Some(Ok(this.frame(frame.results))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{reduce::plan_reduce, QueryExtra, RangeScanBatch};
    use bytes::Bytes;
    use commonware_codec::Encode;
    use exoware_sdk::{
        kv_codec::{KvExpr, KvFieldKind, KvFieldRef, KvReducedValue, StoredRow, StoredValue},
        to_domain_reduced_value_from_view, RangeReduceOp, RangeReduceParams, RangeReducerSpec,
    };
    use std::{
        future::Future,
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    const SEQUENCE: u64 = 7;

    /// Counts cursors that have started and not yet dropped, all drops, and every pull.
    #[derive(Debug, Default)]
    struct Probe {
        active: AtomicUsize,
        max_active: AtomicUsize,
        dropped: AtomicUsize,
        pulls: AtomicUsize,
        /// Cursors that have pulled at least once.
        started: AtomicUsize,
        /// Pulls made with no byte target.
        unbounded_pulls: AtomicUsize,
        /// `started` when a cursor with a `sleep` woke up.
        started_at_wake: AtomicUsize,
    }

    struct Cursor {
        rows: VecDeque<(Bytes, Bytes)>,
        /// Yields before the first batch, so later ranges can finish first.
        delay: usize,
        /// Sleeps before the first batch.
        sleep: Duration,
        /// Yields before the first batch until this many cursors have dropped, then waits
        /// a little more so their results are sent too.
        wait_for_drops: usize,
        panic: bool,
        /// Returns an error on its first pull.
        fail: bool,
        probe: Arc<Probe>,
        started: bool,
    }

    impl RangeScan for Cursor {
        async fn next_batch_bounded(
            &mut self,
            max_items: usize,
            target_bytes: usize,
        ) -> Result<RangeScanBatch, String> {
            self.probe.pulls.fetch_add(1, Ordering::SeqCst);
            if target_bytes == usize::MAX {
                self.probe.unbounded_pulls.fetch_add(1, Ordering::SeqCst);
            }
            if !self.started {
                self.started = true;
                self.probe.started.fetch_add(1, Ordering::SeqCst);
                let active = self.probe.active.fetch_add(1, Ordering::SeqCst) + 1;
                self.probe.max_active.fetch_max(active, Ordering::SeqCst);
            }
            for _ in 0..std::mem::take(&mut self.delay) {
                tokio::task::yield_now().await;
            }
            if !self.sleep.is_zero() {
                tokio::time::sleep(std::mem::take(&mut self.sleep)).await;
                let started = self.probe.started.load(Ordering::SeqCst);
                self.probe.started_at_wake.store(started, Ordering::SeqCst);
            }
            if self.wait_for_drops > 0 {
                while self.probe.dropped.load(Ordering::SeqCst) < self.wait_for_drops {
                    tokio::task::yield_now().await;
                }
                // A cursor drops just before its result is sent.
                tokio::time::sleep(Duration::from_millis(20)).await;
                self.wait_for_drops = 0;
            }
            assert!(!self.panic, "cursor failed");
            if self.fail {
                return Err("cursor failed".to_string());
            }
            let rows = self
                .rows
                .drain(..max_items.min(self.rows.len()))
                .collect::<Vec<_>>();
            // Per-cursor metadata that ReduceMany frames must not carry.
            let extra = QueryExtra::from([(
                "cursor".to_string(),
                buffa_types::google::protobuf::Value::from(1.0),
            )]);
            Ok(RangeScanBatch { rows, extra })
        }
    }

    impl Drop for Cursor {
        fn drop(&mut self) {
            if self.started {
                self.probe.active.fetch_sub(1, Ordering::SeqCst);
            }
            self.probe.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn row(key: u32, group: &str) -> (Bytes, Bytes) {
        (
            Bytes::copy_from_slice(&key.to_be_bytes()),
            StoredRow {
                values: vec![Some(StoredValue::Utf8(group.to_string()))],
            }
            .encode(),
        )
    }

    fn count_all() -> Arc<ReducePlan> {
        plan(Vec::new())
    }

    fn count_by_group() -> Arc<ReducePlan> {
        plan(vec![KvExpr::Field(KvFieldRef::Value {
            index: 0,
            kind: KvFieldKind::Utf8,
            nullable: true,
        })])
    }

    fn shared() -> Arc<Shared> {
        Arc::new(Shared {
            failed_at: AtomicU32::new(u32::MAX),
            waiting_bytes: AtomicUsize::new(0),
        })
    }

    /// The largest value of each row's text field, as one scalar result.
    fn max_text() -> Arc<ReducePlan> {
        plan_reduce(
            RangeReduceParams {
                reducers: vec![RangeReducerSpec {
                    op: RangeReduceOp::MaxField,
                    expr: Some(KvExpr::Field(KvFieldRef::Value {
                        index: 0,
                        kind: KvFieldKind::Utf8,
                        nullable: true,
                    })),
                    filter: None,
                }],
                group_by: Vec::new(),
                filter: None,
            },
            &TaskContext::default(),
        )
        .unwrap()
    }

    fn plan(group_by: Vec<KvExpr>) -> Arc<ReducePlan> {
        plan_reduce(
            RangeReduceParams {
                reducers: vec![RangeReducerSpec {
                    op: RangeReduceOp::CountAll,
                    expr: None,
                    filter: None,
                }],
                group_by,
                filter: None,
            },
            &TaskContext::default(),
        )
        .unwrap()
    }

    struct Spec {
        plan: Arc<ReducePlan>,
        rows: Vec<(Bytes, Bytes)>,
        delay: usize,
        sleep: Duration,
        wait_for_drops: usize,
        panic: bool,
        fail: bool,
    }

    fn spec(plan: Arc<ReducePlan>, rows: Vec<(Bytes, Bytes)>) -> Spec {
        Spec {
            plan,
            rows,
            delay: 0,
            sleep: Duration::ZERO,
            wait_for_drops: 0,
            panic: false,
            fail: false,
        }
    }

    fn reductions(specs: Vec<Spec>, probe: &Arc<Probe>) -> Vec<Reduction<Cursor>> {
        specs
            .into_iter()
            .map(|spec| Reduction {
                plan: spec.plan,
                scan: Cursor {
                    rows: spec.rows.into(),
                    delay: spec.delay,
                    sleep: spec.sleep,
                    wait_for_drops: spec.wait_for_drops,
                    panic: spec.panic,
                    fail: spec.fail,
                    probe: probe.clone(),
                    started: false,
                },
            })
            .collect()
    }

    fn reduce(
        specs: Vec<Spec>,
        probe: &Arc<Probe>,
        concurrency: usize,
        target_bytes: usize,
    ) -> ReduceManyFrames {
        reduce_many_frames(
            reductions(specs, probe),
            SEQUENCE,
            Arc::new(TaskContext::default()),
            concurrency,
            target_bytes,
        )
    }

    /// Runs `test` on a current-thread runtime, where reductions are polled inline, and on a
    /// multi-thread runtime, where each runs in its own task.
    fn on_both_runtimes<F, Fut>(test: F)
    where
        F: Fn(bool) -> Fut,
        Fut: Future<Output = ()>,
    {
        let inline = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        inline.block_on(async {
            assert!(!spawn_reductions());
            test(false).await;
        });
        let spawned = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        spawned.block_on(async {
            assert!(spawn_reductions());
            test(true).await;
        });
    }

    fn count(result: &RangeReduceResult) -> u64 {
        let value = result.value.as_option().expect("count value");
        let bytes = value.encode_to_vec();
        let view = buffa::MessageView::decode_view(&bytes).unwrap();
        match to_domain_reduced_value_from_view(&view).unwrap() {
            KvReducedValue::UInt64(count) => count,
            other => panic!("count is {other:?}"),
        }
    }

    #[test]
    fn results_follow_request_order() {
        on_both_runtimes(|_| async {
            let probe = Arc::new(Probe::default());
            let specs = vec![
                // The slowest range comes first, so later ones finish before it.
                Spec {
                    delay: 200,
                    ..spec(count_all(), vec![row(1, "a"), row(2, "a"), row(3, "b")])
                },
                spec(
                    count_by_group(),
                    vec![row(1, "a"), row(2, "a"), row(3, "b")],
                ),
                spec(count_by_group(), Vec::new()),
                spec(count_all(), Vec::new()),
                spec(count_all(), vec![row(9, "z")]),
            ];
            let frames = reduce(specs, &probe, 4, 16 << 20).collect::<Vec<_>>().await;
            let mut order = Vec::new();
            let mut scalars = Vec::new();
            let mut groups = Vec::new();
            for frame in &frames {
                let frame = frame.as_ref().expect("frame");
                let detail = frame.detail.as_option().unwrap();
                assert_eq!(detail.sequence_number, SEQUENCE);
                for result in &frame.results {
                    order.push(result.range);
                    if !result.results.is_empty() {
                        assert!(result.groups.is_empty());
                        scalars.push((result.range, count(&result.results[0])));
                    }
                    for group in &result.groups {
                        groups.push((result.range, count(&group.results[0])));
                    }
                }
            }
            // A grouped range may continue into the next frame. Every other range reports
            // exactly once.
            assert!(order.is_sorted(), "{order:?}");
            for range in [0, 2, 3, 4] {
                let reports = order.iter().filter(|&&reported| reported == range).count();
                assert_eq!(reports, 1, "range {range} in {order:?}");
            }
            assert!(order.contains(&1));
            assert_eq!(scalars, [(0, 3), (3, 0), (4, 1)]);
            let mut range_1 = groups.iter().map(|(_, count)| *count).collect::<Vec<_>>();
            range_1.sort();
            assert_eq!(range_1, [1, 2]);
            assert!(groups.iter().all(|(range, _)| *range == 1));
            // No frame carries a cursor's own metadata.
            assert!(frames.iter().all(|frame| frame
                .as_ref()
                .unwrap()
                .detail
                .as_option()
                .unwrap()
                .extra
                .is_empty()));
            assert_eq!(probe.dropped.load(Ordering::SeqCst), 5);
        });
    }

    #[test]
    fn frames_respect_count_and_byte_limits() {
        on_both_runtimes(|_| async {
            let probe = Arc::new(Probe::default());
            let many = (0..5000)
                .map(|key| row(key, &format!("{key:05}")))
                .collect();
            let frames = reduce(vec![spec(count_by_group(), many)], &probe, 4, 16 << 20)
                .collect::<Vec<_>>()
                .await;
            assert!(frames.len() > 1);
            let mut total = 0;
            for frame in &frames {
                let groups = frame.as_ref().unwrap().results[0].groups.len();
                assert!(groups <= REDUCE_BATCH_ROWS);
                total += groups;
            }
            assert_eq!(total, 5000);

            let target_bytes = 4096;
            let wide = (0..200)
                .map(|key| row(key, &format!("{key:05}{}", "x".repeat(100))))
                .collect();
            let frames = reduce(vec![spec(count_by_group(), wide)], &probe, 4, target_bytes)
                .collect::<Vec<_>>()
                .await;
            assert!(frames.len() > 1);
            // The target covers results. The frame's sequence-only detail adds a few bytes.
            for frame in &frames {
                assert!(frame.as_ref().unwrap().encoded_len() as usize <= target_bytes + 16);
            }
        });
    }

    #[test]
    fn ready_scalar_ranges_share_a_frame() {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let probe = Arc::new(Probe::default());
                let specs = (0..100)
                    .map(|key| spec(count_all(), vec![row(key, "a")]))
                    .collect();
                let frames = reduce(specs, &probe, 16, 16 << 20)
                    .collect::<Vec<_>>()
                    .await;
                let results = frames
                    .iter()
                    .map(|frame| frame.as_ref().unwrap().results.len())
                    .collect::<Vec<_>>();
                assert_eq!(results.iter().sum::<usize>(), 100);
                // Inline reductions yield to the runtime every so often (DataFusion's
                // cooperative scheduling), and a yield sends the frame built so far.
                assert!(results.len() <= 5, "frames: {results:?}");
            });
    }

    #[test]
    fn a_failed_range_ends_the_stream_and_stops_the_others() {
        on_both_runtimes(|spawned| async move {
            let probe = Arc::new(Probe::default());
            let specs = vec![
                spec(count_all(), vec![row(1, "a")]),
                Spec {
                    panic: true,
                    ..spec(count_by_group(), vec![row(1, "a")])
                },
                // Never finishes on its own.
                Spec {
                    delay: usize::MAX,
                    ..spec(count_all(), vec![row(1, "a")])
                },
            ];
            let mut frames = reduce(specs, &probe, 4, 16 << 20);
            let mut reported = Vec::new();
            let error = loop {
                match frames.next().await.expect("the stream ends with an error") {
                    Ok(frame) => reported.extend(frame.results.iter().map(|result| result.range)),
                    Err(error) => break error,
                }
            };
            assert_eq!(error.code, connectrpc::ErrorCode::Internal);
            assert_eq!(reported, [0], "no range after the failure reports");
            assert!(frames.next().await.is_none());
            // The response is still open, yet the range still running has stopped.
            if spawned {
                tokio::time::timeout(Duration::from_secs(10), async {
                    while probe.dropped.load(Ordering::SeqCst) < 3 {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                })
                .await
                .expect("every cursor drops after the error");
            } else {
                assert_eq!(probe.dropped.load(Ordering::SeqCst), 3);
            }
            drop(frames);
        });
    }

    #[test]
    fn a_slow_range_does_not_hold_back_later_scalar_ranges() {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let probe = Arc::new(Probe::default());
                let later = 999;
                let mut specs = vec![Spec {
                    wait_for_drops: later,
                    ..spec(count_all(), vec![row(0, "a")])
                }];
                specs.extend((1..=later).map(|key| spec(count_all(), vec![row(key as u32, "a")])));
                let frames = tokio::time::timeout(
                    Duration::from_secs(30),
                    reduce(specs, &probe, 4, 16 << 20).collect::<Vec<_>>(),
                )
                .await
                .expect("later ranges run while the first waits for them");
                // The later results were sent before the first range finished, so they go out
                // together. Tokio's cooperative budget would split them into 8 or more.
                assert_eq!(frames.len(), 1);
                let results = frames
                    .iter()
                    .flat_map(|frame| frame.as_ref().unwrap().results.iter())
                    .map(|result| result.range as usize)
                    .collect::<Vec<_>>();
                assert_eq!(results, (0..=later).collect::<Vec<_>>());
                assert!(probe.max_active.load(Ordering::SeqCst) <= 4);
            });
    }

    #[test]
    fn a_full_frame_carries_the_next_report() {
        on_both_runtimes(|_| async {
            let probe = Arc::new(Probe::default());
            // A frame takes REDUCE_BATCH_ROWS scalar ranges, then an empty grouped range
            // and one more scalar range must wait for the next frame.
            let mut specs = (0..REDUCE_BATCH_ROWS)
                .map(|key| spec(count_all(), vec![row(key as u32, "a")]))
                .collect::<Vec<_>>();
            specs.push(spec(count_by_group(), Vec::new()));
            specs.push(spec(count_all(), Vec::new()));
            let frames = reduce(specs, &probe, 16, 16 << 20)
                .collect::<Vec<_>>()
                .await;
            let reported = frames
                .iter()
                .flat_map(|frame| frame.as_ref().unwrap().results.iter())
                .map(|result| result.range as usize)
                .collect::<Vec<_>>();
            assert_eq!(reported, (0..REDUCE_BATCH_ROWS + 2).collect::<Vec<_>>());
            assert!(frames
                .iter()
                .all(|frame| frame.as_ref().unwrap().results.len() <= REDUCE_BATCH_ROWS));
        });
    }

    #[test]
    fn at_most_the_concurrency_limit_runs_at_once() {
        on_both_runtimes(|spawned| async move {
            let probe = Arc::new(Probe::default());
            let specs = (0..12)
                .map(|key| Spec {
                    delay: 50,
                    ..spec(count_all(), vec![row(key, "a")])
                })
                .collect();
            let frames = reduce(specs, &probe, 3, 16 << 20).collect::<Vec<_>>().await;
            assert!(frames.iter().all(Result::is_ok));
            let max = probe.max_active.load(Ordering::SeqCst);
            assert!(max <= 3, "{max} reductions ran at once");
            if !spawned {
                assert_eq!(max, 1, "inline reductions run one after another");
            }
            assert_eq!(probe.dropped.load(Ordering::SeqCst), 12);
        });
    }

    #[test]
    fn dropping_the_stream_stops_every_reduction() {
        on_both_runtimes(|_| async {
            let probe = Arc::new(Probe::default());
            let mut specs = vec![spec(count_all(), vec![row(1, "a")])];
            specs.extend((0..3).map(|_| Spec {
                delay: usize::MAX,
                ..spec(count_all(), vec![row(1, "a")])
            }));
            let mut frames = reduce(specs, &probe, 4, 16 << 20);
            let first = frames.next().await.unwrap().unwrap();
            assert_eq!(first.results[0].range, 0);
            drop(frames);
            tokio::time::timeout(Duration::from_secs(10), async {
                while probe.dropped.load(Ordering::SeqCst) < 4 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("every cursor drops after the stream does");
        });
    }

    /// A multi-thread runtime, where a request with several ranges spawns its reductions.
    fn spawning_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn spawned_grouped_ranges_span_frames_in_order() {
        spawning_runtime().block_on(async {
            assert!(spawn_reductions());
            let probe = Arc::new(Probe::default());
            let groups = |range: u32| {
                (0..5000)
                    .map(|key| row(key, &format!("{range}-{key:05}")))
                    .collect()
            };
            let specs = vec![
                Spec {
                    delay: 50,
                    ..spec(count_by_group(), groups(0))
                },
                spec(count_by_group(), groups(1)),
                spec(count_all(), vec![row(1, "a")]),
            ];
            let frames = reduce(specs, &probe, 4, 16 << 20).collect::<Vec<_>>().await;
            assert!(frames.len() > 2);
            let mut counts = [0usize; 3];
            let mut order = Vec::new();
            for frame in &frames {
                let frame = frame.as_ref().unwrap();
                assert!(
                    frame
                        .results
                        .iter()
                        .map(|result| result.groups.len().max(1))
                        .sum::<usize>()
                        <= REDUCE_BATCH_ROWS
                );
                for result in &frame.results {
                    order.push(result.range);
                    counts[result.range as usize] += result.groups.len().max(result.results.len());
                }
            }
            assert!(order.is_sorted(), "{order:?}");
            assert_eq!(counts, [5000, 5000, 1]);
            // ReduceMany pulls against a byte target.
            assert_eq!(probe.unbounded_pulls.load(Ordering::SeqCst), 0);
        });
    }

    #[test]
    fn a_failure_stops_later_ranges_before_its_turn() {
        spawning_runtime().block_on(async {
            let probe = Arc::new(Probe::default());
            let later = 300;
            // Range 0 is slow, so range 1's failure is found long before its turn.
            let mut specs = vec![
                Spec {
                    sleep: Duration::from_millis(200),
                    ..spec(count_all(), vec![row(0, "a")])
                },
                Spec {
                    fail: true,
                    ..spec(count_all(), vec![row(1, "a")])
                },
            ];
            specs.extend((0..later).map(|key| spec(count_all(), vec![row(key, "a")])));
            let frames = reduce(specs, &probe, 4, 16 << 20).collect::<Vec<_>>().await;
            let (last, sent) = frames.split_last().unwrap();
            assert!(last.is_err());
            let reported = sent
                .iter()
                .flat_map(|frame| frame.as_ref().unwrap().results.iter())
                .map(|result| result.range)
                .collect::<Vec<_>>();
            assert_eq!(reported, [0]);
            // Without the stop, every later range would start while range 0 sleeps.
            let started = probe.started_at_wake.load(Ordering::SeqCst);
            assert!(started < 50, "{started} ranges started");
        });
    }

    #[test]
    fn waiting_results_are_bounded_by_bytes() {
        spawning_runtime().block_on(async {
            let probe = Arc::new(Probe::default());
            let later = 100;
            let big = "x".repeat(10_000);
            let mut specs = vec![Spec {
                sleep: Duration::from_millis(200),
                ..spec(count_all(), vec![row(0, "a")])
            }];
            specs.extend((0..later).map(|key| spec(max_text(), vec![row(key, &big)])));
            // Two 16 KiB frames' worth of 10 KB results can wait: about 3 of them.
            let frames = reduce(specs, &probe, 4, 16 << 10).collect::<Vec<_>>().await;
            let reported = frames
                .iter()
                .flat_map(|frame| frame.as_ref().unwrap().results.iter())
                .count();
            assert_eq!(reported, later as usize + 1);
            let started = probe.started_at_wake.load(Ordering::SeqCst);
            assert!(
                started <= 10,
                "{started} ranges started while range 0 slept"
            );
        });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_task_that_dies_is_an_error_not_a_finished_range() {
        let panics: Pieces = Box::pin(stream::poll_fn(|_| -> Poll<Option<_>> {
            panic!("reduction panicked outside DataFusion")
        }));
        let slots = Arc::new(Semaphore::new(1));
        let slot = slots.clone().acquire_owned().await.unwrap();
        let items = spawn_pieces(0, move || panics, slot, shared())
            .collect::<Vec<_>>()
            .await;
        assert!(
            matches!(&items[..], [Err(RangeError::Backend(message))] if message.contains("panic"))
        );
        assert_eq!(slots.available_permits(), 1, "a dead task frees its slot");

        // A grouped piece stream that stops without its End marker.
        let stops: Pieces = Box::pin(stream::iter([Ok((0, Piece::Groups(VecDeque::new())))]));
        let slot = slots.clone().acquire_owned().await.unwrap();
        let items = spawn_pieces(0, move || stops, slot, shared())
            .collect::<Vec<_>>()
            .await;
        assert!(matches!(
            &items[..],
            [Ok((0, Piece::Groups(_))), Err(RangeError::Backend(_))]
        ));
    }
}
