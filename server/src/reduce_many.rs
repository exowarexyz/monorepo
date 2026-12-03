//! Response frames for `store.query.v1.ReduceMany`.
//!
//! Each range of a request runs its own reduction over one cursor of a
//! [`Query::range_scan_many`](crate::Query::range_scan_many) call, and results go out in
//! request order: all of range 0, then all of range 1, and so on. A client that merges
//! ranges in a fixed order, as SQL does so that float sums come out the same every run, can
//! then use results as they arrive without holding later ranges. As for RangeMany, a frame
//! is sent when it reaches a row count or a byte target, or when the last range ends, and
//! every frame carries the fixed sequence number.
//!
//! At most `concurrency` ranges are started and not yet fully sent: the one being sent and the
//! ones running ahead of it. On a multi-thread tokio runtime, a request with several ranges
//! runs each reduction in its own task, so it can use several cores, as separate Reduce
//! requests do. Otherwise reductions are polled inline, one after another. An error ends the
//! stream when its range's turn comes, which stops every range after it.

use crate::{
    connect::reduce_error,
    frame::FrameBudget,
    reduce::{decode_group, Input, RangeError, ReducePlan, Reductions, REDUCE_BATCH_ROWS},
    RangeScan,
};
use buffa::Message;
use connectrpc::ConnectError;
use datafusion::{
    arrow::record_batch::RecordBatch, common::runtime::SpawnedTask, execution::context::TaskContext,
};
use exoware_sdk::query::{
    Detail, RangeReduceGroup, RangeReduceResult, ReduceManyFrame, ReduceManyResult,
};
use futures::{future, ready, stream, Stream, StreamExt, TryStreamExt};
use std::{
    collections::VecDeque,
    num::NonZeroUsize,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    runtime::{Handle, RuntimeFlavor},
    sync::mpsc,
};

/// Bytes counted per group or result beyond its encoded size, for tags and length prefixes.
/// An empty range's report counts this much.
const RESULT_OVERHEAD_BYTES: usize = 16;

/// What one reduction produced next.
enum Piece {
    /// The one result set of a scalar reduction. Nothing follows it.
    Results(Vec<RangeReduceResult>),
    /// Some groups of a grouped reduction, in emission order, each with its counted bytes.
    Groups(VecDeque<(RangeReduceGroup, usize)>),
    /// A grouped reduction finished.
    End,
}

/// A piece with the index of its range.
type RangePiece = (u32, Piece);
/// The pieces of one range, or of every range in request order.
type Pieces = Pin<Box<dyn Stream<Item = Result<RangePiece, RangeError>> + Send>>;

/// Whether `item` is the last a reduction sends.
const fn ends_range(item: &Result<RangePiece, RangeError>) -> bool {
    matches!(item, Err(_) | Ok((_, Piece::Results(..) | Piece::End)))
}

/// One range of a ReduceMany request.
pub(crate) struct Reduction<S> {
    /// Index of the plan to reduce the range with.
    pub(crate) plan: usize,
    /// The cursor over the range's rows.
    pub(crate) scan: S,
}

/// The groups of one output batch, decoded a piece at a time. A piece ends once it holds
/// about `target_bytes`, so a reduction never holds much more than one frame of decoded
/// groups, however large its batches are.
fn group_pieces(
    range: u32,
    batch: RecordBatch,
    plan: Arc<ReducePlan>,
    target_bytes: usize,
) -> impl Stream<Item = Result<RangePiece, RangeError>> {
    stream::unfold(0, move |mut row| {
        let mut groups = VecDeque::new();
        let mut bytes = 0;
        let mut error = None;
        while row < batch.num_rows() && bytes < target_bytes && groups.len() < REDUCE_BATCH_ROWS {
            match decode_group(&batch, row, plan.group_count(), plan.result_kinds()) {
                Ok(group) => {
                    let counted = group.encoded_len() as usize + RESULT_OVERHEAD_BYTES;
                    bytes += counted;
                    groups.push_back((group, counted));
                    row += 1;
                }
                Err(decode) => {
                    error = Some(RangeError::from(decode));
                    row = batch.num_rows();
                }
            }
        }
        future::ready(match error {
            Some(error) => Some((Err(error), row)),
            None if groups.is_empty() => None,
            None => Some((Ok((range, Piece::Groups(groups))), row)),
        })
    })
}

/// Decoded results of the reduction of one cursor of `reductions`: one [`Piece::Results`]
/// for a scalar reduction, or [`Piece::Groups`] then [`Piece::End`] for a grouped one.
/// `target_bytes` is the size of a frame.
fn range_pieces(
    range: u32,
    reductions: &Reductions,
    partition: usize,
    context: Arc<TaskContext>,
    target_bytes: usize,
) -> Pieces {
    let plan = reductions.plan().clone();
    let batches = match reductions.run(partition, context) {
        Ok(batches) => batches,
        Err(error) => return Box::pin(stream::once(future::ready(Err(error)))),
    };
    if plan.group_count() == 0 {
        // A scalar aggregate emits exactly one row in all. Checking the total, not each
        // batch, keeps a range from ever reporting twice.
        return Box::pin(stream::once(async move {
            let batches = batches.try_collect::<Vec<_>>().await?;
            let rows = batches.iter().map(|batch| batch.num_rows()).sum::<usize>();
            let batch = batches
                .iter()
                .find(|batch| rows == 1 && batch.num_rows() == 1)
                .ok_or_else(|| {
                    RangeError::Backend(format!("scalar reduction produced {rows} rows"))
                })?;
            let results = decode_group(batch, 0, 0, plan.result_kinds())?.results;
            Ok((range, Piece::Results(results)))
        }));
    }
    let groups = batches
        .map(move |batch| match batch {
            Ok(batch) => group_pieces(range, batch, plan.clone(), target_bytes).left_stream(),
            Err(error) => stream::once(future::ready(Err(RangeError::from(error)))).right_stream(),
        })
        .flatten();
    Box::pin(groups.chain(stream::once(future::ready(Ok((range, Piece::End))))))
}

/// Build and run a reduction's pieces in its own task. The returned stream ends with the
/// task's last piece, and reports a task that died before finishing (a panic or an abort)
/// as an error, so a lost task can never look like a finished range. Dropping the stream
/// aborts the task.
fn spawn_pieces(pieces: impl FnOnce() -> Pieces + Send + 'static) -> Pieces {
    let (sender, receiver) = mpsc::channel(1);
    let task = SpawnedTask::spawn(async move {
        // Starting the reduction happens here too, off the response task.
        let mut pieces = pieces();
        // Wait for room before computing the next piece, so the task holds at most one.
        while let Ok(room) = sender.reserve().await {
            let Some(item) = pieces.next().await else {
                return;
            };
            let last = ends_range(&item);
            room.send(item);
            if last {
                return;
            }
        }
    });
    Box::pin(stream::unfold(Some((receiver, task)), |state| async move {
        let (mut receiver, task) = state?;
        match receiver.recv().await {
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

/// Starts ranges in order, keeping at most `concurrency` started and not fully sent, and
/// yields their pieces in range order.
struct InOrder {
    /// Ranges not started yet. Taking one starts it.
    waiting: Box<dyn Iterator<Item = Pieces> + Send>,
    /// Started ranges in order. The front one is the next to send.
    started: VecDeque<Pieces>,
    /// Most ranges started and not yet fully sent.
    concurrency: usize,
}

impl Stream for InOrder {
    type Item = Result<RangePiece, RangeError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            while this.started.len() < this.concurrency {
                let Some(pieces) = this.waiting.next() else {
                    break;
                };
                this.started.push_back(pieces);
            }
            let Some(front) = this.started.front_mut() else {
                return Poll::Ready(None);
            };
            if let Some(item) = ready!(front.poll_next_unpin(cx)) {
                return Poll::Ready(Some(item));
            }
            this.started.pop_front();
        }
    }
}

/// `error` with the index of the range it came from.
fn in_range(range: u32, error: RangeError) -> RangeError {
    let name = |message: String| format!("range {range}: {message}");
    match error {
        RangeError::Reduce(message) => RangeError::Reduce(name(message)),
        RangeError::Backend(message) => RangeError::Backend(name(message)),
        RangeError::Resources(message) => RangeError::Resources(name(message)),
    }
}

/// Whether reductions should run in their own tasks: only on a multi-thread runtime, where
/// a task can run on another core. This is the rule DataFusion uses for its own spawns.
fn spawn_reductions() -> bool {
    Handle::try_current().is_ok_and(|handle| handle.runtime_flavor() == RuntimeFlavor::MultiThread)
}

/// The frame stream of one ReduceMany response.
pub(crate) struct ReduceManyFrames {
    /// The pieces of every range, in request order.
    items: Pieces,
    /// The sequence number every frame carries.
    sequence_number: u64,
    /// What a full frame could not take.
    carry: Option<RangePiece>,
    /// The frame being built, kept while the next result is pending so frames fill up.
    frame: Frame,
    /// Whether the last frame or an error has been sent.
    done: bool,
}

/// Frames for the reductions of one request, one per range, at `sequence_number`. Each
/// range is reduced with the entry of `plans` it names. At most `concurrency` ranges are
/// started and not yet sent.
pub(crate) fn reduce_many_frames<S: RangeScan + 'static>(
    plans: Vec<Arc<ReducePlan>>,
    reductions: Vec<Reduction<S>>,
    sequence_number: u64,
    context: Arc<TaskContext>,
    concurrency: NonZeroUsize,
    target_bytes: usize,
) -> Result<ReduceManyFrames, RangeError> {
    // One range gains nothing from its own task, and the handoff costs a one-point
    // aggregate about 20 µs on a multi-thread runtime.
    let spawn = reductions.len() > 1 && spawn_reductions();
    // Without tasks only the front range makes progress, so starting more ahead of it would
    // only build reductions that sit idle and register with the memory pool.
    let concurrency = if spawn { concurrency.get() } else { 1 };
    // How many reductions can run at once.
    let input = Input::ReduceMany(concurrency.min(reductions.len()));
    // The ranges of one plan are the partitions of one physical plan. `places` is each
    // range's plan and its partition there.
    let mut scans = plans.iter().map(|_| Vec::new()).collect::<Vec<_>>();
    let places = reductions
        .into_iter()
        .map(|Reduction { plan, scan }| {
            scans[plan].push(scan);
            (plan, scans[plan].len() - 1)
        })
        .collect::<Vec<_>>();
    let plans = plans
        .into_iter()
        .zip(scans)
        .map(|(plan, scans)| Reductions::new(plan, scans, &input).map(Arc::new))
        .collect::<Result<Vec<_>, _>>()?;
    let waiting = places
        .into_iter()
        .enumerate()
        .map(move |(range, (plan, partition))| {
            // The server validates at most MAX_REDUCE_MANY_RANGES ranges, so indexes fit.
            let range = range as u32;
            let context = context.clone();
            let reductions = plans[plan].clone();
            let pieces = move || range_pieces(range, &reductions, partition, context, target_bytes);
            let pieces = if spawn {
                spawn_pieces(pieces)
            } else {
                pieces()
            };
            // An error says which of up to thousands of ranges failed.
            Box::pin(pieces.map_err(move |error| in_range(range, error))) as Pieces
        });
    let items = InOrder {
        waiting: Box::new(waiting),
        started: VecDeque::new(),
        concurrency,
    };
    Ok(ReduceManyFrames {
        items: Box::pin(items),
        sequence_number,
        carry: None,
        frame: Frame {
            results: Vec::new(),
            budget: FrameBudget::new(REDUCE_BATCH_ROWS, target_bytes),
            last_reported: None,
        },
        done: false,
    })
}

/// A frame being filled.
struct Frame {
    /// The frame's contents so far.
    results: Vec<ReduceManyResult>,
    /// How full the frame is. A scalar result, a group and an empty-range report each count
    /// as one item.
    budget: FrameBudget,
    /// The range folded last, into this frame or an earlier one.
    last_reported: Option<u32>,
}

impl Frame {
    /// The result of `range` to add an item of `bytes` to. Consecutive pieces of one range
    /// share a result.
    fn result(&mut self, range: u32, bytes: usize) -> &mut ReduceManyResult {
        self.budget.add(bytes);
        self.last_reported = Some(range);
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

    /// Move what fits of `item` into the frame. Returns what is left.
    fn fold(&mut self, (range, piece): RangePiece) -> Option<RangePiece> {
        match piece {
            Piece::End => {
                // A range with no groups reports once, with none.
                if self.last_reported != Some(range) {
                    if !self.budget.fits(RESULT_OVERHEAD_BYTES) {
                        return Some((range, Piece::End));
                    }
                    self.result(range, RESULT_OVERHEAD_BYTES);
                }
                None
            }
            Piece::Results(results) => {
                // Sized as it is sent, so the tag and length of each reducer's result count
                // too. They are all a null result has.
                let result = ReduceManyResult {
                    range,
                    results,
                    ..Default::default()
                };
                let bytes = result.encoded_len() as usize + RESULT_OVERHEAD_BYTES;
                if !self.budget.fits(bytes) {
                    return Some((range, Piece::Results(result.results)));
                }
                self.budget.add(bytes);
                self.last_reported = Some(range);
                self.results.push(result);
                None
            }
            Piece::Groups(mut groups) => {
                while let Some(&(_, bytes)) = groups.front() {
                    if !self.budget.fits(bytes) {
                        break;
                    }
                    let (group, _) = groups.pop_front().expect("front exists");
                    self.result(range, bytes).groups.push(group);
                }
                (!groups.is_empty()).then_some((range, Piece::Groups(groups)))
            }
        }
    }

    /// Take the results, leaving an empty frame.
    fn take(&mut self) -> Vec<ReduceManyResult> {
        self.budget.reset();
        std::mem::take(&mut self.results)
    }
}

impl Stream for ReduceManyFrames {
    type Item = Result<ReduceManyFrame, ConnectError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        loop {
            let item = match this.carry.take() {
                Some(item) => item,
                None => match ready!(this.items.poll_next_unpin(cx)) {
                    Some(Ok(item)) => item,
                    // The response has failed, so the frame being built is dropped.
                    Some(Err(error)) => {
                        this.done = true;
                        this.frame.take();
                        // Stop every other reduction now rather than when the client
                        // drops the response.
                        this.items = Box::pin(stream::empty());
                        return Poll::Ready(Some(Err(reduce_error(error))));
                    }
                    None => {
                        this.done = true;
                        break;
                    }
                },
            };
            if let Some(rest) = this.frame.fold(item) {
                this.carry = Some(rest);
                break;
            }
            // A full frame goes out now, not when the next result arrives.
            if this.frame.budget.is_full() {
                break;
            }
        }
        let results = this.frame.take();
        if results.is_empty() {
            return Poll::Ready(None);
        }
        Poll::Ready(Some(Ok(ReduceManyFrame {
            results,
            detail: Some(Detail {
                sequence_number: this.sequence_number,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        })))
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

    /// The sequence number of every test response.
    const SEQUENCE: u64 = 7;

    /// What the cursors of one test request did.
    #[derive(Debug, Default)]
    struct Probe {
        /// Cursors pulled at least once and not yet dropped.
        active: AtomicUsize,
        /// The most `active` has been.
        max_active: AtomicUsize,
        /// Cursors dropped.
        dropped: AtomicUsize,
        /// Pulls made.
        pulls: AtomicUsize,
        /// Pulls made with no byte target.
        unbounded_pulls: AtomicUsize,
    }

    /// A cursor over fixed rows that reports to a [`Probe`].
    struct Cursor {
        /// Rows not yet returned.
        rows: VecDeque<(Bytes, Bytes)>,
        /// Yields before the first batch, so later ranges can finish first.
        delay: usize,
        /// Panics on its first pull.
        panic: bool,
        /// Returns an error on its first pull.
        fail: bool,
        /// Yields until this many cursors have been active at once.
        wait_for_active: usize,
        /// Yields until this many cursors have been dropped, which is when a reduction ends.
        wait_for_dropped: usize,
        /// Where the cursor reports its pulls and its drop.
        probe: Arc<Probe>,
        /// Whether the cursor has been pulled.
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
                let active = self.probe.active.fetch_add(1, Ordering::SeqCst) + 1;
                self.probe.max_active.fetch_max(active, Ordering::SeqCst);
            }
            for _ in 0..std::mem::take(&mut self.delay) {
                tokio::task::yield_now().await;
            }
            // The most ever active never goes back down, so a cursor that finishes early cannot
            // leave the others waiting.
            while self.probe.max_active.load(Ordering::SeqCst) < self.wait_for_active
                || self.probe.dropped.load(Ordering::SeqCst) < self.wait_for_dropped
            {
                tokio::task::yield_now().await;
            }
            assert!(!self.panic, "cursor panicked");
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

    /// A row whose value holds the text `group`, which the grouped plan groups by.
    fn row(key: u32, group: &str) -> (Bytes, Bytes) {
        (
            Bytes::copy_from_slice(&key.to_be_bytes()),
            StoredRow {
                values: vec![Some(StoredValue::Utf8(group.to_string()))],
            }
            .encode(),
        )
    }

    /// A plan that counts a range's rows.
    fn count_all() -> Arc<ReducePlan> {
        plan(Vec::new())
    }

    /// A plan that counts a range's rows per text value.
    fn count_by_group() -> Arc<ReducePlan> {
        plan(vec![KvExpr::Field(KvFieldRef::Value {
            index: 0,
            kind: KvFieldKind::Utf8,
            nullable: true,
        })])
    }

    /// A plan that counts rows, grouped by `group_by`.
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

    /// One range of a test request.
    struct Spec {
        /// What to compute over the range.
        plan: Arc<ReducePlan>,
        /// The range's rows.
        rows: Vec<(Bytes, Bytes)>,
        /// Yields before the cursor's first batch.
        delay: usize,
        /// Whether the cursor panics on its first pull.
        panic: bool,
        /// Whether the cursor returns an error on its first pull.
        fail: bool,
        /// How many cursors must have been active at once before this one returns a batch.
        wait_for_active: usize,
        /// How many cursors must have been dropped before this one returns a batch.
        wait_for_dropped: usize,
    }

    /// A range whose cursor returns `rows` at once.
    fn spec(plan: Arc<ReducePlan>, rows: Vec<(Bytes, Bytes)>) -> Spec {
        Spec {
            plan,
            rows,
            delay: 0,
            panic: false,
            fail: false,
            wait_for_active: 0,
            wait_for_dropped: 0,
        }
    }

    /// The plans and reductions of `specs`, with cursors that report to `probe`. Specs that
    /// hold the same plan share its entry.
    fn reductions(
        specs: Vec<Spec>,
        probe: &Arc<Probe>,
    ) -> (Vec<Arc<ReducePlan>>, Vec<Reduction<Cursor>>) {
        let mut plans = Vec::<Arc<ReducePlan>>::new();
        let reductions = specs
            .into_iter()
            .map(|spec| Reduction {
                plan: plans
                    .iter()
                    .position(|plan| Arc::ptr_eq(plan, &spec.plan))
                    .unwrap_or_else(|| {
                        plans.push(spec.plan.clone());
                        plans.len() - 1
                    }),
                scan: Cursor {
                    rows: spec.rows.into(),
                    delay: spec.delay,
                    panic: spec.panic,
                    fail: spec.fail,
                    wait_for_active: spec.wait_for_active,
                    wait_for_dropped: spec.wait_for_dropped,
                    probe: probe.clone(),
                    started: false,
                },
            })
            .collect();
        (plans, reductions)
    }

    /// The frame stream of a request for `specs`.
    fn reduce(
        specs: Vec<Spec>,
        probe: &Arc<Probe>,
        concurrency: usize,
        target_bytes: usize,
    ) -> ReduceManyFrames {
        let (plans, reductions) = reductions(specs, probe);
        reduce_many_frames(
            plans,
            reductions,
            SEQUENCE,
            Arc::new(TaskContext::default()),
            NonZeroUsize::new(concurrency).unwrap(),
            target_bytes,
        )
        .unwrap()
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

    /// The count a result holds.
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
        on_both_runtimes(|spawned| async move {
            let probe = Arc::new(Probe::default());
            let specs = vec![
                // In tasks, the first range only finishes once the three started beside it
                // have, so order is kept against the order they finish in.
                Spec {
                    wait_for_dropped: if spawned { 3 } else { 0 },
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
            // The frame waits for the slow first range, so every result fits in it.
            assert_eq!(frames.len(), 1);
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
            // Every range but the grouped one with groups reports exactly once.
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
    fn ranges_that_share_a_plan_are_reduced_apart() {
        on_both_runtimes(|_| async {
            let probe = Arc::new(Probe::default());
            // Ranges 0, 2 and 3 share one plan, so they are partitions of one physical plan.
            let shared = count_all();
            let rows = |count: u32| (0..count).map(|key| row(key, "a")).collect::<Vec<_>>();
            let specs = vec![
                spec(shared.clone(), rows(3)),
                spec(count_by_group(), rows(2)),
                spec(shared.clone(), rows(0)),
                spec(shared, rows(5)),
            ];
            let frames = reduce(specs, &probe, 4, 16 << 20).collect::<Vec<_>>().await;
            let results = frames
                .iter()
                .flat_map(|frame| frame.as_ref().unwrap().results.iter())
                .map(|result| {
                    let counted = result
                        .results
                        .iter()
                        .chain(result.groups.iter().flat_map(|group| group.results.iter()));
                    (result.range, counted.map(count).collect::<Vec<_>>())
                })
                .collect::<Vec<_>>();
            assert_eq!(
                results,
                [(0, vec![3]), (1, vec![2]), (2, vec![0]), (3, vec![5])]
            );
            assert_eq!(probe.dropped.load(Ordering::SeqCst), 4);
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
    fn ready_results_fill_one_frame() {
        on_both_runtimes(|_| async {
            let probe = Arc::new(Probe::default());
            // Enough ranges that tasks and inline reductions yield to the runtime part way.
            // A yield holds the frame being built. It does not send it.
            let ranges = REDUCE_BATCH_ROWS / 4;
            let specs = (0..ranges)
                .map(|key| spec(count_all(), vec![row(key as u32, "a")]))
                .collect();
            let frames = reduce(specs, &probe, 16, 16 << 20)
                .collect::<Vec<_>>()
                .await;
            let results = frames
                .iter()
                .map(|frame| frame.as_ref().unwrap().results.len())
                .collect::<Vec<_>>();
            assert_eq!(results, [ranges]);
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
            // Range 0 finished, but the frame holding its result is dropped with the error.
            let error = frames
                .next()
                .await
                .expect("the stream ends with an error")
                .expect_err("no frame is sent before the error");
            assert_eq!(error.code, connectrpc::ErrorCode::Internal);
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
            assert_eq!(frames.len(), 2);
            assert!(frames
                .iter()
                .all(|frame| frame.as_ref().unwrap().results.len() <= REDUCE_BATCH_ROWS));
        });
    }

    #[test]
    fn a_full_frame_does_not_wait_for_the_next_range() {
        on_both_runtimes(|_| async {
            let probe = Arc::new(Probe::default());
            let mut specs = (0..REDUCE_BATCH_ROWS)
                .map(|key| spec(count_all(), vec![row(key as u32, "a")]))
                .collect::<Vec<_>>();
            // Never finishes on its own.
            specs.push(Spec {
                delay: usize::MAX,
                ..spec(count_all(), vec![row(0, "a")])
            });
            let mut frames = reduce(specs, &probe, 16, 16 << 20);
            let first = tokio::time::timeout(Duration::from_secs(30), frames.next())
                .await
                .expect("the full frame is sent")
                .unwrap()
                .unwrap();
            assert_eq!(first.results.len(), REDUCE_BATCH_ROWS);
        });
    }

    #[test]
    fn exactly_the_concurrency_limit_runs_at_once() {
        on_both_runtimes(|spawned| async move {
            let probe = Arc::new(Probe::default());
            // In tasks, the first three cursors each wait until three are active, so the request
            // only finishes if three reductions really overlap. Inline, one runs at a time.
            let limit = if spawned { 3 } else { 1 };
            let specs = (0..12)
                .map(|key| Spec {
                    wait_for_active: if key < 3 { limit } else { 0 },
                    ..spec(count_all(), vec![row(key, "a")])
                })
                .collect();
            let frames = tokio::time::timeout(
                Duration::from_secs(30),
                reduce(specs, &probe, 3, 16 << 20).collect::<Vec<_>>(),
            )
            .await
            .expect("the limit is reached");
            assert!(frames.iter().all(Result::is_ok));
            assert_eq!(probe.max_active.load(Ordering::SeqCst), limit);
            assert_eq!(probe.dropped.load(Ordering::SeqCst), 12);
        });
    }

    #[test]
    fn a_cursor_error_ends_the_stream_with_an_internal_error() {
        on_both_runtimes(|_| async {
            let probe = Arc::new(Probe::default());
            let specs = vec![
                spec(count_all(), vec![row(1, "a")]),
                Spec {
                    fail: true,
                    ..spec(count_all(), vec![row(1, "a")])
                },
            ];
            let frames = reduce(specs, &probe, 4, 16 << 20).collect::<Vec<_>>().await;
            let [Err(error)] = &frames[..] else {
                panic!("expected only an error, got {frames:?}");
            };
            assert_eq!(error.code, connectrpc::ErrorCode::Internal);
            assert_eq!(error.message.as_deref(), Some("range 1: cursor failed"));
        });
    }

    #[test]
    fn an_error_after_a_full_frame_drops_the_frame_being_built() {
        on_both_runtimes(|_| async {
            let probe = Arc::new(Probe::default());
            let groups = (0..5000)
                .map(|key| row(key, &format!("{key:05}")))
                .collect();
            let specs = vec![
                spec(count_by_group(), groups),
                Spec {
                    fail: true,
                    ..spec(count_all(), vec![row(1, "a")])
                },
            ];
            let frames = reduce(specs, &probe, 4, 16 << 20).collect::<Vec<_>>().await;
            // The first frame filled and went out. The rest of range 0's groups were in the
            // frame being built when range 1 failed, so the client sees range 0 short.
            let [Ok(first), Err(_)] = &frames[..] else {
                panic!(
                    "expected one frame and an error, got {} items",
                    frames.len()
                );
            };
            assert_eq!(first.results.len(), 1);
            assert_eq!(first.results[0].range, 0);
            assert_eq!(first.results[0].groups.len(), REDUCE_BATCH_ROWS);
        });
    }

    /// A scalar plan with this many reducers, each null over a range without rows.
    fn null_results(reducers: usize) -> Arc<ReducePlan> {
        plan_reduce(
            RangeReduceParams {
                reducers: vec![
                    RangeReducerSpec {
                        op: RangeReduceOp::MaxField,
                        expr: Some(KvExpr::Field(KvFieldRef::Value {
                            index: 0,
                            kind: KvFieldKind::Utf8,
                            nullable: true,
                        })),
                        filter: None,
                    };
                    reducers
                ],
                group_by: Vec::new(),
                filter: None,
            },
            &TaskContext::default(),
        )
        .unwrap()
    }

    #[test]
    fn scalar_results_count_the_framing_of_each_reducer() {
        on_both_runtimes(|_| async {
            let probe = Arc::new(Probe::default());
            // A null result has no payload, only a tag and a length. 32 of them still make a
            // range's result over half the byte target, so each range gets its own frame.
            let plan = null_results(32);
            let specs = (0..8).map(|_| spec(plan.clone(), Vec::new())).collect();
            let target_bytes = 128;
            let frames = reduce(specs, &probe, 4, target_bytes)
                .collect::<Vec<_>>()
                .await;
            assert_eq!(frames.len(), 8);
            for frame in &frames {
                let frame = frame.as_ref().unwrap();
                assert_eq!(frame.results[0].results.len(), 32);
                assert!(frame.encoded_len() as usize <= target_bytes);
            }
        });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_task_computes_one_piece_ahead_and_no_more() {
        let produced = Arc::new(AtomicUsize::new(0));
        let counted = produced.clone();
        // A grouped reduction that never runs out of groups.
        let endless: Pieces = Box::pin(stream::repeat_with(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            Ok((0, Piece::Groups(VecDeque::new())))
        }));
        let mut pieces = spawn_pieces(move || endless);
        // The task computes a piece, queues it and waits for it to be taken. Each time one is
        // taken it computes exactly one more.
        for taken in 0..3 {
            tokio::time::timeout(Duration::from_secs(10), async {
                while produced.load(Ordering::SeqCst) <= taken {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the next piece is computed");
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(produced.load(Ordering::SeqCst), taken + 1);
            assert!(pieces.next().await.unwrap().is_ok());
        }
    }

    #[test]
    fn an_item_larger_than_the_byte_target_gets_a_frame_of_its_own() {
        on_both_runtimes(|_| async {
            let probe = Arc::new(Probe::default());
            let specs = (0..3)
                .map(|key| spec(count_all(), vec![row(key, "a")]))
                .collect();
            let frames = reduce(specs, &probe, 4, 1).collect::<Vec<_>>().await;
            let ranges = frames
                .iter()
                .map(|frame| {
                    let results = &frame.as_ref().unwrap().results;
                    assert_eq!(results.len(), 1);
                    results[0].range
                })
                .collect::<Vec<_>>();
            assert_eq!(ranges, [0, 1, 2]);
        });
    }

    #[tokio::test]
    async fn a_reduction_hands_over_groups_in_pieces_of_about_one_frame() {
        let probe = Arc::new(Probe::default());
        // 200 groups of about 1 KiB each, far more than one 4 KiB piece.
        let rows = (0..200)
            .map(|key| row(key, &format!("{key:04}{}", "x".repeat(1000))))
            .collect();
        let (mut plans, mut reductions) = reductions(vec![spec(count_by_group(), rows)], &probe);
        let reductions = Reductions::new(
            plans.pop().unwrap(),
            vec![reductions.pop().unwrap().scan],
            &Input::ReduceMany(1),
        )
        .unwrap();
        let target_bytes = 4096;
        let pieces = range_pieces(
            0,
            &reductions,
            0,
            Arc::new(TaskContext::default()),
            target_bytes,
        )
        .try_collect::<Vec<_>>()
        .await
        .unwrap();
        let mut total = 0;
        let mut group_pieces = 0;
        for (_, piece) in &pieces {
            if let Piece::Groups(groups) = piece {
                let bytes = groups.iter().map(|(_, bytes)| *bytes).collect::<Vec<_>>();
                // A piece stops at the first group that reaches the target.
                let before_last = bytes.iter().sum::<usize>() - bytes.last().unwrap();
                assert!(
                    before_last < target_bytes,
                    "{before_last} bytes before the last group"
                );
                total += groups.len();
                group_pieces += 1;
            }
        }
        assert_eq!(total, 200);
        assert!(group_pieces > 40, "{group_pieces} pieces");
        assert!(matches!(pieces.last(), Some((0, Piece::End))));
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
            // Range 0 finishes, and the frame waits for the ranges that never do.
            assert!(
                tokio::time::timeout(Duration::from_millis(50), frames.next())
                    .await
                    .is_err()
            );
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
            // Two ranges of 5,000 groups and one scalar result.
            assert_eq!(frames.len(), 10_001usize.div_ceil(REDUCE_BATCH_ROWS));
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_task_that_dies_is_an_error_not_a_finished_range() {
        let panics: Pieces = Box::pin(stream::poll_fn(|_| -> Poll<Option<_>> {
            panic!("reduction panicked outside DataFusion")
        }));
        let items = spawn_pieces(move || panics).collect::<Vec<_>>().await;
        assert!(
            matches!(&items[..], [Err(RangeError::Backend(message))] if message.contains("panic"))
        );

        // A grouped piece stream that stops without its End marker.
        let stops: Pieces = Box::pin(stream::iter([Ok((0, Piece::Groups(VecDeque::new())))]));
        let items = spawn_pieces(move || stops).collect::<Vec<_>>().await;
        assert!(matches!(
            &items[..],
            [Ok((0, Piece::Groups(_))), Err(RangeError::Backend(_))]
        ));
    }
}
