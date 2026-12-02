//! Response frames for `store.query.v1.ReduceMany`.
//!
//! Each range of a request runs its own reduction over one cursor of a
//! [`Query::range_scan_many`](crate::Query::range_scan_many) call, and results go out in
//! request order: all of range 0, then all of range 1, and so on. As for RangeMany, a frame
//! is sent when it reaches a row count or a byte target, or when the last range ends, and
//! every frame carries the fixed sequence number.
//!
//! At most `concurrency` ranges are started and not yet fully sent: the one being sent and the
//! ones running ahead of it. On a multi-thread tokio runtime, a request with several ranges
//! runs each reduction in its own task, so it can use several cores, as separate Reduce
//! requests do. Otherwise reductions are polled inline, one after another. An error ends the
//! stream when its range's turn comes, which stops every range after it.

use crate::{
    connect::{query_detail, reduce_error},
    reduce::{decode_group, run_reduce, Input, RangeError, ReducePlan, REDUCE_BATCH_ROWS},
    RangeScan,
};
use buffa::Message;
use connectrpc::ConnectError;
use datafusion::{common::runtime::SpawnedTask, execution::context::TaskContext};
use exoware_sdk::query::{RangeReduceGroup, RangeReduceResult, ReduceManyFrame, ReduceManyResult};
use futures::{future, ready, stream, Stream, StreamExt, TryStreamExt};
use std::{
    collections::VecDeque,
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
    /// Some groups of a grouped reduction, in emission order.
    Groups(VecDeque<RangeReduceGroup>),
    /// A grouped reduction finished.
    End,
}

/// A piece with the index of its range.
type Item = (u32, Piece);
/// The pieces of one range, or of every range in request order.
type Pieces = Pin<Box<dyn Stream<Item = Result<Item, RangeError>> + Send>>;

/// Whether `item` is the last a reduction sends.
const fn ends_range(item: &Result<Item, RangeError>) -> bool {
    matches!(item, Err(_) | Ok((_, Piece::Results(..) | Piece::End)))
}

/// One range of a ReduceMany request with the plan of its params.
pub(crate) struct Reduction<S> {
    /// The plan of the range's params.
    pub(crate) plan: Arc<ReducePlan>,
    /// The cursor over the range's rows.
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
) -> Pieces {
    let Reduction { plan, scan } = reduction;
    let batches = match run_reduce(&plan, scan, Input::Shared(share), context) {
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
fn spawn_pieces(pieces: impl FnOnce() -> Pieces + Send + 'static) -> Pieces {
    let (sender, receiver) = mpsc::channel(1);
    let task = SpawnedTask::spawn(async move {
        // Planning and executing the reduction happen here too, off the response task.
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
    type Item = Result<Item, RangeError>;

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
    carry: Option<Item>,
    /// The frame being built, kept while the next result is pending so frames fill up.
    frame: Frame,
    /// Whether the last frame or an error has been sent.
    done: bool,
}

/// Frames for the reductions of one request, one per range, at `sequence_number`. At most
/// `concurrency` ranges are started and not yet sent, and it must be positive.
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
    let waiting = reductions
        .into_iter()
        .enumerate()
        .map(move |(range, reduction)| {
            // The server validates at most MAX_REDUCE_MANY_RANGES ranges, so indexes fit.
            let range = range as u32;
            let context = context.clone();
            let pieces = move || range_pieces(range, reduction, context, share);
            if spawn {
                spawn_pieces(pieces)
            } else {
                pieces()
            }
        });
    let items = InOrder {
        waiting: Box::new(waiting),
        started: VecDeque::new(),
        concurrency,
    };
    ReduceManyFrames {
        items: Box::pin(items),
        sequence_number,
        carry: None,
        frame: Frame {
            target_bytes,
            ..Default::default()
        },
        done: false,
    }
}

/// A frame being filled, with its byte limit.
#[derive(Default)]
struct Frame {
    /// The frame's contents so far.
    results: Vec<ReduceManyResult>,
    /// Scalar results, groups and empty-range reports in `results`.
    items: usize,
    /// Counted bytes of `results`.
    bytes: usize,
    /// Bytes the frame aims to stay under.
    target_bytes: usize,
    /// The range folded last, into this frame or an earlier one.
    last_reported: Option<u32>,
}

impl Frame {
    /// A frame always takes its first item, so one large group still gets sent.
    const fn fits(&self, bytes: usize) -> bool {
        self.items == 0
            || (self.items < REDUCE_BATCH_ROWS && self.bytes + bytes <= self.target_bytes)
    }

    /// Whether the frame has reached a limit and should be sent.
    const fn is_full(&self) -> bool {
        self.items >= REDUCE_BATCH_ROWS || self.bytes >= self.target_bytes
    }

    /// The result of `range` to add to, merging consecutive pieces of one range.
    fn result(&mut self, range: u32, bytes: usize) -> &mut ReduceManyResult {
        self.items += 1;
        self.bytes += bytes;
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
    fn fold(&mut self, (range, piece): Item) -> Option<Item> {
        match piece {
            Piece::End => {
                // A range with no groups reports once, with none.
                if self.last_reported != Some(range) {
                    if !self.fits(RESULT_OVERHEAD_BYTES) {
                        return Some((range, Piece::End));
                    }
                    self.result(range, RESULT_OVERHEAD_BYTES);
                }
                None
            }
            Piece::Results(results) => {
                let bytes = results
                    .iter()
                    .map(|result| result.encoded_len() as usize)
                    .sum::<usize>()
                    + RESULT_OVERHEAD_BYTES;
                if !self.fits(bytes) {
                    return Some((range, Piece::Results(results)));
                }
                self.result(range, bytes).results = results;
                None
            }
            Piece::Groups(mut groups) => {
                while let Some(group) = groups.front() {
                    let bytes = group.encoded_len() as usize + RESULT_OVERHEAD_BYTES;
                    if !self.fits(bytes) {
                        break;
                    }
                    let group = groups.pop_front().expect("front exists");
                    self.result(range, bytes).groups.push(group);
                }
                (!groups.is_empty()).then_some((range, Piece::Groups(groups)))
            }
        }
    }

    /// Take the results, leaving an empty frame.
    fn take(&mut self) -> Vec<ReduceManyResult> {
        self.items = 0;
        self.bytes = 0;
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
                    // The frame being built is dropped: a client discards it anyway.
                    Some(Err(error)) => {
                        this.done = true;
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
            if this.frame.is_full() {
                break;
            }
        }
        let results = this.frame.take();
        if results.is_empty() {
            return Poll::Ready(None);
        }
        Poll::Ready(Some(Ok(ReduceManyFrame {
            results,
            detail: Some(query_detail(this.sequence_number, Default::default())).into(),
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
            assert!(!self.panic, "cursor failed");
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
    }

    /// A range whose cursor returns `rows` at once.
    fn spec(plan: Arc<ReducePlan>, rows: Vec<(Bytes, Bytes)>) -> Spec {
        Spec {
            plan,
            rows,
            delay: 0,
            panic: false,
        }
    }

    /// The reductions of `specs`, with cursors that report to `probe`.
    fn reductions(specs: Vec<Spec>, probe: &Arc<Probe>) -> Vec<Reduction<Cursor>> {
        specs
            .into_iter()
            .map(|spec| Reduction {
                plan: spec.plan,
                scan: Cursor {
                    rows: spec.rows.into(),
                    delay: spec.delay,
                    panic: spec.panic,
                    probe: probe.clone(),
                    started: false,
                },
            })
            .collect()
    }

    /// The frame stream of a request for `specs`.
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
            let specs = (0..1000)
                .map(|key| spec(count_all(), vec![row(key, "a")]))
                .collect();
            let frames = reduce(specs, &probe, 16, 16 << 20)
                .collect::<Vec<_>>()
                .await;
            let results = frames
                .iter()
                .map(|frame| frame.as_ref().unwrap().results.len())
                .collect::<Vec<_>>();
            assert_eq!(results, [1000]);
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
            // 10,001 groups and results at REDUCE_BATCH_ROWS per frame.
            assert_eq!(frames.len(), 3);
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
