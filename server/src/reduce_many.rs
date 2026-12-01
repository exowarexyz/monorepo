//! Response frames for `store.query.v1.ReduceMany`.
//!
//! Each range of a request runs its own reduction over one cursor of a
//! [`Query::range_scan_many`](crate::Query::range_scan_many) call. Up to a fixed number run at
//! once, and their results go out in request order: all of range 0, then all of range 1, and
//! so on. On a multi-thread tokio runtime each reduction runs in its own task, so one request
//! can use several cores, as separate Reduce requests do. Otherwise reductions are polled
//! inline, one after another.

use crate::{
    connect::{query_detail, reduce_error},
    reduce::{decode_group, run_reduce, ExtraSlot, RangeError, ReducePlan, REDUCE_BATCH_ROWS},
    RangeManyStats, RangeScan,
};
use buffa::Message;
use connectrpc::ConnectError;
use datafusion::{common::runtime::SpawnedTask, execution::context::TaskContext};
use exoware_sdk::query::{RangeReduceGroup, RangeReduceResult, ReduceManyFrame, ReduceManyResult};
use futures::{future, stream, Stream, StreamExt};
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
    /// The one result set of a scalar reduction.
    Results(Vec<RangeReduceResult>),
    /// Some groups of a grouped reduction, in emission order.
    Groups(VecDeque<RangeReduceGroup>),
    /// The reduction finished.
    End,
}

type Item = (u32, Piece);
type Pieces = Pin<Box<dyn Stream<Item = Result<Item, RangeError>> + Send>>;

/// One range of a ReduceMany request with the plan of its params.
pub(crate) struct Reduction<S> {
    pub(crate) plan: Arc<ReducePlan>,
    pub(crate) scan: S,
}

/// Decoded results of one reduction, ending with [`Piece::End`].
fn range_pieces<S: RangeScan + 'static>(
    range: u32,
    reduction: Reduction<S>,
    context: Arc<TaskContext>,
) -> Pieces {
    let Reduction { plan, scan } = reduction;
    // Frame metadata comes from the request-wide stats, as for RangeMany, so each
    // cursor's own batch metadata is not read.
    let batches = match run_reduce(&plan, scan, Arc::new(ExtraSlot::default()), context) {
        Ok(batches) => batches,
        Err(error) => return Box::pin(stream::once(future::ready(Err(error)))),
    };
    let pieces = batches.filter_map(move |batch| {
        let plan = plan.clone();
        future::ready(match batch {
            Err(error) => Some(Err(RangeError::from(error))),
            Ok(batch) if batch.num_rows() == 0 => None,
            Ok(batch) => {
                let decoded = (0..batch.num_rows())
                    .map(|row| decode_group(&batch, row, plan.group_count(), plan.result_kinds()))
                    .collect::<Result<VecDeque<_>, _>>();
                Some(match decoded {
                    Err(error) => Err(RangeError::from(error)),
                    // A scalar aggregate emits exactly one row.
                    Ok(mut groups) if plan.group_count() == 0 => match groups.len() {
                        1 => Ok((range, Piece::Results(groups.pop_front().unwrap().results))),
                        rows => Err(RangeError::Backend(format!(
                            "scalar reduction produced {rows} rows"
                        ))),
                    },
                    Ok(groups) => Ok((range, Piece::Groups(groups))),
                })
            }
        })
    });
    Box::pin(pieces.chain(stream::once(future::ready(Ok((range, Piece::End))))))
}

/// Run `pieces` in its own task. The returned stream ends with the task's last piece, and
/// reports a task that died before finishing (a panic or an abort) as an error, so a lost
/// task can never look like a finished range. Dropping the stream aborts the task.
fn spawn_pieces(mut pieces: Pieces) -> Pieces {
    let (sender, receiver) = mpsc::channel(1);
    let task = SpawnedTask::spawn(async move {
        while let Some(item) = pieces.next().await {
            let last = matches!(item, Err(_) | Ok((_, Piece::End)));
            if sender.send(item).await.is_err() || last {
                return;
            }
        }
    });
    Box::pin(stream::unfold(Some((receiver, task)), |state| async move {
        let (mut receiver, task) = state?;
        match receiver.recv().await {
            Some(item) => {
                let last = matches!(item, Err(_) | Ok((_, Piece::End)));
                Some((item, (!last).then_some((receiver, task))))
            }
            None => {
                let error = match task.join().await {
                    Err(error) => format!("reduction task failed: {error}"),
                    Ok(()) => "reduction task ended without finishing".to_string(),
                };
                Some((Err(RangeError::Backend(error)), None))
            }
        }
    }))
}

/// Whether reductions should run in their own tasks: only on a multi-thread runtime, where
/// a task can run on another core. This is the rule DataFusion uses for its own spawns.
fn spawn_reductions() -> bool {
    Handle::try_current().is_ok_and(|handle| handle.runtime_flavor() == RuntimeFlavor::MultiThread)
}

/// The frame stream of one ReduceMany response.
pub(crate) struct ReduceManyFrames {
    items: Pieces,
    sequence_number: u64,
    target_bytes: usize,
    /// Source of every frame's `extra`. Every range reports after its whole input is read,
    /// so the last frame carries the final metadata.
    stats: Option<Arc<dyn RangeManyStats>>,
    /// Groups a full frame could not take.
    carry: Option<Item>,
    /// The range whose results were sent or folded last.
    last_reported: Option<u32>,
    /// An error to send after the frame that was being built when it arrived.
    error: Option<ConnectError>,
    done: bool,
}

/// Frames for the reductions of one request, one per range, at `sequence_number`.
/// `concurrency` must be positive.
pub(crate) fn reduce_many_frames<S: RangeScan + 'static>(
    reductions: Vec<Reduction<S>>,
    sequence_number: u64,
    stats: Option<Arc<dyn RangeManyStats>>,
    context: Arc<TaskContext>,
    concurrency: usize,
    target_bytes: usize,
) -> ReduceManyFrames {
    let spawn = spawn_reductions();
    // The server validates at most MAX_REDUCE_MANY_RANGES ranges, so indexes fit in a u32.
    // `buffered` starts each range's reduction as it fills its window, so up to
    // `concurrency` run while `flatten` drains them in order.
    let items = stream::iter(reductions.into_iter().enumerate())
        .map(move |(range, reduction)| {
            let pieces = range_pieces(range as u32, reduction, context.clone());
            future::ready(if spawn { spawn_pieces(pieces) } else { pieces })
        })
        .buffered(concurrency)
        .flatten();
    ReduceManyFrames {
        items: Box::pin(items),
        sequence_number,
        target_bytes,
        stats,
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
            detail: Some(query_detail(
                self.sequence_number,
                self.stats
                    .as_ref()
                    .map(|stats| stats.snapshot())
                    .unwrap_or_default(),
            ))
            .into(),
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
            Piece::Results(results) => {
                let bytes = results
                    .iter()
                    .map(|result| result.encoded_len() as usize)
                    .sum::<usize>()
                    + RESULT_OVERHEAD_BYTES;
                if !frame.fits(bytes, self.target_bytes) {
                    return Some((range, Piece::Results(results)));
                }
                frame.result(range, bytes).results = results;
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
                        if frame.results.is_empty() {
                            return Poll::Ready(Some(Err(error)));
                        }
                        this.error = Some(error);
                        break;
                    }
                    // Every range reports after its whole input is read, so the last
                    // frame already carried the final stats.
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
    }

    /// Request-wide stats that report the pulls of every cursor so far.
    impl RangeManyStats for Probe {
        fn snapshot(&self) -> QueryExtra {
            QueryExtra::from([(
                "pulls".to_string(),
                buffa_types::google::protobuf::Value::from(self.pulls.load(Ordering::SeqCst) as f64),
            )])
        }
    }

    struct Cursor {
        rows: VecDeque<(Bytes, Bytes)>,
        /// Yields before the first batch, so later ranges can finish first.
        delay: usize,
        panic: bool,
        probe: Arc<Probe>,
        started: bool,
    }

    impl RangeScan for Cursor {
        async fn next_batch_bounded(
            &mut self,
            _max_items: usize,
            _target_bytes: usize,
        ) -> Result<RangeScanBatch, String> {
            unreachable!("ReduceMany pulls with next_batch, as Reduce does")
        }

        async fn next_batch(&mut self, max_items: usize) -> Result<RangeScanBatch, String> {
            self.probe.pulls.fetch_add(1, Ordering::SeqCst);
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
        panic: bool,
    }

    fn spec(plan: Arc<ReducePlan>, rows: Vec<(Bytes, Bytes)>) -> Spec {
        Spec {
            plan,
            rows,
            delay: 0,
            panic: false,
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
                    panic: spec.panic,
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
            Some(probe.clone()),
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
            order.dedup();
            assert_eq!(order, [0, 1, 2, 3, 4], "each range reports once, in order");
            assert_eq!(scalars, [(0, 3), (3, 0), (4, 1)]);
            let mut range_1 = groups.iter().map(|(_, count)| *count).collect::<Vec<_>>();
            range_1.sort();
            assert_eq!(range_1, [1, 2]);
            assert!(groups.iter().all(|(range, _)| *range == 1));
            // The last frame carries the request-wide stats after every pull, and no
            // frame carries a cursor's own metadata.
            let last = frames.last().unwrap().as_ref().unwrap();
            let pulls = probe.pulls.load(Ordering::SeqCst) as f64;
            assert_eq!(
                last.detail.as_option().unwrap().extra["pulls"].as_number(),
                Some(pulls)
            );
            assert!(frames.iter().all(|frame| !frame
                .as_ref()
                .unwrap()
                .detail
                .as_option()
                .unwrap()
                .extra
                .contains_key("cursor")));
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
                assert!(results.len() < 100, "frames: {results:?}");
            });
    }

    #[test]
    fn a_failed_range_ends_the_stream_with_an_error() {
        on_both_runtimes(|_| async {
            let probe = Arc::new(Probe::default());
            let specs = vec![
                spec(count_all(), vec![row(1, "a")]),
                Spec {
                    panic: true,
                    ..spec(count_by_group(), vec![row(1, "a")])
                },
                spec(count_all(), vec![row(1, "a")]),
            ];
            let frames = reduce(specs, &probe, 4, 16 << 20).collect::<Vec<_>>().await;
            let (last, sent) = frames.split_last().unwrap();
            let error = last.as_ref().expect_err("the failure ends the stream");
            assert_eq!(error.code, connectrpc::ErrorCode::Internal);
            let reported = sent
                .iter()
                .flat_map(|frame| frame.as_ref().unwrap().results.iter())
                .map(|result| result.range)
                .collect::<Vec<_>>();
            assert_eq!(reported, [0], "no range after the failure reports");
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_task_that_dies_is_an_error_not_a_finished_range() {
        let panics: Pieces = Box::pin(stream::poll_fn(|_| -> Poll<Option<_>> {
            panic!("reduction panicked outside DataFusion")
        }));
        let items = spawn_pieces(panics).collect::<Vec<_>>().await;
        assert!(
            matches!(&items[..], [Err(RangeError::Backend(message))] if message.contains("panic"))
        );

        // A piece stream that stops without its End marker.
        let stops: Pieces = Box::pin(stream::iter([Ok((0, Piece::Results(Vec::new())))]));
        let items = spawn_pieces(stops).collect::<Vec<_>>().await;
        assert!(matches!(
            &items[..],
            [Ok((0, Piece::Results(_))), Err(RangeError::Backend(_))]
        ));
    }
}
