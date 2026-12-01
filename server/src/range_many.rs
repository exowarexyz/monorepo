//! Response frames for `store.query.v1.RangeMany`.
//!
//! The cursors of one [`Query::range_scan_many`](crate::Query::range_scan_many) call are pulled
//! a bounded number at a time, and whatever rows are ready go into the next frame, tagged by
//! range. A frame ends at `batch_size` rows or at a byte target. Every frame carries the fixed
//! sequence number and a snapshot of the request-wide statistics.

use crate::{
    connect::query_detail, QueryExtra, RangeManyStats, RangeScan, RangeScanBatch,
    RangeScanManyResult,
};
use bytes::Bytes;
use connectrpc::ConnectError;
use exoware_sdk::{
    common::Entry,
    limits::{MAX_KEY_LEN, MAX_VALUE_LEN},
    query::{RangeManyFrame, RangeManyResult},
};
use futures::{ready, stream::FuturesUnordered, Stream, StreamExt};
use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

/// Each page may admit one oversized first row, regardless of preceding row sizes.
const MAX_SCAN_CONCURRENCY: usize = 4;
/// Reduce concurrency further when a backend returns rows above the default size limit.
const OVERSHOOT_BUDGET_BYTES: usize = MAX_SCAN_CONCURRENCY * (MAX_KEY_LEN + MAX_VALUE_LEN);

/// Bytes counted per row beyond its key and value, for tags and length prefixes. An empty
/// range's report counts this much.
const ROW_OVERHEAD_BYTES: usize = 16;

/// What one cursor pull adds to the response.
enum Item {
    Rows {
        range: u32,
        rows: VecDeque<(Bytes, Bytes)>,
    },
    /// The range ended without rows, so it reports once with no entries.
    Empty { range: u32 },
}

type Items = Pin<Box<dyn Stream<Item = Result<Item, String>> + Send>>;

/// One page pull, which hands its cursor back with the result.
type Pull<S> = Pin<Box<dyn Future<Output = (u32, S, bool, Result<RangeScanBatch, String>)> + Send>>;

fn scan_concurrency(live: usize, batch_size: usize, max_row_bytes: usize) -> usize {
    (OVERSHOOT_BUDGET_BYTES / max_row_bytes.max(1))
        .clamp(1, MAX_SCAN_CONCURRENCY)
        .min(batch_size)
        .min(live)
}

/// Pulls every cursor to its end, a bounded number at a time. A cursor has at most one pull
/// in flight, so the rows of one range keep their order. A cursor drops when it reports EOF.
struct Pulls<S> {
    /// Cursors not yet pulled, with their range index.
    waiting: std::iter::Enumerate<std::vec::IntoIter<S>>,
    /// Cursors that returned rows and wait for their next pull. They go before new cursors.
    ready: VecDeque<(u32, S)>,
    active: FuturesUnordered<Pull<S>>,
    batch_size: usize,
    target_bytes: usize,
    max_row_bytes: usize,
}

// No `Pin<&mut S>` is ever made: cursors move into boxed pull futures by value.
impl<S> Unpin for Pulls<S> {}

impl<S: RangeScan + 'static> Pulls<S> {
    /// Start one pull. The frame's row and byte budgets are shared among the cursors in flight.
    fn launch(&mut self, range: u32, mut scan: S, had_rows: bool, slots: usize) {
        let rows = (self.batch_size / slots).max(1);
        let bytes = (self.target_bytes / slots).max(1);
        self.active.push(Box::pin(async move {
            let result = scan.next_batch_bounded(rows, bytes).await;
            (range, scan, had_rows, result)
        }));
    }
}

impl<S: RangeScan + 'static> Stream for Pulls<S> {
    type Item = Result<Item, String>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            let live = this.active.len() + this.ready.len() + this.waiting.len();
            let slots = scan_concurrency(live, this.batch_size, this.max_row_bytes);
            while this.active.len() < slots {
                if let Some((range, scan)) = this.ready.pop_front() {
                    this.launch(range, scan, true, slots);
                } else if let Some((index, scan)) = this.waiting.next() {
                    // The server validates at most MAX_RANGE_MANY_RANGES ranges, so indexes fit.
                    this.launch(index as u32, scan, false, slots);
                } else {
                    break;
                }
            }
            let Some((range, scan, had_rows, result)) = ready!(this.active.poll_next_unpin(cx))
            else {
                return Poll::Ready(None);
            };
            let batch = match result {
                Ok(batch) => batch,
                Err(error) => return Poll::Ready(Some(Err(error))),
            };
            if batch.rows.is_empty() {
                // A range that sent rows ends silently.
                if had_rows {
                    continue;
                }
                return Poll::Ready(Some(Ok(Item::Empty { range })));
            }
            let largest = batch
                .rows
                .iter()
                .map(|(key, value)| key.len() + value.len());
            this.max_row_bytes = this.max_row_bytes.max(largest.max().unwrap_or(0));
            this.ready.push_back((range, scan));
            return Poll::Ready(Some(Ok(Item::Rows {
                range,
                rows: batch.rows.into(),
            })));
        }
    }
}

/// The frame stream of one RangeMany response.
pub(crate) struct RangeManyFrames {
    items: Items,
    sequence_number: u64,
    batch_size: usize,
    target_bytes: usize,
    /// Rows a full frame could not take, or an empty range's report that did not fit.
    carry: Option<Item>,
    /// A cursor error to send after the frame that was being built when it arrived.
    error: Option<ConnectError>,
    stats: Option<Arc<dyn RangeManyStats>>,
    last_extra: QueryExtra,
    done: bool,
}

/// Frames for the cursors of one `range_scan_many` call. `batch_size` must be positive.
pub(crate) fn range_many_frames<S: RangeScan + 'static>(
    result: RangeScanManyResult<S>,
    batch_size: usize,
    target_bytes: usize,
) -> RangeManyFrames {
    RangeManyFrames {
        items: Box::pin(Pulls {
            waiting: result.scans.into_iter().enumerate(),
            ready: VecDeque::new(),
            active: FuturesUnordered::new(),
            batch_size,
            target_bytes,
            max_row_bytes: 0,
        }),
        sequence_number: result.sequence_number,
        batch_size,
        target_bytes,
        carry: None,
        error: None,
        stats: result.stats,
        last_extra: QueryExtra::default(),
        done: false,
    }
}

#[derive(Default)]
struct Frame {
    results: Vec<RangeManyResult>,
    rows: usize,
    bytes: usize,
}

impl Frame {
    /// A frame always takes its first row, so one large row still gets sent.
    const fn fits(&self, bytes: usize, batch_size: usize, target_bytes: usize) -> bool {
        self.rows == 0 || (self.rows < batch_size && self.bytes + bytes <= target_bytes)
    }

    fn push(&mut self, range: u32, entry: Option<Entry>, bytes: usize) {
        self.rows += 1;
        self.bytes += bytes;
        let result = match self.results.last_mut() {
            Some(result) if result.range == range => result,
            _ => {
                self.results.push(RangeManyResult {
                    range,
                    ..Default::default()
                });
                self.results.last_mut().expect("just pushed")
            }
        };
        result.entries.extend(entry);
    }
}

impl RangeManyFrames {
    fn frame(&mut self, results: Vec<RangeManyResult>) -> Option<RangeManyFrame> {
        let extra = self
            .stats
            .as_ref()
            .map(|stats| stats.snapshot())
            .unwrap_or_default();
        if results.is_empty() && extra == self.last_extra {
            return None;
        }
        self.last_extra.clone_from(&extra);
        Some(RangeManyFrame {
            results,
            detail: Some(query_detail(self.sequence_number, extra)).into(),
            ..Default::default()
        })
    }

    /// Move what fits of `item` into `frame`. Returns what is left.
    fn fold(&mut self, frame: &mut Frame, item: Item) -> Option<Item> {
        match item {
            Item::Empty { range } => {
                if !frame.fits(ROW_OVERHEAD_BYTES, self.batch_size, self.target_bytes) {
                    return Some(Item::Empty { range });
                }
                frame.push(range, None, ROW_OVERHEAD_BYTES);
                None
            }
            Item::Rows { range, mut rows } => {
                while let Some((key, value)) = rows.front() {
                    let bytes = key.len() + value.len() + ROW_OVERHEAD_BYTES;
                    if !frame.fits(bytes, self.batch_size, self.target_bytes) {
                        break;
                    }
                    let (key, value) = rows.pop_front().expect("front exists");
                    frame.push(
                        range,
                        Some(Entry {
                            key: key.into(),
                            value,
                            ..Default::default()
                        }),
                        bytes,
                    );
                }
                (!rows.is_empty()).then_some(Item::Rows { range, rows })
            }
        }
    }
}

impl Stream for RangeManyFrames {
    type Item = Result<RangeManyFrame, ConnectError>;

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
                        let error = ConnectError::internal(error);
                        this.done = true;
                        if frame.results.is_empty() {
                            return Poll::Ready(Some(Err(error)));
                        }
                        this.error = Some(error);
                        break;
                    }
                    Poll::Ready(None) => {
                        this.done = true;
                        break;
                    }
                    Poll::Pending if frame.results.is_empty() => return Poll::Pending,
                    Poll::Pending => break,
                },
            };
            if let Some(rest) = this.fold(&mut frame, item) {
                this.carry = Some(rest);
                break;
            }
        }
        Poll::Ready(this.frame(frame.results).map(Ok))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;
    use std::{collections::HashMap, sync::Mutex};

    /// Pending once, then ready.
    struct YieldOnce(bool);

    impl std::future::Future for YieldOnce {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if self.0 {
                return Poll::Ready(());
            }
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }

    #[derive(Debug, Default)]
    struct Stats(std::sync::Mutex<QueryExtra>);

    impl RangeManyStats for Stats {
        fn snapshot(&self) -> QueryExtra {
            self.0.lock().unwrap().clone()
        }
    }

    /// Replays scripted batches, then EOF with `eof_extra`.
    struct Script {
        stats: Arc<Stats>,
        batches: VecDeque<Result<RangeScanBatch, String>>,
        eof_extra: QueryExtra,
        /// Whether EOF waits one poll, so it arrives after the frame before it is sent.
        slow_eof: bool,
    }

    impl RangeScan for Script {
        // A test double: its pages ignore the byte target.
        async fn next_batch_bounded(
            &mut self,
            max_items: usize,
            _target_bytes: usize,
        ) -> Result<RangeScanBatch, String> {
            self.next_batch(max_items).await
        }

        async fn next_batch(&mut self, max_items: usize) -> Result<RangeScanBatch, String> {
            assert!(max_items > 0, "a pull must ask for at least one row");
            let eof = self.batches.is_empty();
            let batch = self.batches.pop_front().unwrap_or_else(|| {
                Ok(RangeScanBatch {
                    rows: Vec::new(),
                    extra: std::mem::take(&mut self.eof_extra),
                })
            })?;
            if eof && self.slow_eof {
                YieldOnce(false).await;
            }
            if !batch.extra.is_empty() {
                self.stats.0.lock().unwrap().clone_from(&batch.extra);
            }
            Ok(batch)
        }
    }

    fn row(key: &str, value_len: usize) -> (Bytes, Bytes) {
        (
            Bytes::copy_from_slice(key.as_bytes()),
            Bytes::from(vec![0u8; value_len]),
        )
    }

    fn batch(rows: Vec<(Bytes, Bytes)>) -> Result<RangeScanBatch, String> {
        Ok(RangeScanBatch {
            rows,
            extra: QueryExtra::default(),
        })
    }

    fn script(batches: Vec<Result<RangeScanBatch, String>>) -> Script {
        Script {
            stats: Arc::default(),
            batches: batches.into(),
            eof_extra: QueryExtra::default(),
            slow_eof: false,
        }
    }

    fn extra(name: &str) -> QueryExtra {
        HashMap::from([(
            name.to_string(),
            buffa_types::google::protobuf::Value::default(),
        )])
    }

    fn collect(
        mut scans: Vec<Script>,
        batch_size: usize,
        target_bytes: usize,
    ) -> Vec<Result<RangeManyFrame, ConnectError>> {
        let stats = Arc::new(Stats::default());
        for scan in &mut scans {
            scan.stats = stats.clone();
        }
        let frames = range_many_frames(
            RangeScanManyResult {
                stats: Some(stats),
                scans,
                sequence_number: 7,
            },
            batch_size,
            target_bytes,
        );
        futures::executor::block_on(frames.collect())
    }

    /// Each range's keys in arrival order.
    fn rows_by_range(frames: &[Result<RangeManyFrame, ConnectError>]) -> HashMap<u32, Vec<String>> {
        let mut out: HashMap<u32, Vec<String>> = HashMap::new();
        for frame in frames {
            for result in &frame.as_ref().expect("frame").results {
                let rows = out.entry(result.range).or_default();
                rows.extend(
                    result
                        .entries
                        .iter()
                        .map(|entry| String::from_utf8(entry.key.clone()).unwrap()),
                );
            }
        }
        out
    }

    #[test]
    fn ranges_keep_their_order_and_empty_ranges_report_once() {
        let frames = collect(
            vec![
                script(vec![
                    batch(vec![row("a1", 1), row("a2", 1)]),
                    batch(vec![row("a3", 1)]),
                ]),
                script(vec![]),
                script(vec![batch(vec![row("c1", 1)])]),
            ],
            2,
            usize::MAX,
        );
        let rows = rows_by_range(&frames);
        assert_eq!(rows[&0], ["a1", "a2", "a3"]);
        assert_eq!(rows[&2], ["c1"]);
        let empty_reports = frames
            .iter()
            .flat_map(|frame| &frame.as_ref().unwrap().results)
            .filter(|result| result.range == 1)
            .map(|result| result.entries.len())
            .collect::<Vec<_>>();
        assert_eq!(empty_reports, [0]);
        for frame in &frames {
            let frame = frame.as_ref().unwrap();
            let units: usize = frame
                .results
                .iter()
                .map(|result| result.entries.len().max(1))
                .sum();
            assert!(units <= 2, "frame holds {units} rows");
            assert_eq!(frame.detail.as_option().unwrap().sequence_number, 7);
        }
    }

    #[test]
    fn frames_split_by_bytes() {
        const MIB: usize = 1024 * 1024;
        let frames = collect(
            vec![script(vec![batch(vec![
                row("a", 7 * MIB),
                row("b", 7 * MIB),
                row("c", 7 * MIB),
                row("d", 20 * MIB),
            ])])],
            4096,
            16 * MIB,
        );
        let sizes = frames
            .iter()
            .map(|frame| {
                frame
                    .as_ref()
                    .unwrap()
                    .results
                    .iter()
                    .map(|result| result.entries.len())
                    .sum()
            })
            .collect::<Vec<usize>>();
        assert_eq!(sizes, [2, 1, 1]);
        assert_eq!(rows_by_range(&frames)[&0], ["a", "b", "c", "d"]);
    }

    fn rows_then_eof_extra(slow_eof: bool) -> Vec<Result<RangeManyFrame, ConnectError>> {
        let mut scan = script(vec![Ok(RangeScanBatch {
            rows: vec![row("a", 1)],
            extra: extra("rows"),
        })]);
        scan.eof_extra = extra("final");
        scan.slow_eof = slow_eof;
        collect(vec![scan], 10, usize::MAX)
    }

    fn extra_keys(frame: &Result<RangeManyFrame, ConnectError>) -> Vec<String> {
        let detail = frame.as_ref().unwrap().detail.as_option().unwrap();
        detail.extra.keys().cloned().collect()
    }

    #[test]
    fn eof_extra_rides_on_the_frame_built_when_it_arrives() {
        let frames = rows_then_eof_extra(false);
        assert_eq!(frames.len(), 1);
        assert_eq!(extra_keys(&frames[0]), ["final"]);
    }

    #[test]
    fn late_eof_extra_follows_in_a_detail_only_frame() {
        let frames = rows_then_eof_extra(true);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].as_ref().unwrap().results[0].entries.len(), 1);
        assert_eq!(extra_keys(&frames[0]), ["rows"]);
        assert!(frames[1].as_ref().unwrap().results.is_empty());
        assert_eq!(extra_keys(&frames[1]), ["final"]);
    }

    #[test]
    fn empty_eof_extra_adds_no_frame() {
        let frames = collect(vec![script(vec![batch(vec![row("a", 1)])])], 10, usize::MAX);
        assert_eq!(frames.len(), 1);
    }

    #[test]
    fn metadata_survives_an_empty_eof() {
        for slow_eof in [false, true] {
            let mut scan = script(vec![Ok(RangeScanBatch {
                rows: vec![row("a", 1)],
                extra: extra("rows"),
            })]);
            scan.slow_eof = slow_eof;
            let frames = collect(vec![scan], 10, usize::MAX);
            assert_eq!(frames.len(), 1);
            assert_eq!(extra_keys(&frames[0]), ["rows"]);
        }
    }

    #[test]
    fn late_cursor_summary_cannot_overwrite_shared_stats() {
        // The late cursor delivers its local EOF snapshot after the other cursor
        // has already published the final request-wide counters.
        let stats = Arc::new(Stats::default());
        let mut late = script(Vec::new());
        late.slow_eof = true;
        late.eof_extra = extra("stale");
        let mut current = script(vec![Ok(RangeScanBatch {
            rows: vec![row("a", 1)],
            extra: extra("final"),
        })]);
        current.stats = stats.clone();
        let frames = range_many_frames(
            RangeScanManyResult {
                scans: vec![late, current],
                sequence_number: 7,
                stats: Some(stats),
            },
            2,
            usize::MAX,
        );
        let frames = futures::executor::block_on(frames.collect::<Vec<_>>());
        assert_eq!(extra_keys(frames.last().unwrap()), ["final"]);
    }

    #[test]
    fn cursor_error_ends_the_stream() {
        let frames = collect(
            vec![script(vec![
                batch(vec![row("a", 1)]),
                Err("disk on fire".to_string()),
            ])],
            10,
            usize::MAX,
        );
        let error = frames.last().unwrap().as_ref().unwrap_err();
        assert_eq!(error.code, connectrpc::ErrorCode::Internal);
        assert!(frames[..frames.len() - 1].iter().all(Result::is_ok));
    }

    struct Gated {
        rows_left: usize,
        release: Arc<tokio::sync::Semaphore>,
        budgets: Arc<Mutex<Vec<(usize, usize)>>>,
    }

    impl RangeScan for Gated {
        async fn next_batch(&mut self, _: usize) -> Result<RangeScanBatch, String> {
            panic!("expected a bounded RangeMany pull")
        }

        async fn next_batch_bounded(
            &mut self,
            max_items: usize,
            target_bytes: usize,
        ) -> Result<RangeScanBatch, String> {
            self.budgets.lock().unwrap().push((max_items, target_bytes));
            self.release.acquire().await.unwrap().forget();
            if self.rows_left == 0 {
                return Ok(RangeScanBatch::default());
            }
            self.rows_left -= 1;
            batch(vec![row("k", 1)])
        }
    }

    #[test]
    fn oversized_rows_reduce_concurrency_below_four() {
        let max_row = MAX_KEY_LEN + MAX_VALUE_LEN;
        assert_eq!(scan_concurrency(100, 4096, max_row), 4);
        assert_eq!(scan_concurrency(100, 4096, 2 * max_row), 2);
        assert_eq!(scan_concurrency(100, 4096, 10 * max_row), 1);
        assert_eq!(scan_concurrency(100, 1, 0), 1);
    }

    #[test]
    fn empty_and_small_pages_keep_four_pulls_in_flight() {
        for rows_left in [0, 1] {
            let release = Arc::new(tokio::sync::Semaphore::new(0));
            let budgets = Arc::new(Mutex::new(Vec::new()));
            let scans = (0..100)
                .map(|_| Gated {
                    rows_left,
                    release: release.clone(),
                    budgets: budgets.clone(),
                })
                .collect();
            let mut frames = range_many_frames(
                RangeScanManyResult {
                    scans,
                    stats: None,
                    sequence_number: 1,
                },
                4096,
                16 << 20,
            );
            assert!(frames.next().now_or_never().is_none());
            assert_eq!(*budgets.lock().unwrap(), [(1024, 4 << 20); 4]);
            release.add_permits(1);
            let frame = frames
                .next()
                .now_or_never()
                .expect("first page should be ready")
                .unwrap()
                .unwrap();
            assert_eq!(frame.results[0].entries.len(), rows_left);
            assert!(frames.next().now_or_never().is_none());
            // One completed pull admits exactly one replacement.
            assert_eq!(*budgets.lock().unwrap(), [(1024, 4 << 20); 5]);
        }
    }

    #[test]
    fn last_live_cursor_gets_the_full_page_budget() {
        let release = Arc::new(tokio::sync::Semaphore::new(100));
        let tail_budgets = Arc::new(Mutex::new(Vec::new()));
        let scans = (0..64)
            .map(|index| Gated {
                rows_left: if index == 63 { 3 } else { 0 },
                release: release.clone(),
                budgets: if index == 63 {
                    tail_budgets.clone()
                } else {
                    Arc::default()
                },
            })
            .collect();
        let frames = range_many_frames(
            RangeScanManyResult {
                scans,
                stats: None,
                sequence_number: 1,
            },
            4096,
            16 << 20,
        );
        let frames = futures::executor::block_on(frames.collect::<Vec<_>>());
        assert!(frames.iter().all(Result::is_ok));
        let budgets = tail_budgets.lock().unwrap();
        assert_eq!(budgets.len(), 4);
        assert_eq!(budgets[1..], [(4096, 16 << 20); 3]);
    }
}
