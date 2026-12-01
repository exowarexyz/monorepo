//! Response frames for `store.query.v1.RangeMany`.
//!
//! The cursors of one [`Query::range_scan_many`](crate::Query::range_scan_many) call are pulled
//! a bounded number at a time, and whatever rows are ready go into the next frame, tagged by
//! range. A frame ends at `batch_size` rows or at a byte target. Every frame carries the fixed
//! sequence number and a snapshot of the request-wide statistics.

use crate::{connect::query_detail, QueryExtra, RangeManyStats, RangeScan, RangeScanManyResult};
use bytes::Bytes;
use connectrpc::ConnectError;
use exoware_sdk::{
    common::Entry,
    query::{RangeManyFrame, RangeManyResult},
};
use futures::{stream, Stream, StreamExt};
use std::{
    collections::VecDeque,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

/// Each pull may overshoot its byte target by one maximum-size value (32 MiB).
/// Four slots allow up to 128 MiB of value overshoot across the request.
const RANGE_MANY_SCAN_CONCURRENCY: usize = 4;

/// Bytes counted per row beyond its key and value, for tags and length prefixes. An empty
/// range's report counts this much.
const ROW_OVERHEAD_BYTES: usize = 16;

/// One step of one range's cursor.
enum Item {
    Rows {
        range: u32,
        rows: VecDeque<(Bytes, Bytes)>,
    },
    End {
        range: u32,
        had_rows: bool,
    },
}

type Items = Pin<Box<dyn Stream<Item = Result<Item, String>> + Send>>;

/// Pull one cursor to its end. The cursor drops when it reports EOF.
fn scan_items<S: RangeScan + 'static>(
    range: u32,
    scan: S,
    pull_rows: usize,
    pull_bytes: usize,
) -> Items {
    Box::pin(stream::unfold(
        Some((scan, false)),
        move |state| async move {
            let (mut scan, had_rows) = state?;
            match scan.next_batch_bounded(pull_rows, pull_bytes).await {
                Err(error) => Some((Err(error), None)),
                Ok(batch) if batch.rows.is_empty() => {
                    Some((Ok(Item::End { range, had_rows }), None))
                }
                Ok(batch) => Some((
                    Ok(Item::Rows {
                        range,
                        rows: batch.rows.into(),
                    }),
                    Some((scan, true)),
                )),
            }
        },
    ))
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
    let concurrency = result
        .scans
        .len()
        .min(batch_size)
        .clamp(1, RANGE_MANY_SCAN_CONCURRENCY);
    // Share a frame's read budget across active cursors. Each may take its first row.
    let pull_rows = (batch_size / concurrency).max(1);
    let pull_bytes = (target_bytes / concurrency).max(1);
    // The server validates at most MAX_RANGE_MANY_RANGES ranges, so indexes fit in a u32.
    let scans = result
        .scans
        .into_iter()
        .enumerate()
        .map(move |(index, scan)| scan_items(index as u32, scan, pull_rows, pull_bytes));
    RangeManyFrames {
        items: Box::pin(stream::iter(scans).flatten_unordered(concurrency)),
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
            Item::End { range, had_rows } => {
                if !had_rows {
                    if !frame.fits(ROW_OVERHEAD_BYTES, self.batch_size, self.target_bytes) {
                        return Some(Item::End { range, had_rows });
                    }
                    frame.push(range, None, ROW_OVERHEAD_BYTES);
                }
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
    use crate::RangeScanBatch;
    use std::{
        collections::HashMap,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
    };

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

    /// Blocks every pull until released, counting pulls in flight.
    struct Gated {
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        release: Arc<tokio::sync::Semaphore>,
        done: bool,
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
            assert_eq!(max_items, 4096 / RANGE_MANY_SCAN_CONCURRENCY);
            assert_eq!(target_bytes, (16 << 20) / RANGE_MANY_SCAN_CONCURRENCY);
            if self.done {
                return Ok(RangeScanBatch::default());
            }
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(now, Ordering::SeqCst);
            self.release.acquire().await.unwrap().forget();
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            self.done = true;
            Ok(RangeScanBatch::default())
        }
    }

    #[tokio::test]
    async fn pulls_a_bounded_number_of_cursors_at_once() {
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let ranges = RANGE_MANY_SCAN_CONCURRENCY * 2 + 1;
        let scans = (0..ranges)
            .map(|_| Gated {
                in_flight: in_flight.clone(),
                max_in_flight: max_in_flight.clone(),
                release: release.clone(),
                done: false,
            })
            .collect();
        let frames = range_many_frames(
            RangeScanManyResult {
                stats: None,
                scans,
                sequence_number: 1,
            },
            4096,
            16 << 20,
        );
        let collect = tokio::spawn(frames.collect::<Vec<_>>());
        while in_flight.load(Ordering::SeqCst) < RANGE_MANY_SCAN_CONCURRENCY {
            tokio::task::yield_now().await;
        }
        release.add_permits(ranges);
        let frames = collect.await.unwrap();
        assert_eq!(
            max_in_flight.load(Ordering::SeqCst),
            RANGE_MANY_SCAN_CONCURRENCY
        );
        let reported = frames
            .iter()
            .flat_map(|frame| &frame.as_ref().unwrap().results)
            .count();
        assert_eq!(reported, ranges);
    }
}
