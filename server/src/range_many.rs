//! Response frames for `store.query.v1.RangeMany`.
//!
//! The cursors of one [`Query::range_scan_many`](crate::Query::range_scan_many) call are pulled
//! a bounded number at a time, and their rows fill frames, tagged by range. A frame is sent when
//! it reaches `batch_size` rows or a byte target, or when the last cursor ends. Every frame
//! carries the fixed sequence number.

use crate::{connect::query_detail, RangeScan, RangeScanBatch, RangeScanManyResult};
use bytes::Bytes;
use connectrpc::ConnectError;
use exoware_sdk::{
    common::Entry,
    query::{RangeManyFrame, RangeManyResult},
};
use futures::{ready, stream::FuturesUnordered, Stream, StreamExt};
use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

/// Most cursor pulls in flight at once. A pull can return one row of up to `MAX_VALUE_LEN`
/// whatever its byte budget, so this bounds the rows a response holds in memory.
const MAX_SCAN_CONCURRENCY: usize = 4;

/// Bytes counted per row beyond its key and value, for tags and length prefixes. An empty
/// range's report counts this much.
const ROW_OVERHEAD_BYTES: usize = 16;

/// What one cursor pull adds to the response.
enum Item {
    /// Rows of one range, in that range's order.
    Rows {
        range: u32,
        rows: VecDeque<(Bytes, Bytes)>,
    },
    /// The range ended without rows, so it reports once with no entries.
    Empty { range: u32 },
}

/// A finished page pull.
struct Pulled<S> {
    /// Index of the cursor's range.
    range: u32,
    /// The cursor, handed back for its next pull.
    scan: S,
    /// Whether an earlier pull of this cursor returned rows.
    had_rows: bool,
    /// The page, or the cursor's error.
    result: Result<RangeScanBatch, String>,
}

/// One page pull in flight.
type Pull<S> = Pin<Box<dyn Future<Output = Pulled<S>> + Send>>;

/// Pulls every cursor to its end, a bounded number at a time. A cursor has at most one pull
/// in flight, so the rows of one range keep their order. A cursor drops when it reports EOF.
struct Pulls<S> {
    /// Cursors not yet pulled, with their range index.
    waiting: std::iter::Enumerate<std::vec::IntoIter<S>>,
    /// The pulls in flight.
    active: FuturesUnordered<Pull<S>>,
    /// The frame's row budget, shared among the pulls in flight.
    batch_size: usize,
    /// The frame's byte budget, shared among the pulls in flight.
    target_bytes: usize,
}

impl<S: RangeScan + 'static> Pulls<S> {
    /// Start one pull. The frame's row and byte budgets are shared among the cursors in flight,
    /// and a pull always asks for at least one row.
    fn launch(&mut self, range: u32, mut scan: S, had_rows: bool, slots: usize) {
        let rows = (self.batch_size / slots).max(1);
        let bytes = self.target_bytes / slots;
        self.active.push(Box::pin(async move {
            let result = scan.next_batch_bounded(rows, bytes).await;
            Pulled {
                range,
                scan,
                had_rows,
                result,
            }
        }));
    }

    /// Keep up to [`MAX_SCAN_CONCURRENCY`] pulls in flight and return the next one's item,
    /// or `None` once every cursor has ended.
    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Item, String>>> {
        loop {
            let live = self.active.len() + self.waiting.len();
            let slots = MAX_SCAN_CONCURRENCY.min(live);
            while self.active.len() < slots {
                let Some((index, scan)) = self.waiting.next() else {
                    break;
                };
                // The server validates at most MAX_RANGE_MANY_RANGES ranges, so indexes fit.
                self.launch(index as u32, scan, false, slots);
            }
            let Some(Pulled {
                range,
                scan,
                had_rows,
                result,
            }) = ready!(self.active.poll_next_unpin(cx))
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
            // The cursor takes back the slot its pull just freed, ahead of waiting cursors.
            self.launch(range, scan, true, slots);
            return Poll::Ready(Some(Ok(Item::Rows {
                range,
                rows: batch.rows.into(),
            })));
        }
    }
}

/// The frame stream of one RangeMany response.
pub(crate) struct RangeManyFrames<S> {
    /// Source of the rows and empty-range reports that fill frames.
    pulls: Pulls<S>,
    /// The sequence number every frame carries.
    sequence_number: u64,
    /// Rows a full frame could not take, or an empty range's report that did not fit.
    carry: Option<Item>,
    /// The frame being built, kept while every pull is pending so frames fill up.
    frame: Frame,
    /// Whether the last frame or an error has been sent.
    done: bool,
}

// No `Pin<&mut S>` is ever made: cursors move into boxed pull futures by value.
impl<S> Unpin for RangeManyFrames<S> {}

/// Frames for the cursors of one `range_scan_many` call. `batch_size` must be positive.
pub(crate) fn range_many_frames<S: RangeScan + 'static>(
    result: RangeScanManyResult<S>,
    batch_size: usize,
    target_bytes: usize,
) -> RangeManyFrames<S> {
    RangeManyFrames {
        pulls: Pulls {
            waiting: result.scans.into_iter().enumerate(),
            active: FuturesUnordered::new(),
            batch_size,
            target_bytes,
        },
        sequence_number: result.sequence_number,
        carry: None,
        frame: Frame {
            batch_size,
            target_bytes,
            ..Default::default()
        },
        done: false,
    }
}

/// A frame being filled, with its limits.
#[derive(Default)]
struct Frame {
    /// The frame's contents so far.
    results: Vec<RangeManyResult>,
    /// Rows and empty-range reports in `results`.
    rows: usize,
    /// Counted bytes of `results`.
    bytes: usize,
    /// Most rows the frame holds.
    batch_size: usize,
    /// Bytes the frame aims to stay under.
    target_bytes: usize,
}

impl Frame {
    /// A frame always takes its first row, so one large row still gets sent.
    const fn fits(&self, bytes: usize) -> bool {
        self.rows == 0 || (self.rows < self.batch_size && self.bytes + bytes <= self.target_bytes)
    }

    const fn is_full(&self) -> bool {
        self.rows >= self.batch_size || self.bytes >= self.target_bytes
    }

    /// Add a row of `range`, or its empty report when `entry` is `None`. Consecutive rows of
    /// one range share a result.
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

    /// Move what fits of `item` into the frame. Returns what is left.
    fn fold(&mut self, item: Item) -> Option<Item> {
        match item {
            Item::Empty { range } => {
                if !self.fits(ROW_OVERHEAD_BYTES) {
                    return Some(Item::Empty { range });
                }
                self.push(range, None, ROW_OVERHEAD_BYTES);
                None
            }
            Item::Rows { range, mut rows } => {
                while let Some((key, value)) = rows.front() {
                    let bytes = key.len() + value.len() + ROW_OVERHEAD_BYTES;
                    if !self.fits(bytes) {
                        break;
                    }
                    let (key, value) = rows.pop_front().expect("front exists");
                    self.push(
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

    fn take(&mut self) -> Vec<RangeManyResult> {
        self.rows = 0;
        self.bytes = 0;
        std::mem::take(&mut self.results)
    }
}

impl<S: RangeScan + 'static> Stream for RangeManyFrames<S> {
    type Item = Result<RangeManyFrame, ConnectError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        loop {
            let item = match this.carry.take() {
                Some(item) => item,
                None => match ready!(this.pulls.poll_next(cx)) {
                    Some(Ok(item)) => item,
                    // The frame being built is dropped: a client discards it anyway.
                    Some(Err(error)) => {
                        this.done = true;
                        return Poll::Ready(Some(Err(ConnectError::internal(error))));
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
            // A full frame goes out now, not when the next pull returns.
            if this.frame.is_full() {
                break;
            }
        }
        let results = this.frame.take();
        if results.is_empty() {
            return Poll::Ready(None);
        }
        Poll::Ready(Some(Ok(RangeManyFrame {
            results,
            detail: Some(query_detail(this.sequence_number, Default::default())).into(),
            ..Default::default()
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
    };

    /// A future that is pending once, then ready. The flag is whether it has yielded.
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

    /// Replays scripted batches, then EOF.
    struct Script {
        /// The results of the next pulls, in order.
        batches: VecDeque<Result<RangeScanBatch, String>>,
        /// Whether EOF waits one poll, so it arrives while the frame is still open.
        slow_eof: bool,
    }

    impl RangeScan for Script {
        async fn next_batch_bounded(
            &mut self,
            max_items: usize,
            _target_bytes: usize,
        ) -> Result<RangeScanBatch, String> {
            assert!(max_items > 0, "a pull must ask for at least one row");
            let eof = self.batches.is_empty();
            if eof && self.slow_eof {
                YieldOnce(false).await;
            }
            self.batches
                .pop_front()
                .unwrap_or_else(|| Ok(RangeScanBatch::default()))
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
            ..Default::default()
        })
    }

    fn script(batches: Vec<Result<RangeScanBatch, String>>) -> Script {
        Script {
            batches: batches.into(),
            slow_eof: false,
        }
    }

    /// Every frame of a RangeMany response over `scans`.
    fn collect(
        scans: Vec<Script>,
        batch_size: usize,
        target_bytes: usize,
    ) -> Vec<Result<RangeManyFrame, ConnectError>> {
        let frames = range_many_frames(
            RangeScanManyResult {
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

    #[test]
    fn frames_wait_to_fill_while_pulls_are_pending() {
        let scans = (0..10)
            .map(|index| {
                let mut scan = script(vec![batch(vec![row(&format!("k{index}"), 1)])]);
                scan.slow_eof = true;
                scan
            })
            .collect();
        let frames = collect(scans, 4096, usize::MAX);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].as_ref().unwrap().results.len(), 10);
    }

    #[test]
    fn an_empty_report_that_does_not_fit_goes_in_the_next_frame() {
        let mut empty = script(vec![]);
        empty.slow_eof = true;
        // Row "a" counts 97 bytes, so the empty range's 16-byte report would pass the target.
        let frames = collect(
            vec![script(vec![batch(vec![row("a", 80)])]), empty],
            10,
            100,
        );
        let results = frames
            .iter()
            .flat_map(|frame| &frame.as_ref().unwrap().results)
            .map(|result| (result.range, result.entries.len()))
            .collect::<Vec<_>>();
        assert_eq!(frames.len(), 2);
        assert_eq!(results, [(0, 1), (1, 0)]);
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
        // The open frame holding "a" is dropped, so the error is all that is sent.
        assert_eq!(frames.len(), 1);
        let error = frames[0].as_ref().unwrap_err();
        assert_eq!(error.code, connectrpc::ErrorCode::Internal);
    }

    /// A cursor whose every pull waits for a permit, then returns one row or EOF.
    struct Gated {
        /// Rows the cursor still has.
        rows_left: usize,
        /// Each permit lets one pull finish.
        release: Arc<tokio::sync::Semaphore>,
        /// The row and byte budget of every pull started.
        budgets: Arc<Mutex<Vec<(usize, usize)>>>,
    }

    impl RangeScan for Gated {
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
                    sequence_number: 1,
                },
                4096,
                16 << 20,
            );
            assert!(frames.next().now_or_never().is_none());
            assert_eq!(*budgets.lock().unwrap(), [(1024, 4 << 20); 4]);
            release.add_permits(1);
            // The frame waits to fill, and one completed pull admits exactly one replacement.
            assert!(frames.next().now_or_never().is_none());
            assert_eq!(*budgets.lock().unwrap(), [(1024, 4 << 20); 5]);
        }
    }

    #[test]
    fn full_frame_is_sent_before_the_next_pull_returns() {
        let scans = vec![Gated {
            rows_left: 2,
            release: Arc::new(tokio::sync::Semaphore::new(1)),
            budgets: Arc::default(),
        }];
        let mut frames = range_many_frames(
            RangeScanManyResult {
                scans,
                sequence_number: 1,
            },
            1,
            16 << 20,
        );
        // The one permit lets the first pull return a row, which fills the frame. The second
        // pull blocks.
        let frame = frames.next().now_or_never().expect("frame is sent at once");
        assert_eq!(frame.unwrap().unwrap().results.len(), 1);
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
