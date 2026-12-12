//! Response frames for `store.query.v1.RangeMany`.
//!
//! The server pulls a bounded number of the cursors of one
//! [`Query::range_many`](crate::Query::range_many) call at a time and fills frames with
//! their rows. Each result names its range. A frame is sent when it reaches `batch_size` rows or
//! a byte target, or when the last cursor ends. Every frame carries the fixed sequence number.

use crate::{
    frame::FrameBudget, query::pull, AtSequence, Batch, BatchCursor, BatchRequest, RangeRow,
};
use bytes::Bytes;
use connectrpc::ConnectError;
use exoware_sdk::{
    common::Entry,
    query::{Detail, RangeManyFrame, RangeManyResult},
};
use futures::{
    future::BoxFuture,
    stream::{self, FuturesUnordered},
    FutureExt, Stream, StreamExt,
};
use std::{collections::VecDeque, num::NonZeroUsize};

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

/// A finished pull.
struct Pulled<S: BatchCursor> {
    /// Index of the cursor's range.
    range: u32,
    /// Whether an earlier pull of this cursor returned rows.
    had_rows: bool,
    /// Rows and the continuation, if any.
    result: Result<Batch<S>, String>,
}

/// Pulls every cursor to its end, `concurrency` at a time. A cursor has at most one pull in flight, so
/// the rows of one range keep their order. A cursor is dropped when it reports EOF.
struct Pulls<S: BatchCursor> {
    /// Cursors not yet pulled, with their range index.
    waiting: std::iter::Enumerate<std::vec::IntoIter<S>>,
    /// Pulls in flight, at most `concurrency`.
    active: FuturesUnordered<BoxFuture<'static, Pulled<S>>>,
    /// Most pulls in flight at once. A pull can return one row of up to `MAX_VALUE_LEN`
    /// whatever its byte target, so this bounds the rows a response holds in memory.
    concurrency: NonZeroUsize,
    /// The frame's row limit.
    batch_size: NonZeroUsize,
    /// The frame's byte target.
    target_bytes: usize,
}

impl<S: BatchCursor<Item = RangeRow>> Pulls<S> {
    /// Start one pull. The pulls in flight share the frame's row limit and byte target, and a
    /// pull always asks for at least one row.
    fn launch(&mut self, range: u32, cursor: S, had_rows: bool, slots: usize) {
        let rows = NonZeroUsize::new(self.batch_size.get() / slots).unwrap_or(NonZeroUsize::MIN);
        let mut request = BatchRequest::new(rows).with_target_bytes(self.target_bytes / slots);
        if slots > 1 {
            request = request.with_shared_polling();
        }
        self.active.push(
            async move {
                let result = pull(cursor, request).await;
                Pulled {
                    range,
                    had_rows,
                    result,
                }
            }
            .boxed(),
        );
    }

    /// Keep the pulls in flight topped up and return the next one's item, or `None` once every
    /// cursor has ended.
    async fn next(&mut self) -> Result<Option<Item>, String> {
        loop {
            let live = self.active.len() + self.waiting.len();
            let slots = self.concurrency.get().min(live);
            while self.active.len() < slots {
                let Some((index, scan)) = self.waiting.next() else {
                    break;
                };
                // The server accepts at most MAX_RANGE_MANY_RANGES ranges, so indexes fit.
                self.launch(index as u32, scan, false, slots);
            }
            let Some(Pulled {
                range,
                had_rows,
                result,
            }) = self.active.next().await
            else {
                return Ok(None);
            };
            let batch = result?;
            if batch.items.is_empty() {
                // A range that sent rows ends silently.
                if had_rows {
                    continue;
                }
                return Ok(Some(Item::Empty { range }));
            }
            // The cursor takes back the slot its pull just freed, ahead of waiting cursors.
            if let Some(next) = batch.next {
                self.launch(range, next, true, slots);
            }
            return Ok(Some(Item::Rows {
                range,
                rows: batch.items.into(),
            }));
        }
    }
}

/// Frames for the cursors of one `range_many` call, with at most `concurrency` pulls in
/// flight.
pub(crate) fn range_many_frames<S: BatchCursor<Item = RangeRow>>(
    result: AtSequence<Vec<S>>,
    batch_size: NonZeroUsize,
    target_bytes: usize,
    concurrency: NonZeroUsize,
) -> impl Stream<Item = Result<RangeManyFrame, ConnectError>> + Send {
    let sequence_number = result.sequence_number;
    let pulls = Pulls {
        waiting: result.value.into_iter().enumerate(),
        active: FuturesUnordered::new(),
        concurrency,
        batch_size,
        target_bytes,
    };
    let frame = Frame {
        results: Vec::new(),
        budget: FrameBudget::new(batch_size.get(), target_bytes),
    };
    // The state holds the frame being built, so it keeps filling while every pull is pending.
    // `carry` is what a full frame could not take.
    stream::unfold(
        Some((pulls, frame, None::<Item>)),
        move |state| async move {
            let (mut pulls, mut frame, mut carry) = state?;
            let mut ended = false;
            loop {
                let item = match carry.take() {
                    Some(item) => item,
                    None => match pulls.next().await {
                        Ok(Some(item)) => item,
                        Ok(None) => {
                            ended = true;
                            break;
                        }
                        // The response has failed, so the frame being built is dropped.
                        Err(error) => return Some((Err(ConnectError::internal(error)), None)),
                    },
                };
                carry = frame.fill_from(item);
                // A full frame goes out now, not when the next pull returns.
                if carry.is_some() || frame.budget.is_full() {
                    break;
                }
            }
            let results = frame.take();
            if results.is_empty() {
                return None;
            }
            let frame_out = RangeManyFrame {
                results,
                detail: Some(Detail {
                    sequence_number,
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            };
            Some((Ok(frame_out), (!ended).then_some((pulls, frame, carry))))
        },
    )
}

/// A frame being filled.
struct Frame {
    /// Results so far, one for each run of rows from the same range.
    results: Vec<RangeManyResult>,
    /// How full the frame is. A row and an empty-range report each count as one item.
    budget: FrameBudget,
}

impl Frame {
    /// Add a row of `range`, or its empty report when `entry` is `None`. Consecutive rows of
    /// one range share a result.
    fn push(&mut self, range: u32, entry: Option<Entry>, bytes: usize) {
        self.budget.add(bytes);
        let result = match self.results.last_mut() {
            Some(result) if result.range_index == range => result,
            _ => {
                self.results.push(RangeManyResult {
                    range_index: range,
                    ..Default::default()
                });
                self.results.last_mut().expect("just pushed")
            }
        };
        result.entries.extend(entry);
    }

    /// Move what fits of `item` into the frame. Returns what is left.
    fn fill_from(&mut self, item: Item) -> Option<Item> {
        match item {
            Item::Empty { range } => {
                if !self.budget.fits(ROW_OVERHEAD_BYTES) {
                    return Some(Item::Empty { range });
                }
                self.push(range, None, ROW_OVERHEAD_BYTES);
                None
            }
            Item::Rows { range, mut rows } => {
                while let Some((key, value)) = rows.front() {
                    let bytes = key.len() + value.len() + ROW_OVERHEAD_BYTES;
                    if !self.budget.fits(bytes) {
                        break;
                    }
                    let (key, value) = rows.pop_front().expect("front exists");
                    self.push(
                        range,
                        Some(Entry {
                            key,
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

    /// Empty the frame and return its results.
    fn take(&mut self) -> Vec<RangeManyResult> {
        self.budget.reset();
        std::mem::take(&mut self.results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::stream::BoxStream;
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
        time::Duration,
    };

    /// Pulls in flight in the tests that do not set their own.
    const PULLS: NonZeroUsize = NonZeroUsize::new(4).unwrap();

    /// Replays scripted batches, then EOF.
    struct Script {
        /// The results of the next pulls, in order.
        batches: VecDeque<Result<Vec<RangeRow>, String>>,
        /// Whether EOF waits one poll, so it arrives while the frame is still open.
        slow_eof: bool,
    }

    impl BatchCursor for Script {
        type Item = RangeRow;
        async fn next_batch(mut self, request: BatchRequest) -> Result<Batch<Self>, String> {
            if self.batches.is_empty() && self.slow_eof {
                tokio::task::yield_now().await;
            }
            let mut items = self.batches.pop_front().transpose()?.unwrap_or_default();
            if items.len() > request.max_items.get() {
                self.batches
                    .push_front(Ok(items.split_off(request.max_items.get())));
            }
            let next =
                (!self.batches.is_empty() || self.slow_eof && !items.is_empty()).then_some(self);
            Ok(Batch {
                items,
                extra: Default::default(),
                next,
            })
        }
    }

    fn row(key: &str, value_len: usize) -> (Bytes, Bytes) {
        (
            Bytes::copy_from_slice(key.as_bytes()),
            Bytes::from(vec![0u8; value_len]),
        )
    }

    fn batch(rows: Vec<RangeRow>) -> Result<Vec<RangeRow>, String> {
        Ok(rows)
    }

    fn script(batches: Vec<Result<Vec<RangeRow>, String>>) -> Script {
        Script {
            batches: batches.into(),
            slow_eof: false,
        }
    }

    /// The frame stream of a RangeMany response over `scans`, at sequence number 7, with
    /// [`PULLS`] pulls in flight.
    fn frame_stream<S: BatchCursor<Item = RangeRow>>(
        scans: Vec<S>,
        batch_size: usize,
        target_bytes: usize,
    ) -> BoxStream<'static, Result<RangeManyFrame, ConnectError>> {
        let result = AtSequence {
            value: scans,
            sequence_number: 7,
        };
        let batch_size = NonZeroUsize::new(batch_size).expect("batch_size must be positive");
        range_many_frames(result, batch_size, target_bytes, PULLS).boxed()
    }

    /// Every frame of a RangeMany response over `scans`.
    fn collect<S: BatchCursor<Item = RangeRow>>(
        scans: Vec<S>,
        batch_size: usize,
        target_bytes: usize,
    ) -> Vec<Result<RangeManyFrame, ConnectError>> {
        futures::executor::block_on(frame_stream(scans, batch_size, target_bytes).collect())
    }

    /// Each range's keys in arrival order.
    fn rows_by_range(frames: &[Result<RangeManyFrame, ConnectError>]) -> HashMap<u32, Vec<String>> {
        let mut out: HashMap<u32, Vec<String>> = HashMap::new();
        for frame in frames {
            for result in &frame.as_ref().expect("frame").results {
                let rows = out.entry(result.range_index).or_default();
                rows.extend(
                    result
                        .entries
                        .iter()
                        .map(|entry| String::from_utf8(entry.key.to_vec()).unwrap()),
                );
            }
        }
        out
    }

    #[test]
    fn concurrent_pulls_stop_when_only_one_cursor_remains() {
        struct Probe(usize);

        impl BatchCursor for Probe {
            type Item = RangeRow;
            async fn next_batch(self, request: BatchRequest) -> Result<Batch<Self>, String> {
                let budget = (request.max_items.get(), request.target_bytes.unwrap());
                let key = if request.shares_task() {
                    assert_eq!(budget, (4, 512));
                    if self.0 > 0 {
                        tokio::task::yield_now().await;
                    }
                    "a"
                } else {
                    assert_eq!(budget, (8, 1024));
                    "b"
                };
                let items = if self.0 == 0 {
                    vec![]
                } else {
                    vec![row(key, 1)]
                };
                Ok(Batch {
                    items,
                    extra: Default::default(),
                    next: self.0.checked_sub(1).map(Self),
                })
            }
        }

        let frames = collect(vec![Probe(0), Probe(2)], 8, 1024);
        let rows = rows_by_range(&frames);
        assert!(rows[&0].is_empty());
        assert_eq!(rows[&1], ["a", "b"]);

        let frames = collect(vec![Probe(1)], 8, 1024);
        assert_eq!(rows_by_range(&frames)[&0], ["b"]);

        let result = AtSequence {
            value: vec![Probe(1), Probe(1)],
            sequence_number: 7,
        };
        let stream = range_many_frames(
            result,
            NonZeroUsize::new(8).unwrap(),
            1024,
            NonZeroUsize::MIN,
        );
        let rows = rows_by_range(&futures::executor::block_on(stream.collect::<Vec<_>>()));
        assert_eq!(rows[&0], ["b"]);
        assert_eq!(rows[&1], ["b"]);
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
            .filter(|result| result.range_index == 1)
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
            .map(|result| (result.range_index, result.entries.len()))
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
        /// The row limit and byte target of every pull started.
        budgets: Arc<Mutex<Vec<(usize, usize)>>>,
    }

    impl BatchCursor for Gated {
        type Item = RangeRow;
        async fn next_batch(mut self, request: BatchRequest) -> Result<Batch<Self>, String> {
            let max_items = request.max_items;
            let target_bytes = request.target_bytes.unwrap();
            self.budgets
                .lock()
                .unwrap()
                .push((max_items.get(), target_bytes));
            self.release.acquire().await.unwrap().forget();
            if self.rows_left == 0 {
                return Ok(Batch {
                    items: vec![],
                    extra: Default::default(),
                    next: None,
                });
            }
            self.rows_left -= 1;
            Ok(Batch {
                items: vec![row("k", 1)],
                extra: Default::default(),
                next: Some(self),
            })
        }
    }

    #[test]
    fn empty_and_small_batches_keep_every_pull_slot_busy() {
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
            let (batch_size, target_bytes) = (4096, 16 << 20);
            let mut frames = frame_stream(scans, batch_size, target_bytes);
            // Each pull gets an equal share of the frame.
            let share = (batch_size / PULLS, target_bytes / PULLS);
            assert!(frames.next().now_or_never().is_none());
            assert_eq!(*budgets.lock().unwrap(), vec![share; PULLS.get()]);
            release.add_permits(1);
            // The frame waits to fill, and one completed pull admits exactly one replacement.
            assert!(frames.next().now_or_never().is_none());
            assert_eq!(*budgets.lock().unwrap(), vec![share; PULLS.get() + 1]);
        }
    }

    #[test]
    fn full_frame_is_sent_before_the_next_pull_returns() {
        let scans = vec![Gated {
            rows_left: 2,
            release: Arc::new(tokio::sync::Semaphore::new(1)),
            budgets: Arc::default(),
        }];
        let mut frames = frame_stream(scans, 1, 16 << 20);
        // The one permit lets the first pull return a row, which fills the frame. The second
        // pull blocks.
        let frame = frames.next().now_or_never().expect("frame is sent at once");
        assert_eq!(frame.unwrap().unwrap().results.len(), 1);
    }

    #[test]
    fn last_live_cursor_gets_the_whole_frame() {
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
        let frames = collect(scans, 4096, 16 << 20);
        assert!(frames.iter().all(Result::is_ok));
        // The last cursor is pulled four times, for three rows and then EOF. Its first pull can start
        // while other cursors are live, so only the later three must get the whole frame.
        let budgets = tail_budgets.lock().unwrap();
        assert_eq!(budgets.len(), 4);
        assert_eq!(budgets[1..], [(4096, 16 << 20); 3]);
    }

    /// A cursor with one row, whose pull for it takes a millisecond. Its EOF is immediate.
    struct Slow {
        /// Whether the row is still to come.
        has_row: bool,
    }

    impl BatchCursor for Slow {
        type Item = RangeRow;
        async fn next_batch(mut self, _request: BatchRequest) -> Result<Batch<Self>, String> {
            if !std::mem::take(&mut self.has_row) {
                return Ok(Batch {
                    items: vec![],
                    extra: Default::default(),
                    next: None,
                });
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
            Ok(Batch {
                items: vec![row("k", 1)],
                extra: Default::default(),
                next: Some(self),
            })
        }
    }

    /// A thousand one-row ranges whose pulls take a millisecond each finish in
    /// `1000 / concurrency` milliseconds, rounded up.
    #[tokio::test(start_paused = true)]
    async fn one_row_ranges_take_their_pulls_concurrency_at_a_time() {
        for (concurrency, millis) in [(4, 250), (64, 16), (1000, 1)] {
            let result = AtSequence {
                value: (0..1000).map(|_| Slow { has_row: true }).collect(),
                sequence_number: 7,
            };
            let concurrency = NonZeroUsize::new(concurrency).unwrap();
            let start = tokio::time::Instant::now();
            let frames: Vec<_> = range_many_frames(
                result,
                NonZeroUsize::new(4096).unwrap(),
                16 << 20,
                concurrency,
            )
            .collect()
            .await;
            assert_eq!(start.elapsed(), Duration::from_millis(millis));
            assert_eq!(frames.len(), 1);
        }
    }
}
