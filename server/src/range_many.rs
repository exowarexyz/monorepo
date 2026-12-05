//! Response frames for `store.query.v1.RangeMany`.
//!
//! The server pulls a bounded number of the cursors of one
//! [`Query::range_scan_many`](crate::Query::range_scan_many) call at a time and fills frames with
//! their rows. Each result names its range. A frame is sent when it reaches `batch_size` rows or
//! a byte target, or when the last cursor ends. Every frame carries the fixed sequence number.
//! On a multi-thread runtime each pull of a request with several ranges runs in its own task, so
//! pulls that use CPU spread over cores as separate Range requests do.

use crate::{
    frame::FrameBudget, tasks::spawn_tasks, RangeScan, RangeScanBatch, RangeScanManyResult,
};
use bytes::Bytes;
use connectrpc::ConnectError;
use datafusion::common::runtime::SpawnedTask;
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
struct Pulled<S> {
    /// Index of the cursor's range.
    range: u32,
    /// The cursor, handed back for its next pull.
    scan: S,
    /// Whether an earlier pull of this cursor returned rows.
    had_rows: bool,
    /// The batch, or the cursor's error.
    result: Result<RangeScanBatch, String>,
}

/// Pulls every cursor to its end, `concurrency` at a time. A cursor has at most one pull in flight, so
/// the rows of one range keep their order. A cursor is dropped when it reports EOF.
struct Pulls<S> {
    /// Cursors not yet pulled, with their range index.
    waiting: std::iter::Enumerate<std::vec::IntoIter<S>>,
    /// Pulls in flight, at most `concurrency`. A pull fails if its task died.
    active: FuturesUnordered<BoxFuture<'static, Result<Pulled<S>, String>>>,
    /// Most pulls in flight at once. A pull can return one row of up to `MAX_VALUE_LEN`
    /// whatever its byte target, so this bounds the rows a response holds in memory.
    concurrency: NonZeroUsize,
    /// The frame's row limit.
    batch_size: usize,
    /// The frame's byte target.
    target_bytes: usize,
    /// Whether each pull runs in its own task. Dropping a pull's future aborts its task.
    spawn: bool,
}

impl<S: RangeScan + 'static> Pulls<S> {
    /// Start one pull. The pulls in flight share the frame's row limit and byte target, and a
    /// pull always asks for at least one row.
    fn launch(&mut self, range: u32, mut scan: S, had_rows: bool, slots: usize) {
        let rows = (self.batch_size / slots).max(1);
        let bytes = self.target_bytes / slots;
        let pull = async move {
            let result = scan.next_batch_bounded(rows, bytes).await;
            Pulled {
                range,
                scan,
                had_rows,
                result,
            }
        };
        if !self.spawn {
            self.active.push(pull.map(Ok).boxed());
            return;
        }
        let task = SpawnedTask::spawn(pull);
        self.active.push(
            async move {
                task.await.map_err(|error| {
                    if error.is_panic() {
                        format!("range {range}: pull task panicked")
                    } else {
                        format!("range {range}: pull task was cancelled")
                    }
                })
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
            let Some(pulled) = self.active.next().await else {
                return Ok(None);
            };
            let Pulled {
                range,
                scan,
                had_rows,
                result,
            } = pulled?;
            let batch = result?;
            if batch.rows.is_empty() {
                // A range that sent rows ends silently.
                if had_rows {
                    continue;
                }
                return Ok(Some(Item::Empty { range }));
            }
            // The cursor takes back the slot its pull just freed, ahead of waiting cursors.
            self.launch(range, scan, true, slots);
            return Ok(Some(Item::Rows {
                range,
                rows: batch.rows.into(),
            }));
        }
    }
}

/// Frames for the cursors of one `range_scan_many` call, with at most `concurrency` pulls in
/// flight. `batch_size` must be positive.
pub(crate) fn range_many_frames<S: RangeScan + 'static>(
    result: RangeScanManyResult<S>,
    batch_size: usize,
    target_bytes: usize,
    concurrency: NonZeroUsize,
) -> impl Stream<Item = Result<RangeManyFrame, ConnectError>> + Send {
    let sequence_number = result.sequence_number;
    // One cursor gains nothing from a task of its own.
    let spawn = result.scans.len() > 1 && spawn_tasks();
    let pulls = Pulls {
        waiting: result.scans.into_iter().enumerate(),
        active: FuturesUnordered::new(),
        concurrency,
        batch_size,
        target_bytes,
        spawn,
    };
    let frame = Frame {
        results: Vec::new(),
        budget: FrameBudget::new(batch_size, target_bytes),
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
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        },
        time::Duration,
    };

    /// Pulls in flight in the tests that do not set their own.
    const PULLS: NonZeroUsize = NonZeroUsize::new(4).unwrap();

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
                tokio::task::yield_now().await;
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

    /// The frame stream of a RangeMany response over `scans`, at sequence number 7, with
    /// [`PULLS`] pulls in flight.
    fn frame_stream<S: RangeScan + 'static>(
        scans: Vec<S>,
        batch_size: usize,
        target_bytes: usize,
    ) -> BoxStream<'static, Result<RangeManyFrame, ConnectError>> {
        let result = RangeScanManyResult {
            scans,
            sequence_number: 7,
        };
        range_many_frames(result, batch_size, target_bytes, PULLS).boxed()
    }

    /// Every frame of a RangeMany response over `scans`.
    fn collect<S: RangeScan + 'static>(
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

    impl RangeScan for Slow {
        async fn next_batch_bounded(
            &mut self,
            _max_items: usize,
            _target_bytes: usize,
        ) -> Result<RangeScanBatch, String> {
            if !std::mem::take(&mut self.has_row) {
                return Ok(RangeScanBatch::default());
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
            batch(vec![row("k", 1)])
        }
    }

    /// A multi-thread runtime, where a response with several cursors runs each pull in its
    /// own task.
    fn spawning_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap()
    }

    /// A cursor whose pulls each spin for a millisecond, note the thread they ran on, and
    /// return the next of its rows.
    struct Busy {
        /// Rows still to return, one per pull.
        rows: VecDeque<(Bytes, Bytes)>,
        /// Threads that ran a pull.
        threads: Arc<Mutex<std::collections::HashSet<std::thread::ThreadId>>>,
    }

    impl RangeScan for Busy {
        async fn next_batch_bounded(
            &mut self,
            _max_items: usize,
            _target_bytes: usize,
        ) -> Result<RangeScanBatch, String> {
            let start = std::time::Instant::now();
            while start.elapsed() < Duration::from_millis(1) {
                std::hint::spin_loop();
            }
            self.threads
                .lock()
                .unwrap()
                .insert(std::thread::current().id());
            batch(self.rows.pop_front().into_iter().collect())
        }
    }

    #[test]
    fn spawned_pulls_keep_each_range_in_order_and_use_several_threads() {
        let threads = Arc::new(Mutex::new(std::collections::HashSet::new()));
        let mut scans: Vec<_> = (0..16)
            .map(|range| Busy {
                rows: (0..4)
                    .map(|row| self::row(&format!("{range}-{row}"), 1))
                    .collect(),
                threads: threads.clone(),
            })
            .collect();
        // A last range with no rows.
        scans.push(Busy {
            rows: VecDeque::new(),
            threads: threads.clone(),
        });
        // The stream is built inside the runtime, as the server builds it.
        let frames: Vec<_> = spawning_runtime()
            .block_on(async { frame_stream(scans, 4096, usize::MAX).collect().await });
        let rows = rows_by_range(&frames);
        for range in 0..16 {
            let expected: Vec<_> = (0..4).map(|row| format!("{range}-{row}")).collect();
            assert_eq!(rows[&range], expected);
        }
        let empty_reports = frames
            .iter()
            .flat_map(|frame| &frame.as_ref().unwrap().results)
            .filter(|result| result.range_index == 16)
            .map(|result| result.entries.len())
            .collect::<Vec<_>>();
        assert_eq!(empty_reports, [0]);
        assert!(threads.lock().unwrap().len() > 1, "pulls ran on one thread");
    }

    #[test]
    fn a_spawned_pull_error_fails_the_response() {
        let scans = vec![
            script(vec![batch(vec![row("a", 1)])]),
            script(vec![Err("disk on fire".to_string())]),
            script(vec![batch(vec![row("c", 1)])]),
        ];
        let frames: Vec<_> = spawning_runtime()
            .block_on(async { frame_stream(scans, 10, usize::MAX).collect().await });
        // The open frame is dropped, so the error is all that is sent.
        assert_eq!(frames.len(), 1);
        let error = frames[0].as_ref().unwrap_err();
        assert_eq!(error.code, connectrpc::ErrorCode::Internal);
        assert_eq!(error.message.as_deref(), Some("disk on fire"));
    }

    /// A cursor whose pulls never finish, or panic if `panics` is set. It counts the pulls it
    /// starts and the cursors dropped.
    struct Stuck {
        /// Whether a pull panics once it has started.
        panics: bool,
        /// Pulls started so far.
        started: Arc<AtomicUsize>,
        /// Cursors dropped so far.
        dropped: Arc<AtomicUsize>,
    }

    impl Drop for Stuck {
        fn drop(&mut self) {
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl RangeScan for Stuck {
        async fn next_batch_bounded(
            &mut self,
            _max_items: usize,
            _target_bytes: usize,
        ) -> Result<RangeScanBatch, String> {
            assert!(
                tokio::task::try_id().is_some(),
                "the pull ran on the response's task"
            );
            self.started.fetch_add(1, Ordering::SeqCst);
            if self.panics {
                panic!("cursor bug");
            }
            futures::future::pending().await
        }
    }

    /// Waits until `count` reaches `want`.
    async fn reaches(count: &AtomicUsize, want: usize) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while count.load(Ordering::SeqCst) < want {
            assert!(tokio::time::Instant::now() < deadline, "still waiting");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    #[test]
    fn dropping_the_response_aborts_spawned_pulls() {
        let started = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        spawning_runtime().block_on(async {
            assert!(spawn_tasks());
            let mut frames = frame_stream(
                (0..8)
                    .map(|_| Stuck {
                        panics: false,
                        started: started.clone(),
                        dropped: dropped.clone(),
                    })
                    .collect(),
                4096,
                usize::MAX,
            );
            // Launch the first PULLS pulls and wait until each is running. None finishes.
            assert!(frames.next().now_or_never().is_none());
            reaches(&started, PULLS.get()).await;
            drop(frames);
            // Each aborted task drops its cursor. The others were never pulled.
            reaches(&dropped, 8).await;
        });
    }

    #[test]
    fn a_panicking_spawned_pull_fails_the_response() {
        let scans = [false, true]
            .map(|panics| Stuck {
                panics,
                started: Arc::default(),
                dropped: Arc::default(),
            })
            .into();
        let frames: Vec<_> = spawning_runtime()
            .block_on(async { frame_stream(scans, 4096, usize::MAX).collect().await });
        assert_eq!(frames.len(), 1);
        let error = frames[0].as_ref().unwrap_err();
        assert_eq!(error.code, connectrpc::ErrorCode::Internal);
        assert_eq!(
            error.message.as_deref(),
            Some("range 1: pull task panicked")
        );
    }

    /// A thousand one-row ranges whose pulls take a millisecond each finish in
    /// `1000 / concurrency` milliseconds, rounded up.
    #[tokio::test(start_paused = true)]
    async fn one_row_ranges_take_their_pulls_concurrency_at_a_time() {
        for (concurrency, millis) in [(4, 250), (64, 16), (1000, 1)] {
            let result = RangeScanManyResult {
                scans: (0..1000).map(|_| Slow { has_row: true }).collect(),
                sequence_number: 7,
            };
            let concurrency = NonZeroUsize::new(concurrency).unwrap();
            let start = tokio::time::Instant::now();
            let frames: Vec<_> = range_many_frames(result, 4096, 16 << 20, concurrency)
                .collect()
                .await;
            assert_eq!(start.elapsed(), Duration::from_millis(millis));
            assert_eq!(frames.len(), 1);
        }
    }
}
