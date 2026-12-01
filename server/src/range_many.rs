//! Response frames for `store.query.v1.RangeMany`.
//!
//! The cursors of one [`Query::range_scan_many`](crate::Query::range_scan_many) call are pulled
//! a bounded number at a time, and whatever rows are ready go into the next frame, tagged by
//! range. A frame ends at `batch_size` rows or at a byte target. Every frame carries the fixed
//! sequence number and the `extra` of the last batch read before it.

use crate::{connect::query_detail, QueryExtra, RangeScan, RangeScanManyResult};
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
    task::{Context, Poll},
};

/// Most cursors pulled at once. Each can hold one backend batch in memory.
pub(crate) const RANGE_MANY_SCAN_CONCURRENCY: usize = 64;

/// Bytes counted per row beyond its key and value, for tags and length prefixes. An empty
/// range's report counts this much.
const ROW_OVERHEAD_BYTES: usize = 16;

/// One step of one range's cursor.
enum Item {
    Rows {
        range: u32,
        rows: VecDeque<(Bytes, Bytes)>,
        extra: QueryExtra,
    },
    End {
        range: u32,
        extra: QueryExtra,
        had_rows: bool,
    },
}

type Items = Pin<Box<dyn Stream<Item = Result<Item, String>> + Send>>;

/// Pull one cursor to its end. The cursor drops when it reports EOF.
fn scan_items<S: RangeScan + 'static>(range: u32, scan: S, batch_size: usize) -> Items {
    Box::pin(stream::unfold(
        Some((scan, false)),
        move |state| async move {
            let (mut scan, had_rows) = state?;
            match scan.next_batch(batch_size).await {
                Err(error) => Some((Err(error), None)),
                Ok(batch) if batch.rows.is_empty() => Some((
                    Ok(Item::End {
                        range,
                        extra: batch.extra,
                        had_rows,
                    }),
                    None,
                )),
                Ok(batch) => Some((
                    Ok(Item::Rows {
                        range,
                        rows: batch.rows.into(),
                        extra: batch.extra,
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
    /// `extra` of the last batch read.
    extra: QueryExtra,
    /// Whether a frame has carried `extra` since it last changed.
    extra_sent: bool,
    done: bool,
}

/// Frames for the cursors of one `range_scan_many` call. `batch_size` must be positive.
pub(crate) fn range_many_frames<S: RangeScan + 'static>(
    result: RangeScanManyResult<S>,
    batch_size: usize,
    target_bytes: usize,
) -> RangeManyFrames {
    // The server validates at most MAX_RANGE_MANY_RANGES ranges, so indexes fit in a u32.
    let scans = result
        .scans
        .into_iter()
        .enumerate()
        .map(move |(index, scan)| scan_items(index as u32, scan, batch_size));
    RangeManyFrames {
        items: Box::pin(stream::iter(scans).flatten_unordered(RANGE_MANY_SCAN_CONCURRENCY)),
        sequence_number: result.sequence_number,
        batch_size,
        target_bytes,
        carry: None,
        error: None,
        extra: QueryExtra::default(),
        extra_sent: false,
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
    fn frame(&mut self, results: Vec<RangeManyResult>) -> RangeManyFrame {
        self.extra_sent = true;
        RangeManyFrame {
            results,
            detail: Some(query_detail(self.sequence_number, self.extra.clone())).into(),
            ..Default::default()
        }
    }

    /// Move what fits of `item` into `frame`. Returns what is left.
    fn fold(&mut self, frame: &mut Frame, item: Item) -> Option<Item> {
        match item {
            Item::End {
                range,
                extra,
                had_rows,
            } => {
                if !had_rows {
                    if !frame.fits(ROW_OVERHEAD_BYTES, self.batch_size, self.target_bytes) {
                        return Some(Item::End {
                            range,
                            extra,
                            had_rows,
                        });
                    }
                    frame.push(range, None, ROW_OVERHEAD_BYTES);
                }
                self.extra = extra;
                self.extra_sent = false;
                None
            }
            Item::Rows {
                range,
                mut rows,
                extra,
            } => {
                let mut moved = false;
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
                    moved = true;
                }
                if moved {
                    self.extra.clone_from(&extra);
                    self.extra_sent = false;
                }
                (!rows.is_empty()).then_some(Item::Rows { range, rows, extra })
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
                        if !frame.results.is_empty() {
                            break;
                        }
                        // Batches read after the last frame may carry final metadata.
                        if !this.extra_sent && !this.extra.is_empty() {
                            return Poll::Ready(Some(Ok(this.frame(Vec::new()))));
                        }
                        return Poll::Ready(None);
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
        Poll::Ready(Some(Ok(this.frame(frame.results))))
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

    /// Replays scripted batches, then EOF with `eof_extra`.
    struct Script {
        batches: VecDeque<Result<RangeScanBatch, String>>,
        eof_extra: QueryExtra,
        /// Whether EOF waits one poll, so it arrives after the frame before it is sent.
        slow_eof: bool,
    }

    impl RangeScan for Script {
        async fn next_batch(&mut self, max_items: usize) -> Result<RangeScanBatch, String> {
            assert!(max_items > 0, "a pull must ask for at least one row");
            if self.batches.is_empty() && self.slow_eof {
                YieldOnce(false).await;
            }
            self.batches.pop_front().unwrap_or_else(|| {
                Ok(RangeScanBatch {
                    rows: Vec::new(),
                    extra: std::mem::take(&mut self.eof_extra),
                })
            })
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
        async fn next_batch(&mut self, _max_items: usize) -> Result<RangeScanBatch, String> {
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
                scans,
                sequence_number: 1,
            },
            usize::MAX,
            usize::MAX,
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
