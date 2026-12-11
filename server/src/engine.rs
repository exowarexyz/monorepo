//! Storage callbacks for the store services.
//!
//! Implement the capability traits your component serves. String errors are surfaced to clients as
//! internal RPC failures (message only; keep messages safe to expose if you rely on that). `Ingest`
//! additionally lets a backend mark a write failure transient via [`IngestError`].

use crate::stream::{apply_filter, CompiledMatchers};
use buffa::Message;
use bytes::Bytes;
use connectrpc::{CodecFormat, ConnectError, Encodable};
use exoware_sdk::{
    common::kv::v1::Entry,
    limits::{PutTooLarge, MAX_RESPONSE_ELEMENT_MEMORY_BYTES, MAX_RESPONSE_MESSAGE_BYTES},
    log::stream::v1::GetResponse as StreamGetResponse,
    prune_policy::PrunePolicyDocument,
    retention::RetentionPolicy,
};
use std::{collections::HashMap, future::Future, num::NonZeroUsize};

/// Backend-defined query metadata.
///
/// Keep this lightweight: streaming query RPCs may emit detail on every frame.
pub type QueryExtra = HashMap<String, buffa_types::google::protobuf::Value>;

/// A query value, its evaluation sequence, and backend-specific metadata.
#[derive(Clone, Debug)]
pub struct QueryResult<T> {
    pub value: T,
    pub sequence_number: u64,
    pub extra: QueryExtra,
}

/// A range cursor and its evaluation sequence.
#[derive(Debug)]
pub struct RangeScanResult<S> {
    pub scan: S,
    /// Store sequence at which this scan is evaluated. It must remain fixed
    /// for the cursor's lifetime and apply to every batch, including empty batches.
    pub sequence_number: u64,
}

/// One range of [`Query::range_scan_many`], with the bounds, limit and direction
/// of [`Query::range_scan`].
#[derive(Clone, Debug)]
pub struct ScanRange {
    /// Lower bound, inclusive.
    pub start: Bytes,
    /// Upper bound, inclusive. Empty means unbounded above.
    pub end: Bytes,
    /// Most rows the cursor yields. `usize::MAX` means no limit.
    pub limit: usize,
    /// Whether rows come in ascending key order.
    pub forward: bool,
}

/// Range cursors opened at one sequence number.
#[derive(Debug)]
pub struct RangeScanManyResult<S> {
    /// One cursor per requested range, in request order.
    pub scans: Vec<S>,
    /// Store sequence at which every cursor is evaluated. It must remain fixed
    /// for the cursors' lifetime.
    pub sequence_number: u64,
}

#[derive(Clone, Debug, Default)]
pub struct RangeScanBatch {
    /// Rows read by this cursor pull.
    pub rows: Vec<(Bytes, Bytes)>,
    /// Backend-specific query metadata after reading these rows.
    pub extra: QueryExtra,
}

/// Owned pull-based range cursor for query RPCs.
///
/// Implementations own any state needed to produce batches, allowing query
/// handlers to pull rows lazily without borrowing the engine.
pub trait RangeScan: Send {
    /// Pull up to `max_items` rows whose keys and values total at most
    /// `target_bytes`, which can be `usize::MAX`. The first row is the
    /// exception. It is always returned, however large, because an empty `rows`
    /// batch always marks EOF. EOF may carry non-empty `extra` with final query
    /// metadata.
    ///
    /// `Range`, `RangeMany`, and `ReduceMany` rely on the target to bound
    /// their memory, so a backend that cannot see row sizes before reading
    /// should still return small batches. `Range` repeats a batch's `extra`
    /// on every frame split from it.
    fn next_batch_bounded(
        &mut self,
        max_items: NonZeroUsize,
        target_bytes: usize,
    ) -> impl Future<Output = Result<RangeScanBatch, String>> + Send;

    /// Pull up to `max_items` rows with no byte target. `Reduce` attaches the
    /// latest scan metadata when it emits aggregate results.
    fn next_batch(
        &mut self,
        max_items: NonZeroUsize,
    ) -> impl Future<Output = Result<RangeScanBatch, String>> + Send {
        self.next_batch_bounded(max_items, usize::MAX)
    }

    /// Pull a bounded batch while the caller drives other cursors on the same task.
    /// Taking ownership lets a backend move the pull to another worker. The
    /// default calls [`Self::next_batch_bounded`] inline.
    ///
    /// The caller may alternate between these methods on the same cursor.
    /// Both must advance it in the same order and honor the same limits and
    /// EOF rules. An error or cancellation ends the cursor. If an override
    /// starts a task, it should cancel that task when the future is dropped.
    fn next_batch_concurrent(
        mut self,
        max_items: NonZeroUsize,
        target_bytes: usize,
    ) -> impl Future<Output = Result<(Self, RangeScanBatch), String>> + Send
    where
        Self: Sized,
    {
        async move {
            let batch = self.next_batch_bounded(max_items, target_bytes).await?;
            Ok((self, batch))
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct GetManyScanBatch {
    /// Entries read by this cursor pull.
    pub entries: Vec<(Bytes, Option<Bytes>)>,
    /// Backend-specific query metadata after reading these entries.
    pub extra: QueryExtra,
}

/// A batch-get cursor and its evaluation sequence.
#[derive(Debug)]
pub struct GetManyScanResult<S> {
    pub scan: S,
    /// Store sequence at which this lookup is evaluated. It must remain fixed
    /// for the cursor's lifetime.
    pub sequence_number: u64,
}

/// Owned pull-based cursor for `store.query.v1.GetMany`.
///
/// Implementations own any state needed to produce batches, allowing query
/// handlers to pull entries lazily without borrowing the engine.
pub trait GetManyScan: Send {
    /// Pull up to `max_items` entries whose keys and values total at most
    /// `target_bytes`, which can be `usize::MAX`. The first entry is always
    /// returned, however large, because an empty `entries` batch marks EOF.
    /// EOF may carry non-empty `extra` with final query metadata.
    fn next_batch_bounded(
        &mut self,
        max_items: NonZeroUsize,
        target_bytes: usize,
    ) -> impl Future<Output = Result<GetManyScanBatch, String>> + Send;

    /// Pull up to `max_items` entries with no byte target.
    fn next_batch(
        &mut self,
        max_items: NonZeroUsize,
    ) -> impl Future<Output = Result<GetManyScanBatch, String>> + Send {
        self.next_batch_bounded(max_items, usize::MAX)
    }
}

/// Pull-based [`GetManyScan`] backed by an in-memory vector of entries.
#[derive(Clone, Debug, Default)]
pub struct VecGetManyScan {
    entries: std::vec::IntoIter<(Bytes, Option<Bytes>)>,
    extra: Option<QueryExtra>,
}

impl VecGetManyScan {
    /// Creates a cursor that yields `entries` and attaches `extra` to its batches.
    pub fn new(entries: Vec<(Bytes, Option<Bytes>)>, extra: QueryExtra) -> Self {
        Self {
            entries: entries.into_iter(),
            extra: Some(extra),
        }
    }
}

impl GetManyScan for VecGetManyScan {
    async fn next_batch_bounded(
        &mut self,
        max_items: NonZeroUsize,
        target_bytes: usize,
    ) -> Result<GetManyScanBatch, String> {
        let mut entries = Vec::new();
        let mut bytes = 0usize;
        while entries.len() < max_items.get() && (entries.is_empty() || bytes < target_bytes) {
            let Some((key, value)) = self.entries.as_slice().first() else {
                break;
            };
            let entry_bytes = key
                .len()
                .saturating_add(value.as_deref().map_or(0, <[u8]>::len));
            if !entries.is_empty() && bytes.saturating_add(entry_bytes) > target_bytes {
                break;
            }
            bytes = bytes.saturating_add(entry_bytes);
            entries.push(self.entries.next().unwrap());
        }
        let extra = if self.entries.len() == 0 {
            self.extra.take().unwrap_or_default()
        } else {
            self.extra.clone().unwrap_or_default()
        };
        Ok(GetManyScanBatch { entries, extra })
    }
}

/// Local sequence frontier visible to this process.
pub trait Sequence: Send + Sync + 'static {
    /// Highest sequence number this process can currently serve.
    fn current_sequence(&self) -> u64;
}

/// Why an ingest write was not accepted.
///
/// Backends choose the variant; the Connect layer maps it to the wire code and retry details.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IngestError {
    /// The request exceeds a backend's accepted batch size.
    #[error(transparent)]
    PutTooLarge(#[from] PutTooLarge),

    #[error("resource exhausted: {message}")]
    ResourceExhausted { message: String },

    /// The write cannot currently be accepted; clients may retry with backoff.
    #[error("unavailable: {message}")]
    Unavailable { message: String },

    /// The write failed in a way retries will not fix.
    #[error("internal: {message}")]
    Internal { message: String },
}

/// Ingest write capability.
pub trait Ingest: Send + Sync + 'static {
    /// Finalize the input before submitting publication. Accepted work must retain
    /// admission and durable notification ownership if the caller is cancelled.
    /// After `reject`, continue consuming batches through EOF and call `finish`.
    /// Structural and decompression errors take precedence over entry count, then
    /// entry decoding, entry validation, and backend rejection. `finish` returns
    /// the first error in that order.
    fn put(
        &self,
        input: &mut crate::ingest::PutInput,
    ) -> impl Future<Output = Result<u64, crate::ingest::PutError>> + Send;
}

/// Query read capability.
///
/// Each query must read a consistent Store state that reflects all writes through
/// its reported sequence number and none after it.
pub trait Query: Sequence {
    type RangeScan: RangeScan + 'static;
    type GetManyScan: GetManyScan + 'static;

    /// Fetch the value for a single key plus backend-specific query metadata.
    /// Returns `None` when the key does not exist.
    fn get(
        &self,
        key: Bytes,
    ) -> impl Future<Output = Result<QueryResult<Option<Bytes>>, String>> + Send;

    /// Cursor over keys in `[start, end]` (inclusive) when `end` is non-empty;
    /// empty `end` means unbounded above. Matches `store.query.v1.RangeRequest`
    /// / `ReduceRequest` on the wire. `limit` caps rows yielded.
    fn range_scan(
        &self,
        start: Bytes,
        end: Bytes,
        limit: usize,
        forward: bool,
    ) -> impl Future<Output = Result<RangeScanResult<Self::RangeScan>, String>> + Send;

    /// One cursor per range, all evaluated at one sequence number. Serves
    /// `store.query.v1.RangeMany` and `store.query.v1.ReduceMany`. RangeMany
    /// uses [`RangeScan::next_batch_concurrent`] when it can drive several
    /// cursors together. ReduceMany asks for forward ranges with no limit
    /// and reads each with [`RangeScan::next_batch_bounded`].
    ///
    /// The server holds every cursor but pulls only a few at once, so defer
    /// expensive per-cursor work to the first pull. ReduceMany reads each
    /// cursor it has started to its end. The server drops a cursor at EOF.
    /// If the response fails or the client leaves, it drops the rest, some
    /// never pulled. RangeMany and ReduceMany frames carry the sequence
    /// number but no `extra`.
    fn range_scan_many(
        &self,
        ranges: Vec<ScanRange>,
    ) -> impl Future<Output = Result<RangeScanManyResult<Self::RangeScan>, String>> + Send;

    /// Cursor over the requested keys, evaluated at one sequence number.
    /// Yields `(key, Option<value>)` for each input key.
    fn get_many(
        &self,
        keys: Vec<Bytes>,
    ) -> impl Future<Output = Result<GetManyScanResult<Self::GetManyScan>, String>> + Send;
}

/// Prune mutation capability.
pub trait Prune: Send + Sync + 'static {
    /// Store a validated prune policy document in place of the one stored before. A stored
    /// policy also applies to keys written after this call. `Ok` means the backend has stored
    /// the document. Pruning is best effort. Keys a policy selects can stay readable for a while,
    /// and keys can still be removed for a while after a document replaces the policy that
    /// selected them.
    fn apply_prune_policies(
        &self,
        document: PrunePolicyDocument,
    ) -> impl Future<Output = Result<(), String>> + Send;
}

/// Pre-encoded `log.stream.v1.GetResponse` stored for a retained sequence batch.
#[derive(Clone, Debug)]
pub struct LogBatch {
    sequence_number: u64,
    response_bytes: Bytes,
}

impl LogBatch {
    /// Wrap protobuf bytes already encoded as `log.stream.v1.GetResponse`.
    pub fn from_response_bytes(sequence_number: u64, response_bytes: impl Into<Bytes>) -> Self {
        Self {
            sequence_number,
            response_bytes: response_bytes.into(),
        }
    }

    /// Build a log batch from key-value pairs.
    pub fn from_kvs(sequence_number: u64, kvs: Vec<(Bytes, Bytes)>) -> Self {
        Self::from_response(StreamGetResponse {
            sequence_number,
            entries: kvs
                .into_iter()
                .map(|(key, value)| Entry {
                    key,
                    value,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        })
    }

    /// Build a log batch from an owned response.
    pub fn from_response(response: StreamGetResponse) -> Self {
        Self {
            sequence_number: response.sequence_number,
            response_bytes: Bytes::from(response.encode_to_vec()),
        }
    }

    /// Sequence number under which this batch was loaded.
    pub const fn sequence_number(&self) -> u64 {
        self.sequence_number
    }

    /// Consume the batch into its pre-encoded response bytes.
    pub fn into_response_bytes(self) -> Bytes {
        self.response_bytes
    }

    /// Decode the stored response for paths that need to inspect entries.
    pub fn decode_response(&self) -> Result<StreamGetResponse, String> {
        buffa::DecodeOptions::new()
            .with_max_message_size(MAX_RESPONSE_MESSAGE_BYTES)
            .with_element_memory_limit(MAX_RESPONSE_ELEMENT_MEMORY_BYTES)
            .decode_from_slice(&self.response_bytes)
            .map_err(|err| format!("failed to decode sequence log value: {err}"))
    }
}

impl Encodable<StreamGetResponse> for LogBatch {
    fn encode(&self, codec: CodecFormat) -> Result<Bytes, ConnectError> {
        match codec {
            CodecFormat::Proto => Ok(self.response_bytes.clone()),
            _ => {
                let response = self.decode_response().map_err(ConnectError::internal)?;
                Encodable::encode(&response, codec)
            }
        }
    }
}

/// Filtered and fully resolved entries from a retained sequence batch.
///
/// An empty entry list represents a retained batch with no matches. Subscribe
/// frames are stamped with the sequence number the read was requested under,
/// so a filtered batch carries no sequence number a backend could misstamp.
#[derive(Clone, Debug)]
pub struct FilteredBatch {
    entries: Vec<Entry>,
}

impl FilteredBatch {
    /// Build a filtered batch from owned caller-visible entries.
    ///
    /// Values must contain resolved payload bytes.
    pub const fn from_entries(entries: Vec<Entry>) -> Self {
        Self { entries }
    }

    /// Consume the batch into its entries.
    pub fn into_entries(self) -> Vec<Entry> {
        self.entries
    }
}

/// Retained per-sequence batch-log access for stream replay and lookups.
pub trait Log: Sequence {
    /// Return the pre-encoded `GetResponse` for the `Ingest::put` request that was
    /// assigned `sequence_number`. Return `Ok(None)` when the batch is not
    /// available from this log.
    ///
    /// Engines that don't retain a log return `Ok(None)` unconditionally,
    /// which disables the stream service's `Get` and `Subscribe` RPCs for that
    /// deployment. That includes a live `Subscribe` with no
    /// `since_sequence_number`, because it also reads each new batch through
    /// this log and fails with `BATCH_EVICTED` at the first one.
    ///
    /// The stream service maps unavailable batches to `BATCH_NOT_FOUND` when
    /// they are beyond the visible sequence frontier and `BATCH_EVICTED`
    /// otherwise.
    fn get_batch(
        &self,
        sequence_number: u64,
    ) -> impl Future<Output = Result<Option<LogBatch>, String>> + Send;

    /// Return fully resolved matching entries from the batch assigned
    /// `sequence_number`.
    ///
    /// Return `Some` with no entries when the batch is retained but no entries
    /// match. Return `None` only when the batch is unavailable.
    ///
    /// An entry matches only when [`CompiledMatchers::matches_key`] accepts its
    /// key and [`CompiledMatchers::matches_value`] accepts its resolved value.
    /// Matching entries must keep their original batch order and multiplicity
    /// without truncation, so subscribers observe the same frames the default
    /// implementation would produce. Subscribe frames are stamped with the
    /// requested `sequence_number`, so entries taken from any other batch would
    /// be delivered under the wrong resume cursor.
    ///
    /// Optimized implementations must call `matches_key` before resolving a
    /// value and `matches_value` afterward. Failures confined to key-excluded
    /// values do not fail the filtered read.
    fn get_batch_filtered(
        &self,
        sequence_number: u64,
        matchers: &CompiledMatchers,
    ) -> impl Future<Output = Result<Option<FilteredBatch>, String>> + Send {
        async move {
            let Some(batch) = self.get_batch(sequence_number).await? else {
                return Ok(None);
            };
            let response = batch.decode_response()?;
            let entries = apply_filter(matchers, response.entries);
            Ok(Some(FilteredBatch::from_entries(entries)))
        }
    }

    /// Lowest retained batch sequence number, or `None` when the log is
    /// empty. Surfaced in `BATCH_EVICTED` error details so clients know where
    /// to resume from.
    fn oldest_retained_sequence(&self) -> impl Future<Output = Result<Option<u64>, String>> + Send;
}

/// Sequence-log retention capability (`log.retention.v1` SetRetention).
///
/// Both methods return the lowest sequence retained under the rule (`None`
/// when the log is empty / no floor).
pub trait Retention: Send + Sync + 'static {
    /// Store `policy` as the retention rule, replacing any existing rule. The batches below the
    /// rule's floor are evicted. They can stay readable for a while after the call.
    fn set_retention(
        &self,
        policy: RetentionPolicy,
    ) -> impl Future<Output = Result<Option<u64>, String>> + Send;

    /// Remove the persisted retention rule so later commits retain every batch. Clearing a rule
    /// does not bring evicted batches back.
    fn clear_retention(&self) -> impl Future<Output = Result<Option<u64>, String>> + Send;
}

/// Blanket bound for backends that serve every store capability.
pub trait StoreEngine: Ingest + Query + Prune + Log + Retention {}

impl<T: Ingest + Query + Prune + Log + Retention> StoreEngine for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use exoware_sdk::{kv_codec::Utf8, selector::Selector, stream_filter::StreamFilter};
    use std::future::ready;

    #[test]
    fn log_response_preserves_binary_buffer() {
        let batch = LogBatch::from_kvs(1, vec![(Bytes::from_static(b"key"), Bytes::new())]);
        let encoded = batch.encode(CodecFormat::Proto).unwrap();
        assert_eq!(encoded, batch.response_bytes);
        assert_eq!(encoded.as_ptr(), batch.response_bytes.as_ptr());
    }

    #[derive(Clone)]
    struct TestLog {
        batch: Option<LogBatch>,
    }

    impl Sequence for TestLog {
        fn current_sequence(&self) -> u64 {
            u64::from(self.batch.is_some())
        }
    }

    impl Log for TestLog {
        fn get_batch(
            &self,
            sequence_number: u64,
        ) -> impl Future<Output = Result<Option<LogBatch>, String>> + Send {
            ready(Ok((sequence_number == 1)
                .then(|| self.batch.clone())
                .flatten()))
        }

        fn oldest_retained_sequence(
            &self,
        ) -> impl Future<Output = Result<Option<u64>, String>> + Send {
            ready(Ok(self.batch.as_ref().map(|_| 1)))
        }
    }

    fn matchers() -> CompiledMatchers {
        crate::stream::compile_matchers(&StreamFilter {
            selectors: vec![Selector {
                prefix: Bytes::from_static(&[1]),
                payload_regex: Utf8::from("^keep$"),
            }],
            value_filters: vec![],
        })
        .unwrap()
    }

    #[test]
    fn default_filtered_batch_preserves_retained_and_missing_states() {
        let matching = (
            Bytes::from_static(&[1, b'k', b'e', b'e', b'p']),
            Bytes::from_static(b"one"),
        );
        let excluded = (
            Bytes::from_static(&[2, b'k', b'e', b'e', b'p']),
            Bytes::from_static(b"two"),
        );
        let log = TestLog {
            batch: Some(LogBatch::from_kvs(1, vec![matching, excluded])),
        };
        let filtered = futures::executor::block_on(log.get_batch_filtered(1, &matchers()))
            .unwrap()
            .unwrap();
        let entries = filtered.into_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].value.as_ref(), b"one");

        let retained_without_matches = TestLog {
            batch: Some(LogBatch::from_kvs(
                1,
                vec![(Bytes::from_static(&[2]), Bytes::from_static(b"value"))],
            )),
        };
        let filtered = futures::executor::block_on(
            retained_without_matches.get_batch_filtered(1, &matchers()),
        )
        .unwrap()
        .unwrap();
        assert!(filtered.into_entries().is_empty());

        let missing = TestLog { batch: None };
        let filtered =
            futures::executor::block_on(missing.get_batch_filtered(1, &matchers())).unwrap();
        assert!(filtered.is_none());
    }
}
