//! Snapshot selection and pull-based reads for the query service.

use crate::Sequence;
use bytes::Bytes;
pub use exoware_sdk::{RangeManyRange as RangeSpec, RangeMode};
use std::{collections::HashMap, future::Future, num::NonZeroUsize};

/// Backend-defined query metadata.
///
/// Keep this small because the server may repeat it on every response frame.
pub type QueryExtra = HashMap<String, buffa_types::google::protobuf::Value>;

/// A query value, its evaluation sequence, and backend-specific metadata.
#[derive(Clone, Debug)]
pub struct QueryResult<T> {
    pub value: T,
    pub sequence_number: u64,
    pub extra: QueryExtra,
}

/// A cursor or group of cursors pinned to one store sequence for its entire lifetime.
#[derive(Debug)]
pub struct AtSequence<T> {
    pub sequence_number: u64,
    pub value: T,
}

/// A key and its stored value.
pub type RangeRow = (Bytes, Bytes);

/// A requested key and its value, or `None` for a miss.
pub type Lookup = (Bytes, Option<Bytes>);

/// Store reads. Each result includes all writes through its reported sequence and none after it.
/// Errors are exposed to clients as internal RPC errors. Keep messages safe to disclose.
pub trait Query: Sequence {
    type RangeCursor: BatchCursor<Item = RangeRow>;
    type LookupCursor: BatchCursor<Item = Lookup>;

    /// Look up one key. A missing key returns `None`.
    fn get(
        &self,
        key: Bytes,
    ) -> impl Future<Output = Result<QueryResult<Option<Bytes>>, String>> + Send;

    /// Return one lookup per key, including misses. The server supplies distinct keys and
    /// restores duplicates while streaming. The backend may return lookups in any order.
    fn get_many(
        &self,
        keys: Vec<Bytes>,
    ) -> impl Future<Output = Result<AtSequence<Self::LookupCursor>, String>> + Send;

    /// Open a Range or Reduce input. Override for a cheaper single open or to supply
    /// per-batch metadata that grouped reads can omit.
    fn range(
        &self,
        spec: RangeSpec,
    ) -> impl Future<Output = Result<AtSequence<Self::RangeCursor>, String>> + Send {
        async move {
            let AtSequence {
                sequence_number,
                value,
            } = self.range_many(vec![spec]).await?;
            let [cursor] = value
                .try_into()
                .map_err(|_| "expected exactly one range cursor")?;
            Ok(AtSequence {
                sequence_number,
                value: cursor,
            })
        }
    }

    /// Open one cursor per input in request order, including empty and repeated ranges.
    /// All cursors must see the same snapshot. Bounds are inclusive. An empty end is
    /// unbounded and a zero limit yields no rows. Each cursor respects its own traversal order.
    ///
    /// RangeMany and ReduceMany hold the entire group but advance a bounded number at once.
    /// The server may drop cursors before their first pull. Defer expensive work until
    /// then if the snapshot permits it. Both RPCs report the group's sequence number
    /// and discard per-batch backend metadata.
    fn range_many(
        &self,
        specs: Vec<RangeSpec>,
    ) -> impl Future<Output = Result<AtSequence<Vec<Self::RangeCursor>>, String>> + Send;
}

/// Limits and a scheduling hint for one pull. The caller may change them between pulls.
#[derive(Clone, Copy, Debug)]
pub struct BatchRequest {
    /// Hard limit on the number of items.
    pub max_items: NonZeroUsize,
    /// Maximum total key and value bytes, except that the first item always fits.
    /// `None` removes the byte limit. A zero target still permits one item.
    pub target_bytes: Option<usize>,
    shared_polling: bool,
}

impl BatchRequest {
    /// Request up to `max_items` without a byte limit.
    pub const fn new(max_items: NonZeroUsize) -> Self {
        Self {
            max_items,
            target_bytes: None,
            shared_polling: false,
        }
    }

    /// Limit the bytes read into this batch, allowing a single oversized item.
    pub const fn with_target_bytes(mut self, bytes: usize) -> Self {
        self.target_bytes = Some(bytes);
        self
    }

    /// Indicate that the calling task also polls other cursors.
    /// Backends can check this hint with [`Self::shares_task`].
    pub const fn with_shared_polling(mut self) -> Self {
        self.shared_polling = true;
        self
    }

    /// Whether this pull shares a task with other cursors. The caller indicates this
    /// with [`Self::with_shared_polling`].
    /// Backends can ignore the hint or run the pull on another worker.
    pub const fn shares_task(&self) -> bool {
        self.shared_polling
    }
}

/// Items and metadata from one pull. Process both even when `next` is `None`.
#[derive(Debug)]
#[must_use]
pub struct Batch<C: BatchCursor> {
    pub items: Vec<C::Item>,
    /// Range and GetMany repeat this detail on each frame split from the batch.
    /// Reduce uses the latest detail when emitting results.
    pub extra: QueryExtra,
    /// The only way to advance. May be absent on the last nonempty batch.
    pub next: Option<C>,
}

/// A single reader of a fixed snapshot. Each pull takes ownership so a backend may
/// transfer work to another thread without borrowing the engine or locking the cursor.
///
/// The server polls each pull on an async task. Keep blocking work off the executor
/// and bound any extra work the backend starts.
///
/// Respect both limits in [`BatchRequest`]. If sizes are unknown, read conservatively.
/// Return a continuation when more items or final metadata might remain. An empty batch
/// always ends the cursor and may carry final metadata. There is no need to read ahead
/// just to detect the end.
///
/// Dropping a cursor or a pull future ends the read. Release resources on both paths
/// and cancel outstanding work where possible. An error ends the read too.
///
/// ```
/// use exoware_server::{BatchCursor, BatchRequest, Query, RangeSpec};
/// use std::num::NonZeroUsize;
///
/// async fn count<Q: Query>(db: &Q, range: RangeSpec) -> Result<usize, String> {
///     let opened = db.range(range).await?;
///     let request = BatchRequest::new(NonZeroUsize::new(256).unwrap())
///         .with_target_bytes(1 << 20);
///     let mut next = Some(opened.value);
///     let mut count = 0;
///     while let Some(cursor) = next {
///         let batch = cursor.next_batch(request).await?;
///         count += batch.items.len();
///         next = batch.next;
///     }
///     Ok(count)
/// }
/// ```
pub trait BatchCursor: Sized + Send + 'static {
    type Item: Send + 'static;
    fn next_batch(
        self,
        request: BatchRequest,
    ) -> impl Future<Output = Result<Batch<Self>, String>> + Send + 'static;
}

/// Reject a broken cursor before it can spin or overfill a caller's row budget.
pub(crate) async fn pull<C: BatchCursor>(
    cursor: C,
    request: BatchRequest,
) -> Result<Batch<C>, String> {
    let batch = cursor.next_batch(request).await?;
    if batch.items.is_empty() && batch.next.is_some() {
        return Err("empty query batch with a continuation".into());
    }
    if batch.items.len() > request.max_items.get() {
        return Err("query batch exceeds requested item count".into());
    }
    Ok(batch)
}

/// A lookup cursor for backends that already have all results in memory.
#[derive(Debug)]
pub struct VecLookupCursor {
    entries: std::vec::IntoIter<Lookup>,
    extra: QueryExtra,
}

impl VecLookupCursor {
    pub fn new(entries: Vec<Lookup>, extra: QueryExtra) -> Self {
        Self {
            entries: entries.into_iter(),
            extra,
        }
    }
}

impl BatchCursor for VecLookupCursor {
    type Item = Lookup;

    async fn next_batch(mut self, request: BatchRequest) -> Result<Batch<Self>, String> {
        let mut items = Vec::new();
        let mut remaining = request.target_bytes.unwrap_or(usize::MAX);
        while items.len() < request.max_items.get() {
            let Some((key, value)) = self.entries.as_slice().first() else {
                break;
            };
            let bytes = key
                .len()
                .saturating_add(value.as_ref().map_or(0, Bytes::len));
            if !items.is_empty() && bytes > remaining {
                break;
            }
            items.push(self.entries.next().unwrap());
            if bytes >= remaining {
                break;
            }
            remaining -= bytes;
        }
        if self.entries.len() == 0 {
            Ok(Batch {
                items,
                extra: self.extra,
                next: None,
            })
        } else {
            Ok(Batch {
                items,
                extra: self.extra.clone(),
                next: Some(self),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lookup_bytes_allow_one_oversized_item_and_preserve_final_detail() {
        let key = Bytes::from_static(b"key");
        let extra = QueryExtra::from([("reads".into(), 2.0.into())]);
        let cursor = VecLookupCursor::new(
            vec![(key.clone(), None), (key.clone(), Some(key))],
            extra.clone(),
        );
        let request = BatchRequest::new(NonZeroUsize::MAX).with_target_bytes(0);
        let first = pull(cursor, request).await.unwrap();
        assert_eq!(first.items.len(), 1);
        assert_eq!(first.items[0].1, None);
        assert_eq!(first.extra, extra);
        let last = pull(first.next.unwrap(), request).await.unwrap();
        assert_eq!(last.items.len(), 1);
        assert!(last.items[0].1.is_some());
        assert_eq!(last.extra, extra);
        assert!(last.next.is_none());
    }

    #[derive(Debug)]
    struct Broken(usize);

    impl BatchCursor for Broken {
        type Item = RangeRow;

        async fn next_batch(self, _: BatchRequest) -> Result<Batch<Self>, String> {
            Ok(Batch {
                items: vec![(Bytes::new(), Bytes::new()); self.0],
                extra: QueryExtra::new(),
                next: Some(self),
            })
        }
    }

    #[tokio::test]
    async fn rejects_no_progress_and_excess_items() {
        let request = BatchRequest::new(NonZeroUsize::MIN);
        assert!(pull(Broken(0), request)
            .await
            .unwrap_err()
            .contains("empty"));
        assert!(pull(Broken(2), request)
            .await
            .unwrap_err()
            .contains("exceeds"));
    }

    struct Group(usize);
    impl Sequence for Group {
        fn current_sequence(&self) -> u64 {
            9
        }
    }
    impl Query for Group {
        type RangeCursor = Broken;
        type LookupCursor = VecLookupCursor;

        async fn get(&self, _: Bytes) -> Result<QueryResult<Option<Bytes>>, String> {
            unreachable!()
        }
        async fn get_many(&self, _: Vec<Bytes>) -> Result<AtSequence<Self::LookupCursor>, String> {
            unreachable!()
        }
        async fn range_many(
            &self,
            specs: Vec<RangeSpec>,
        ) -> Result<AtSequence<Vec<Self::RangeCursor>>, String> {
            assert_eq!(specs.len(), 1);
            assert_eq!(specs[0].mode, RangeMode::Reverse);
            Ok(AtSequence {
                sequence_number: 7,
                value: (0..self.0).map(Broken).collect(),
            })
        }
    }

    #[tokio::test]
    async fn default_range_checks_cardinality_and_keeps_the_selected_sequence() {
        let spec = RangeSpec {
            start: Bytes::new(),
            end: Bytes::new(),
            limit: 1,
            mode: RangeMode::Reverse,
        };
        assert!(Group(0).range(spec.clone()).await.is_err());
        assert!(Group(2).range(spec.clone()).await.is_err());
        assert_eq!(Group(1).range(spec).await.unwrap().sequence_number, 7);
    }
}
