//! Bounded reads over a fixed snapshot.

use crate::QueryExtra;
use bytes::Bytes;
use std::{future::Future, num::NonZeroUsize};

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

/// Limits for one pull. The caller may change both between pulls.
#[derive(Clone, Copy, Debug)]
pub struct BatchRequest {
    /// Hard limit on the number of items.
    pub max_items: NonZeroUsize,
    /// Maximum total key and value bytes, except that the first item always fits.
    /// `None` removes the byte limit. A zero target still permits one item.
    pub target_bytes: Option<usize>,
}

impl BatchRequest {
    /// Request up to `max_items` without a byte limit.
    pub const fn new(max_items: NonZeroUsize) -> Self {
        Self {
            max_items,
            target_bytes: None,
        }
    }

    /// Limit the bytes read into this batch, allowing a single oversized item.
    pub const fn with_target_bytes(mut self, bytes: usize) -> Self {
        self.target_bytes = Some(bytes);
        self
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
/// Respect both limits in [`BatchRequest`]. If sizes are unknown, read conservatively.
/// Return a continuation when more items or final metadata might remain. An empty batch
/// always ends the cursor and may carry final metadata. There is no need to read ahead
/// just to detect the end.
///
/// Dropping a cursor or a pull future ends the read. Release resources on both paths
/// and cancel outstanding work where possible. An error ends the read too.
pub trait BatchCursor: Sized + Send + 'static {
    type Item: Send + 'static;
    fn next_batch(
        self,
        request: BatchRequest,
    ) -> impl Future<Output = Result<Batch<Self>, String>> + Send + 'static;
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
        let first = cursor.next_batch(request).await.unwrap();
        assert_eq!(first.items.len(), 1);
        assert_eq!(first.items[0].1, None);
        assert_eq!(first.extra, extra);
        let last = first.next.unwrap().next_batch(request).await.unwrap();
        assert_eq!(last.items.len(), 1);
        assert!(last.items[0].1.is_some());
        assert_eq!(last.extra, extra);
        assert!(last.next.is_none());
    }
}
