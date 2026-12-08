#[cfg(test)]
mod tests;

use crate::{
    adapter::codec::{
        decode_operation_location_key, decode_update_location, decode_watermark_location,
        encode_node_key, encode_operation_key, encode_update_key, ensure_encoded_value_size,
        merkle_size_for_tip, op_count_for_tip, update_key_payload_len, WATERMARK_PREFIX,
    },
    decode_digest,
    error::{error_key, response_too_large, QmdbError},
    ResolvedTip, VersionedValue,
};
use bytes::Bytes;
use commonware_codec::{Copying, Decode};
use commonware_cryptography::Hasher;
use commonware_macros::boxed;
use commonware_parallel::Strategy;
use commonware_storage::merkle::{
    hasher::Hasher as MerkleHasher, mem::Mem, Family, Location, Position,
};
use exoware_sdk::{
    keys::Key,
    limits::{
        MAX_RANGE_MANY_RANGES, MAX_RESPONSE_ELEMENT_MEMORY_BYTES, MAX_RESPONSE_MESSAGE_BYTES,
        MAX_VALUE_LEN,
    },
    ClientError, PrefixedStoreClient, RangeManyRange, RangeMode, ReadSession,
};
use std::{
    collections::BTreeSet,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
};

pub(crate) async fn read_latest_watermark_with_sequence<F: Family>(
    session: &ReadSession,
) -> Result<(Option<Location<F>>, u64), QmdbError> {
    let (start, end) = WATERMARK_PREFIX.bounds();
    let mut stream = session
        .range_stream_with_mode(&start, &end, 1, 1, RangeMode::Reverse)
        .await?;
    let chunk = stream.next_chunk().await?.ok_or_else(|| {
        QmdbError::CorruptData("watermark query returned no response frame".to_string())
    })?;
    stream.collect().await?;
    let sequence = chunk
        .detail
        .map(|detail| detail.sequence_number)
        .ok_or_else(|| {
            QmdbError::CorruptData("watermark query omitted Store sequence metadata".to_string())
        })?;
    let watermark = chunk
        .rows
        .into_iter()
        .next()
        .map(|(key, _)| decode_watermark_location(&key))
        .transpose()?;
    Ok((watermark, sequence))
}

/// Decodes a loaded operation and verifies that it matches the requested key.
pub(crate) trait LatestValueResolver<F: Family, K, V> {
    fn resolve_latest_value(
        &self,
        location: Location<F>,
        requested_key: &[u8],
        op_bytes: &[u8],
    ) -> Result<VersionedValue<K, V, F>, QmdbError>;
}

/// Caches the greatest published QMDB watermark it has seen and the lowest
/// Store sequence known to include it. That sequence comes from a watermark
/// lookup or from a subscription frame that carried the watermark row.
///
/// Reads at that watermark or an earlier one can skip the watermark lookup when
/// their data and proof reads require at least the cached sequence as
/// `min_sequence_number`. The watermark is stored as the greatest tip the cache
/// can resolve.
///
/// Share a cache only between clients for the same store and namespace.
#[derive(Debug)]
pub(crate) struct PublicationCache<F: Family> {
    published: Mutex<Option<ResolvedTip<F>>>,
    // Serializes watermark lookups, so a `require` that waits here can use
    // the result of the lookup it waited on. `published` has its own lock, so
    // updating it doesn't need this gate.
    refresh_gate: tokio::sync::Mutex<()>,
}

impl<F: Family> Default for PublicationCache<F> {
    fn default() -> Self {
        Self {
            published: Mutex::new(None),
            refresh_gate: tokio::sync::Mutex::new(()),
        }
    }
}

impl<F: Family> PublicationCache<F> {
    fn remember(&self, available: Option<Location<F>>, sequence: u64) {
        let Some(watermark) = available else {
            return;
        };
        let mut published = self.published.lock().unwrap();
        if published.as_ref().is_none_or(|known| {
            watermark > known.tip || (watermark == known.tip && sequence < known.sequence_number)
        }) {
            *published = Some(ResolvedTip {
                tip: watermark,
                sequence_number: sequence,
            });
        }
    }

    fn published(&self) -> Option<ResolvedTip<F>> {
        *self.published.lock().unwrap()
    }

    fn published_sequence(&self, tip: Location<F>) -> Option<u64> {
        self.published()
            .filter(|known| known.tip >= tip)
            .map(|known| known.sequence_number)
    }

    /// Record a watermark row seen in the Store batch log, at the sequence of
    /// the batch that committed it.
    pub(crate) fn observe(&self, location: Location<F>, sequence: u64) {
        self.remember(Some(location), sequence);
    }

    pub(crate) async fn refresh(
        &self,
        session: &ReadSession,
    ) -> Result<Option<Location<F>>, QmdbError> {
        let _gate = self.refresh_gate.lock().await;
        let (available, sequence) = read_latest_watermark_with_sequence(session).await?;
        self.remember(available, sequence);
        Ok(self.published().map(|known| known.tip))
    }

    pub(crate) async fn require(
        &self,
        session: &ReadSession,
        tip: Location<F>,
    ) -> Result<ResolvedTip<F>, QmdbError> {
        if let Some(sequence) = self.published_sequence(tip) {
            return Ok(ResolvedTip {
                tip,
                sequence_number: sequence,
            });
        }

        let _gate = self.refresh_gate.lock().await;
        if let Some(sequence) = self.published_sequence(tip) {
            return Ok(ResolvedTip {
                tip,
                sequence_number: sequence,
            });
        }

        let (available, sequence) = read_latest_watermark_with_sequence(session).await?;
        self.remember(available, sequence);
        let published = self.published();
        match published.as_ref() {
            Some(known) if known.tip >= tip => Ok(ResolvedTip {
                tip,
                sequence_number: known.sequence_number,
            }),
            Some(known) => Err(QmdbError::WatermarkTooLow {
                tip: tip.as_u64(),
                watermark: known.tip.as_u64(),
            }),
            None => Err(QmdbError::NoPublishedWatermark { tip: tip.as_u64() }),
        }
    }
}

/// Store keys bounding every version of `key`'s update row at or below `tip`.
fn update_row_bounds<F: Family>(key: &[u8], tip: Location<F>) -> Result<(Key, Key), QmdbError> {
    Ok((
        encode_update_key(key, Location::<F>::new(0))?,
        encode_update_key(key, tip)?,
    ))
}

/// `key`'s latest update row at or below `tip`.
pub(crate) async fn load_latest_update_row<F: Family>(
    session: &ReadSession,
    tip: Location<F>,
    key: &[u8],
) -> Result<Option<(Key, Bytes)>, QmdbError> {
    let (start, end) = update_row_bounds(key, tip)?;
    let rows = session
        .range_with_mode(&start, &end, 1, RangeMode::Reverse)
        .await?;
    Ok(rows.into_iter().next())
}

/// Each key's latest update row at or below `tip`, in the order of `keys`.
pub(crate) async fn load_latest_update_rows<F: Family, Q: AsRef<[u8]>>(
    session: &ReadSession,
    tip: Location<F>,
    keys: &[Q],
) -> Result<Vec<Option<(Key, Bytes)>>, QmdbError> {
    let bounds = keys
        .iter()
        .map(|key| update_row_bounds(key.as_ref(), tip))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(load_last_rows(session, bounds).await?)
}

/// Most operations one `GetMany` request fetches, bounding how many rows are loaded at once.
const OPERATIONS_PER_REQUEST: usize = 1024;
/// Most rows one `RangeMany` frame holds. The Rust SDK's deadline covers the wait for the first
/// frame. A `RangeMany` frame is sent once it is full, so a small one keeps that wait short.
const FRAME_ROWS: usize = 256;
/// Most operation rows one Store response frame holds, sizing each frame to about half of
/// [`MAX_RESPONSE_MESSAGE_BYTES`] at [`MAX_VALUE_LEN`] per operation.
pub(crate) const OPERATION_FRAME_ROWS: usize = MAX_RESPONSE_MESSAGE_BYTES / 2 / MAX_VALUE_LEN;

/// Reject a bounded unary range whose operation count exceeds the client's repeated-element
/// decode budget (`MAX_RESPONSE_ELEMENT_MEMORY_BYTES`).
pub(crate) const fn check_range_operation_count(op_count: usize) -> Result<(), QmdbError> {
    let element_bytes = op_count.saturating_mul(std::mem::size_of::<&[u8]>());
    if element_bytes > MAX_RESPONSE_ELEMENT_MEMORY_BYTES {
        return Err(response_too_large(
            element_bytes,
            MAX_RESPONSE_ELEMENT_MEMORY_BYTES,
        ));
    }
    Ok(())
}

/// Exact protobuf wire length of one `repeated bytes` field (fields 1..=15).
pub(crate) const fn repeated_bytes_wire_len(len: usize) -> usize {
    1usize
        .saturating_add(buffa::encoding::varint_len(len as u64))
        .saturating_add(len)
}

/// Shared byte counter that aborts a multi-operation read before it buffers an
/// oversized unary response.
pub(crate) struct ResponseBudget {
    used: AtomicUsize,
    max: usize,
}

impl ResponseBudget {
    pub(crate) const fn new(max: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            max,
        }
    }

    /// Account for `bytes` of payload, returning an error as soon as the running
    /// total exceeds the budget.
    pub(crate) fn charge(&self, bytes: usize) -> Result<(), QmdbError> {
        let mut current = self.used.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_add(bytes);
            if next > self.max {
                return Err(response_too_large(next, self.max));
            }
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(()),
                Err(observed) => current = observed,
            }
        }
    }
}

/// The last row of each `(start, end)` key range, in the order of `bounds`, or `None` where a
/// range holds no row. Versioned rows end their key with a location, so the last row of a
/// range from location 0 to a tip is the latest version at that tip:
///
/// ```text
///   node 7:   7@12   7@40   7@93           bounds (7@0, 7@50)  ->  7@40
///   node 9:                 9@93           bounds (9@0, 9@50)  ->  None
/// ```
///
/// One `RangeMany` reads the ranges together. More than [`MAX_RANGE_MANY_RANGES`] ranges go
/// in further requests, one after another. Empty `bounds` send no request.
#[boxed]
pub(crate) async fn load_last_rows(
    session: &ReadSession,
    bounds: impl IntoIterator<Item = (Key, Key)>,
) -> Result<Vec<Option<(Key, Bytes)>>, ClientError> {
    let ranges = bounds
        .into_iter()
        .map(|(start, end)| RangeManyRange {
            start,
            end,
            limit: 1,
            mode: RangeMode::Reverse,
        })
        .collect::<Vec<_>>();
    let mut last_rows = Vec::with_capacity(ranges.len());
    for ranges in ranges.chunks(MAX_RANGE_MANY_RANGES) {
        let rows = session.range_many(ranges, FRAME_ROWS).await?;
        last_rows.extend(
            rows.collect()
                .await?
                .into_iter()
                .map(|rows| rows.into_iter().next()),
        );
    }
    Ok(last_rows)
}

/// Loads each key's latest operation at `resolved.tip` and decodes it with `resolver`.
/// The reads are at or after the sequence that made the watermark visible.
///
/// RangeMany locates the latest updates. GetMany requests of bounded size then
/// fetch the operations, one request after another.
pub(crate) async fn get_many_at<F, K, V, Q, R>(
    store: &PrefixedStoreClient,
    keys: &[Q],
    resolved: ResolvedTip<F>,
    resolver: &R,
) -> Result<Vec<Option<VersionedValue<K, V, F>>>, QmdbError>
where
    F: Family,
    Q: AsRef<[u8]>,
    R: LatestValueResolver<F, K, V>,
{
    let session = ReadSession::fixed(store.clone(), Some(resolved.sequence_number));
    let mut values = Vec::new();
    values.resize_with(keys.len(), || None);
    let chunks = keys
        .chunks(MAX_RANGE_MANY_RANGES)
        .zip(values.chunks_mut(MAX_RANGE_MANY_RANGES));
    for (keys, values) in chunks {
        fill_chunk_at(&session, keys, resolved.tip, resolver, values).await?;
    }
    Ok(values)
}

/// A requested key whose latest update was found.
struct Hit<F: Family> {
    /// Position of the key in the input.
    index: usize,
    /// Location of the key's latest operation.
    location: Location<F>,
    /// Store key of that operation's row.
    operation_key: Key,
}

/// [`get_many_at`] for at most [`MAX_RANGE_MANY_RANGES`] keys. Writes each found key's value
/// into its slot of `values`, which holds one `None` per key.
async fn fill_chunk_at<F, K, V, Q, R>(
    session: &ReadSession,
    keys: &[Q],
    tip: Location<F>,
    resolver: &R,
    values: &mut [Option<VersionedValue<K, V, F>>],
) -> Result<(), QmdbError>
where
    F: Family,
    Q: AsRef<[u8]>,
    R: LatestValueResolver<F, K, V>,
{
    let rows = load_latest_update_rows(session, tip, keys).await?;

    // Each key's row is dropped here, before the operations are fetched.
    let mut hits = Vec::new();
    for (index, row) in rows.into_iter().enumerate() {
        if let Some((row_key, _)) = row {
            let location = decode_update_location::<F>(&row_key)?;
            hits.push(Hit {
                index,
                location,
                operation_key: encode_operation_key(location),
            });
        }
    }
    for hits in hits.chunks(OPERATIONS_PER_REQUEST) {
        let operation_keys = hits
            .iter()
            .map(|hit| &hit.operation_key)
            .collect::<Vec<_>>();
        let operations = session
            .get_many(&operation_keys, OPERATION_FRAME_ROWS)
            .await?
            .collect()
            .await?;
        for hit in hits {
            let op_bytes = operations.get(&hit.operation_key).ok_or_else(|| {
                QmdbError::CorruptData(format!(
                    "missing operation row at location {}",
                    hit.location
                ))
            })?;
            values[hit.index] = Some(resolver.resolve_latest_value(
                hit.location,
                keys[hit.index].as_ref(),
                op_bytes,
            )?);
        }
    }
    Ok(())
}

/// Most proofs [`try_join_bounded`] builds at once. Each proof sends several Store queries
/// together, so a request has several times this many queries in flight.
const PROOF_CONCURRENCY: usize = 16;

/// A GetMany request must name at least one key, and each key must be unique and within the
/// update-row length limit. Checking here fails such a request before any Store read. A Store key
/// prefix lowers the length limit, and a key over only that lower limit fails later, when the Store
/// client encodes it.
pub(crate) fn validate_get_many_keys<Q: AsRef<[u8]>>(keys: &[Q]) -> Result<(), QmdbError> {
    if keys.is_empty() {
        return Err(QmdbError::EmptyProofRequest);
    }
    let mut seen = BTreeSet::new();
    for key in keys {
        update_key_payload_len(key.as_ref())?;
        if !seen.insert(key.as_ref()) {
            return Err(QmdbError::DuplicateRequestedKey {
                key: error_key(key),
            });
        }
    }
    Ok(())
}

/// Runs `run` on each input with at most [`PROOF_CONCURRENCY`] in flight and returns the
/// outputs in input order. A future is built only when a slot opens, and a slot frees as soon
/// as its input finishes, so one slow input does not hold up the rest. The first error to
/// arrive is returned at once and the inputs still running are dropped.
pub(crate) async fn try_join_bounded<I, T, Fut>(
    inputs: I,
    run: impl Fn(I::Item) -> Fut,
) -> Result<Vec<T>, QmdbError>
where
    I: IntoIterator,
    Fut: std::future::Future<Output = Result<T, QmdbError>>,
{
    use futures::{StreamExt as _, TryFutureExt as _, TryStreamExt as _};

    let mut outputs: Vec<(usize, T)> = futures::stream::iter(inputs.into_iter().enumerate())
        .map(|(index, input)| run(input).map_ok(move |output| (index, output)))
        .buffer_unordered(PROOF_CONCURRENCY)
        .try_collect()
        .await?;
    outputs.sort_unstable_by_key(|(index, _)| *index);
    Ok(outputs.into_iter().map(|(_, output)| output).collect())
}

pub(crate) async fn compute_ops_root<F: Family, H: Hasher>(
    session: &ReadSession,
    tip: Location<F>,
    inactive_peaks: usize,
) -> Result<H::Digest, QmdbError> {
    let size = merkle_size_for_tip(tip)?;
    let leaves = op_count_for_tip(tip)?;
    let peak_positions: Vec<(Position<F>, u32)> = F::peaks(size).collect();
    let fetched = if peak_positions.is_empty() {
        std::collections::HashMap::new()
    } else {
        let peak_keys: Vec<Key> = peak_positions
            .iter()
            .map(|(pos, _)| encode_node_key(*pos))
            .collect();
        let peak_key_refs: Vec<&Key> = peak_keys.iter().collect();
        session
            .get_many(&peak_key_refs, peak_key_refs.len())
            .await?
            .collect()
            .await?
    };
    let mut peaks = Vec::with_capacity(peak_positions.len());
    for (peak_pos, _) in &peak_positions {
        let Some(bytes) = fetched.get(&encode_node_key(*peak_pos)) else {
            return Err(QmdbError::CorruptData(format!(
                "missing Merkle peak node at position {peak_pos}"
            )));
        };
        peaks.push(decode_digest(
            bytes.as_ref(),
            format!("Merkle peak node at position {peak_pos}"),
        )?);
    }
    let hasher = commonware_storage::qmdb::hasher::<H>();
    hasher
        .root(leaves, inactive_peaks, peaks.iter())
        .map_err(|e| QmdbError::CommonwareMerkle(e.to_string()))
}

pub(crate) fn inactive_peaks<F: Family>(
    tip: Location<F>,
    inactivity_floor: Location<F>,
) -> Result<usize, QmdbError> {
    Ok(F::inactive_peaks(op_count_for_tip(tip)?, inactivity_floor))
}

pub(crate) async fn load_operation_at<F: Family, Op>(
    session: &ReadSession,
    location: Location<F>,
    cfg: &Op::Cfg,
) -> Result<Op, QmdbError>
where
    Op: Decode,
{
    let bytes = load_operation_bytes_at(session, location).await?;
    decode_operation_at::<F, Op>(&bytes, location, cfg)
}

pub(crate) fn decode_operation_at<F: Family, Op: Decode>(
    bytes: &[u8],
    location: Location<F>,
    cfg: &Op::Cfg,
) -> Result<Op, QmdbError> {
    Op::decode_cfg(Copying(bytes), cfg).map_err(|e| {
        QmdbError::CorruptData(format!(
            "failed to decode authenticated operation at location {location}: {e}"
        ))
    })
}

pub(crate) async fn load_operation_bytes_at<F: Family>(
    session: &ReadSession,
    location: Location<F>,
) -> Result<Vec<u8>, QmdbError> {
    let Some(bytes) = session.get(&encode_operation_key(location)).await? else {
        return Err(QmdbError::CorruptData(format!(
            "missing operation row at location {location}"
        )));
    };
    Ok(bytes.to_vec())
}

#[boxed]
pub(crate) async fn load_operation_bytes_range<F: Family>(
    session: &ReadSession,
    start_location: Location<F>,
    end_location_exclusive: Location<F>,
    max_bytes: Option<usize>,
) -> Result<Vec<Bytes>, QmdbError> {
    if start_location >= end_location_exclusive {
        return Ok(Vec::new());
    }
    let start = encode_operation_key(start_location);
    let end = encode_operation_key(end_location_exclusive - 1);
    let count = (*end_location_exclusive - *start_location) as usize;
    let budget = max_bytes.map(ResponseBudget::new);
    let mut stream = session
        .range_stream(&start, &end, count, OPERATION_FRAME_ROWS)
        .await?;
    let mut encoded = Vec::with_capacity(count.min(OPERATION_FRAME_ROWS));
    while let Some(chunk) = stream.next_chunk().await? {
        for (key, value) in chunk.rows {
            let expected_location = start_location + encoded.len() as u64;
            let location = decode_operation_location_key(&key)?;
            if location != expected_location {
                return Err(QmdbError::CorruptData(format!(
                    "operation row order mismatch: expected {expected_location}, got {location}"
                )));
            }
            if let Some(budget) = &budget {
                budget.charge(repeated_bytes_wire_len(value.len()))?;
            }
            encoded.push(value);
        }
    }
    if encoded.len() != count {
        return Err(QmdbError::CorruptData(format!(
            "expected {count} operation rows in location range [{start_location}, {end_location_exclusive}), found {}",
            encoded.len()
        )));
    }
    Ok(encoded)
}

/// Extend a pinned prefix with encoded operations, returning the root, frontier,
/// and every new node needed to serve proofs.
pub(crate) struct MerkleExtension<F: Family, D> {
    pub(crate) size: Position<F>,
    pub(crate) peaks: Vec<(Position<F>, u32, D)>,
    pub(crate) root: D,
    pub(crate) new_nodes: Vec<(Position<F>, D)>,
}

pub(crate) fn extend_merkle_from_pinned_nodes<F, H, S, I>(
    pinned_nodes: Vec<H::Digest>,
    pruning_boundary: Location<F>,
    encoded_operations: I,
    inactive_peaks: usize,
    strategy: &S,
) -> Result<MerkleExtension<F, H::Digest>, QmdbError>
where
    F: Family,
    H: Hasher,
    S: Strategy,
    I: IntoIterator,
    I::Item: AsRef<[u8]> + Send,
    I::IntoIter: Send,
{
    let previous_size = Position::try_from(pruning_boundary)
        .map_err(|e| QmdbError::CorruptData(format!("invalid incremental ops size {e}")))?;

    let hasher = commonware_storage::qmdb::hasher::<H>();
    let mem = Mem::<F, H::Digest>::from_components(Vec::new(), pruning_boundary, pinned_nodes)
        .map_err(|e| QmdbError::CommonwareMerkle(e.to_string()))?;
    let leaf_digests = strategy.try_map_collect_vec(
        encoded_operations.into_iter().enumerate(),
        |(offset, encoded)| {
            let encoded = encoded.as_ref();
            ensure_encoded_value_size(encoded.len())?;
            let offset = u64::try_from(offset)
                .map_err(|_| QmdbError::CorruptData("operation offset exceeds u64".into()))?;
            let location = pruning_boundary
                .checked_add(offset)
                .ok_or_else(|| QmdbError::CorruptData("operation location overflow".into()))?;
            let position = Position::try_from(location).map_err(|e| {
                QmdbError::CorruptData(format!("invalid operation location {location}. {e}"))
            })?;
            Ok::<_, QmdbError>(hasher.leaf_digest(position, encoded))
        },
    )?;

    let batch = mem
        .new_batch_with_strategy(strategy.clone())
        .add_leaf_digests(leaf_digests);
    let batch = batch.merkleize(&mem, &hasher);
    let size = batch.size();
    let new_nodes = (*previous_size..*size)
        .map(|raw_pos| {
            let pos = Position::new(raw_pos);
            let digest = batch.get_node(pos).ok_or_else(|| {
                QmdbError::CorruptData(format!("missing node {pos} after merkle extension"))
            })?;
            Ok((pos, digest))
        })
        .collect::<Result<Vec<_>, QmdbError>>()?;
    let peaks = F::peaks(size)
        .map(|(pos, height)| {
            let digest = batch
                .get_node(pos)
                .or_else(|| mem.get_node(pos))
                .ok_or_else(|| {
                    QmdbError::CorruptData(format!("missing peak {pos} after merkle extension"))
                })?;
            Ok((pos, height, digest))
        })
        .collect::<Result<Vec<_>, QmdbError>>()?;
    let root = batch
        .root(&hasher, inactive_peaks)
        .map_err(|e| QmdbError::CommonwareMerkle(e.to_string()))?;
    Ok(MerkleExtension {
        size,
        peaks,
        root,
        new_nodes,
    })
}
