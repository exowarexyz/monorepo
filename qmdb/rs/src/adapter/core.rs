#[cfg(test)]
mod tests;

use crate::{
    adapter::codec::{
        decode_operation_location_key, decode_update_location, decode_watermark_location,
        encode_node_key, encode_operation_key, encode_update_key, ensure_encoded_value_size,
        merkle_size_for_tip, op_count_for_tip, WATERMARK_PREFIX,
    },
    decode_digest,
    error::QmdbError,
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
    keys::Key, limits::MAX_RANGE_MANY_RANGES, PrefixedStoreClient, RangeMode, RangeSpec,
    ReadSession, StoreKeyPrefix,
};
use futures::{stream, StreamExt};
use std::{collections::HashMap, sync::Mutex};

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

pub(crate) async fn load_latest_update_row<F: Family>(
    session: &ReadSession,
    tip: Location<F>,
    key: &[u8],
) -> Result<Option<(Key, Vec<u8>)>, QmdbError> {
    let start = encode_update_key(key, Location::<F>::new(0))?;
    let end = encode_update_key(key, tip)?;
    let rows = session
        .range_with_mode(&start, &end, 1, RangeMode::Reverse)
        .await?;
    Ok(rows
        .into_iter()
        .next()
        .map(|(key, value)| (key, value.to_vec())))
}

// At the maximum encoded operation size, one GetMany holds at most 16 MiB of operations.
const OPERATION_READ_BATCH_SIZE: usize = 256;
// Operation GetMany requests in flight at once, holding up to about 64 MiB.
const OPERATION_READS_IN_FLIGHT: usize = 4;

/// Loads each key's latest operation at `tip` and decodes it with `resolver`.
/// The reads use the sequence that made the watermark visible.
///
/// RangeMany locates the latest updates. Smaller GetMany requests, a few at a
/// time, bound the raw operation bytes held while constructing the result.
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
    let mut values = Vec::with_capacity(keys.len());
    for chunk in keys.chunks(MAX_RANGE_MANY_RANGES) {
        let mut ranges = Vec::with_capacity(chunk.len());
        let mut key_error = None;
        for key in chunk {
            match latest_update_range(key.as_ref(), resolved.tip, store.key_prefix()) {
                Ok(range) => ranges.push(range),
                Err(error) => {
                    key_error = Some(error);
                    break;
                }
            }
        }
        // Resolve the valid prefix first so a later encoding error cannot mask
        // an earlier missing or malformed operation.
        if !ranges.is_empty() {
            let rows = session
                .range_many(&ranges, ranges.len())
                .await?
                .collect()
                .await?;
            let mut hits = Vec::new();
            for (key, rows) in chunk.iter().zip(rows) {
                let index = values.len();
                values.push(None);
                if let Some((row_key, _)) = rows.first() {
                    match decode_update_location::<F>(row_key) {
                        Ok(location) => hits.push((index, key.as_ref(), location)),
                        Err(error) => {
                            key_error = Some(error);
                            break;
                        }
                    }
                }
            }
            // Batches come back in key order, so the first error is still the
            // earliest key's.
            let session = &session;
            let mut batches = stream::iter(hits.chunks(OPERATION_READ_BATCH_SIZE))
                .map(|hits| async move {
                    Ok::<_, QmdbError>((hits, read_operations(session, hits).await?))
                })
                .buffered(OPERATION_READS_IN_FLIGHT);
            while let Some(batch) = batches.next().await {
                let (hits, operations) = batch?;
                for &(index, key, location) in hits {
                    let op_bytes =
                        operations
                            .get(&encode_operation_key(location))
                            .ok_or_else(|| {
                                QmdbError::CorruptData(format!(
                                    "missing operation row at location {location}"
                                ))
                            })?;
                    values[index] = Some(resolver.resolve_latest_value(location, key, op_bytes)?);
                }
            }
        }
        if let Some(error) = key_error {
            return Err(error);
        }
    }
    Ok(values)
}

fn latest_update_range<F: Family>(
    key: &[u8],
    tip: Location<F>,
    prefix: &StoreKeyPrefix,
) -> Result<RangeSpec, QmdbError> {
    let start = encode_update_key(key, Location::<F>::new(0))?;
    if start.len() > prefix.max_logical_key_len() {
        prefix
            .encode_key(&start)
            .map_err(exoware_sdk::ClientError::from)?;
    }
    Ok(RangeSpec {
        start,
        end: encode_update_key(key, tip)?,
        limit: 1,
        mode: RangeMode::Reverse,
    })
}

/// The stored operations at the locations of `hits`, in one GetMany.
async fn read_operations<F: Family>(
    session: &ReadSession,
    hits: &[(usize, &[u8], Location<F>)],
) -> Result<HashMap<Key, Bytes>, QmdbError> {
    let operation_keys: Vec<_> = hits
        .iter()
        .map(|(_, _, location)| encode_operation_key(*location))
        .collect();
    let refs = operation_keys.iter().collect::<Vec<_>>();
    Ok(session.get_many(&refs, refs.len()).await?.collect().await?)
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
) -> Result<Vec<Bytes>, QmdbError> {
    if start_location >= end_location_exclusive {
        return Ok(Vec::new());
    }
    let start = encode_operation_key(start_location);
    let end = encode_operation_key(end_location_exclusive - 1);
    let rows = session
        .range(
            &start,
            &end,
            (*end_location_exclusive - *start_location) as usize,
        )
        .await?;
    if rows.len() != (*end_location_exclusive - *start_location) as usize {
        return Err(QmdbError::CorruptData(format!(
            "expected {} operation rows in location range [{start_location}, {end_location_exclusive}), found {}",
            *end_location_exclusive - *start_location,
            rows.len()
        )));
    }
    let mut encoded = Vec::with_capacity(rows.len());
    for (offset, (key, value)) in rows.into_iter().enumerate() {
        let expected_location = start_location + offset as u64;
        let location = decode_operation_location_key(&key)?;
        if location != expected_location {
            return Err(QmdbError::CorruptData(format!(
                "operation row order mismatch: expected {expected_location}, got {location}"
            )));
        }
        encoded.push(value);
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
