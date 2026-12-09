use crate::{
    adapter::{
        codec::{
            encode_node_key, encode_operation_key, encode_ops_root_witness_key,
            merkle_size_for_watermark, op_count_for_watermark,
        },
        core::{load_operation_bytes_range, ResponseBudget, OPERATION_FRAME_ROWS},
        read_cache::{ReadCache, RootContext},
    },
    decode_digest,
    error::merkle_error,
    proof::{
        build_batch_multi_proof, build_operation_range_checkpoint, MultiProofOperations,
        OperationRangeCheckpoint, RawBatchMultiProof,
    },
    QmdbError,
};
use bytes::Bytes;
use commonware_codec::{Copying, DecodeExt};
use commonware_cryptography::{Digest, Hasher};
use commonware_storage::{
    merkle::{
        self, hasher::Hasher as _, multi_proof_positions, Family, Graftable, Location, Position,
        RangePlan,
    },
    qmdb::current::proof::OpsRootWitness,
};
use exoware_sdk::{keys::Key, limits::MAX_GET_MANY_KEYS, ReadSession};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    future::Future,
    sync::Arc,
};

#[allow(clippy::too_many_arguments)]
pub(crate) async fn load_operation_range_checkpoint<F, H, Fut>(
    session: &ReadSession,
    cache: &Arc<ReadCache<F, H::Digest>>,
    watermark: Location<F>,
    start: Location<F>,
    end: Location<F>,
    with_witness: bool,
    max_operation_bytes: Option<usize>,
    resolve_inactive_peaks: impl FnOnce(Bytes) -> Fut,
) -> Result<OperationRangeCheckpoint<H::Digest, F>, QmdbError>
where
    F: Graftable,
    H: Hasher,
    Fut: Future<Output = Result<usize, QmdbError>>,
{
    if let Some(max_bytes) = max_operation_bytes {
        let op_count = usize::try_from((*end).saturating_sub(*start)).unwrap_or(usize::MAX);
        let min_bytes = op_count.saturating_mul(crate::adapter::core::repeated_bytes_wire_len(0));
        if min_bytes > max_bytes {
            return Err(crate::error::response_too_large(min_bytes, max_bytes));
        }
        crate::adapter::core::check_range_operation_count(op_count)?;
    }
    let size = merkle_size_for_watermark(watermark)?;
    let plan =
        RangePlan::new(op_count_for_watermark(watermark)?, start..end).map_err(merkle_error)?;
    // The checkpoint also carries the pins that extend the prefix before `start`.
    let proof_positions = plan
        .positions()
        .into_iter()
        .chain(F::nodes_to_pin(start))
        .collect::<BTreeSet<_>>();
    let positions = with_peaks(size, proof_positions.iter().copied());
    let mut keys = BTreeSet::new();
    if *end - *start == 1 {
        keys.insert(encode_operation_key(start));
    }
    let single_row_budget = (*end - *start == 1)
        .then_some(max_operation_bytes)
        .flatten();
    let metadata = load_published_reads::<F, H, _>(
        session,
        cache,
        watermark,
        &positions,
        keys,
        with_witness,
        single_row_budget,
        resolve_inactive_peaks,
    );

    // Both reads inherit the publication check's observed floor. Interpret range errors
    // after inactivity metadata and root peaks, regardless of completion order.
    let (mut reads, operations) = futures::try_join!(metadata, async {
        let operations = if *end - *start > 1 {
            load_operation_bytes_range(session, start, end, max_operation_bytes).await
        } else {
            Ok(Vec::new())
        };
        Ok::<_, QmdbError>(operations)
    })?;
    let operations = if *end - *start == 1 {
        vec![reads
            .rows
            .remove(&encode_operation_key(start))
            .ok_or_else(|| {
                QmdbError::CorruptData(format!("missing operation row at location {start}"))
            })?]
    } else {
        operations?
    };
    let digests = decode_nodes(&reads.nodes, proof_positions)?;
    let mut checkpoint = build_operation_range_checkpoint::<F, H>(
        plan,
        &digests,
        watermark,
        start,
        reads.context.root,
        reads.context.inactive_peaks,
        operations,
    )?;
    checkpoint.ops_root_witness = reads.witness?;
    Ok(checkpoint)
}

/// Return `positions` and every peak of a structure of `size`, sorted and
/// deduplicated. Proof plans leave out the peaks a proof rebuilds, but the root
/// is computed from all of them.
fn with_peaks<F: Family>(
    size: Position<F>,
    positions: impl IntoIterator<Item = Position<F>>,
) -> Vec<Position<F>> {
    positions
        .into_iter()
        .chain(F::peaks(size).map(|(position, _)| position))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Decode the node rows at `positions` in order, so the first missing or
/// malformed row among them is the one reported.
fn decode_nodes<F: Family, D: Digest>(
    nodes: &BTreeMap<Position<F>, Option<Bytes>>,
    positions: impl IntoIterator<Item = Position<F>>,
) -> Result<HashMap<Position<F>, D>, QmdbError> {
    positions
        .into_iter()
        .map(|position| {
            let bytes = nodes
                .get(&position)
                .and_then(Option::as_ref)
                .ok_or(merkle::Error::ElementPruned(position))?;
            if bytes.len() != D::SIZE {
                return Err(merkle::Error::DataCorrupted(
                    "exoware-qmdb node digest has invalid length",
                ));
            }
            let digest = D::decode(Copying(bytes.as_ref())).map_err(|_| {
                merkle::Error::DataCorrupted("exoware-qmdb node digest decode failed")
            })?;
            Ok((position, digest))
        })
        .collect::<Result<_, _>>()
        .map_err(merkle_error)
}

/// Build a multi-proof with one batched read of any operation rows still to
/// read and every planned node, reusing cached root context, witness, and nodes
/// like range reads.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn load_operations_multi_proof<F, H, Fut>(
    session: &ReadSession,
    cache: &Arc<ReadCache<F, H::Digest>>,
    watermark: Location<F>,
    operations: MultiProofOperations<'_, F>,
    with_witness: bool,
    max_operation_bytes: Option<usize>,
    resolve_inactive_peaks: impl FnOnce(Bytes) -> Fut,
) -> Result<RawBatchMultiProof<H::Digest, F>, QmdbError>
where
    F: Graftable,
    H: Hasher,
    Fut: Future<Output = Result<usize, QmdbError>>,
{
    let size = merkle_size_for_watermark(watermark)?;
    let locations = match &operations {
        MultiProofOperations::Read(locations) => locations.to_vec(),
        MultiProofOperations::Given(operations) => {
            operations.iter().map(|(location, _)| *location).collect()
        }
    };
    let proof_positions = multi_proof_positions(op_count_for_watermark(watermark)?, &locations)
        .map_err(merkle_error)?;
    let positions = with_peaks(size, proof_positions.iter().copied());
    let keys = match &operations {
        MultiProofOperations::Read(locations) => locations
            .iter()
            .map(|&location| encode_operation_key(location))
            .collect(),
        MultiProofOperations::Given(_) => BTreeSet::new(),
    };
    let mut reads = load_published_reads::<F, H, _>(
        session,
        cache,
        watermark,
        &positions,
        keys,
        with_witness,
        max_operation_bytes,
        resolve_inactive_peaks,
    )
    .await?;
    let operations = match operations {
        MultiProofOperations::Read(locations) => locations
            .iter()
            .map(|&location| {
                let bytes = reads
                    .rows
                    .remove(&encode_operation_key(location))
                    .ok_or_else(|| {
                        QmdbError::CorruptData(format!(
                            "missing operation row at location {location}"
                        ))
                    })?;
                Ok((location, bytes))
            })
            .collect::<Result<Vec<_>, QmdbError>>()?,
        MultiProofOperations::Given(operations) => operations,
    };
    let digests = decode_nodes(&reads.nodes, proof_positions.iter().copied())?;
    let mut proof = build_batch_multi_proof::<F, H>(
        &proof_positions,
        &digests,
        watermark,
        reads.context.root,
        reads.context.inactive_peaks,
        operations,
    )?;
    proof.ops_root_witness = reads.witness?;
    Ok(proof)
}

/// Rows, nodes, root context, and ops-root witness for one published watermark.
struct PublishedReads<F: Graftable, D: Digest> {
    rows: HashMap<Key, Bytes>,
    nodes: BTreeMap<Position<F>, Option<Bytes>>,
    context: RootContext<D>,
    /// Decode errors surface after the proof is built, matching range reads.
    witness: Result<Option<OpsRootWitness<F, D>>, QmdbError>,
}

/// Read `keys` and the planned `positions` in one batched request, adding the
/// watermark operation and witness rows only when the cache lacks them.
#[allow(clippy::too_many_arguments)]
async fn load_published_reads<F, H, Fut>(
    session: &ReadSession,
    cache: &Arc<ReadCache<F, H::Digest>>,
    watermark: Location<F>,
    positions: &[Position<F>],
    mut keys: BTreeSet<Key>,
    with_witness: bool,
    max_operation_bytes: Option<usize>,
    resolve_inactive_peaks: impl FnOnce(Bytes) -> Fut,
) -> Result<PublishedReads<F, H::Digest>, QmdbError>
where
    F: Graftable,
    H: Hasher,
    Fut: Future<Output = Result<usize, QmdbError>>,
{
    let context = cache.cached_context(watermark);
    let witness = with_witness.then(|| cache.witness(watermark)).flatten();
    let budgeted_keys = max_operation_bytes.map(|_| keys.clone());
    if context.is_none() {
        keys.insert(encode_operation_key(watermark));
    }
    if with_witness && witness.is_none() {
        keys.insert(encode_ops_root_witness_key(watermark));
    }
    let (rows, nodes) = fetch_rows_bounded(
        session,
        cache,
        positions,
        keys,
        budgeted_keys.as_ref(),
        max_operation_bytes,
    )
    .await?;

    // Fetch each request's rows before coalescing metadata work so a cold watermark
    // does not add another network phase for followers.
    // The gate shares the floor walk. After failure, followers retry in their own sessions.
    let (context, context_guard) = match context {
        Some(context) => (Some(context), None),
        None => cache.context(watermark).await,
    };
    let context = match context {
        Some(context) => context,
        None => {
            let operation = rows.get(&encode_operation_key(watermark)).ok_or_else(|| {
                QmdbError::CorruptData(format!("missing operation row at location {watermark}"))
            })?;
            let inactive_peaks = resolve_inactive_peaks(operation.clone()).await?;
            RootContext {
                root: root::<F, H>(&nodes, watermark, inactive_peaks)?,
                inactive_peaks,
            }
        }
    };
    let witness_cached = witness.is_some();
    let witness = witness
        .or_else(|| rows.get(&encode_ops_root_witness_key(watermark)).cloned())
        .map(|bytes| {
            let witness = OpsRootWitness::<F, H::Digest>::decode(Copying(bytes.as_ref())).map_err(
                |error| {
                    QmdbError::CorruptData(format!(
                        "current ops-root witness at {watermark} decode error: {error}"
                    ))
                },
            )?;
            if !witness_cached {
                cache.put_witness(watermark, bytes);
            }
            Ok::<_, QmdbError>(witness)
        })
        .transpose();

    // Published metadata is immutable. Share it without waiting for this request's
    // operation scan or proof, which each caller still verifies independently.
    cache.put_context(watermark, context);
    drop(context_guard);
    Ok(PublishedReads {
        rows,
        nodes,
        context,
        witness,
    })
}

pub(crate) fn root<F: Family, H: Hasher>(
    nodes: &BTreeMap<Position<F>, Option<Bytes>>,
    watermark: Location<F>,
    inactive_peaks: usize,
) -> Result<H::Digest, QmdbError> {
    let size = merkle_size_for_watermark(watermark)?;
    let mut peaks = Vec::new();
    for (position, _) in F::peaks(size) {
        let bytes = nodes
            .get(&position)
            .and_then(Option::as_ref)
            .ok_or_else(|| {
                QmdbError::CorruptData(format!("missing Merkle peak node at position {position}"))
            })?;
        peaks.push(decode_digest::<H::Digest>(
            bytes,
            format_args!("Merkle peak node at position {position}"),
        )?);
    }
    commonware_storage::qmdb::hasher::<H>()
        .root(
            op_count_for_watermark(watermark)?,
            inactive_peaks,
            peaks.iter(),
        )
        .map_err(|error| QmdbError::CommonwareMerkle(error.to_string()))
}

pub(crate) async fn fetch_rows<F: Family, D: Digest>(
    session: &ReadSession,
    cache: &Arc<ReadCache<F, D>>,
    positions: &[Position<F>],
    keys: BTreeSet<Key>,
) -> Result<(HashMap<Key, Bytes>, BTreeMap<Position<F>, Option<Bytes>>), QmdbError> {
    fetch_rows_bounded(session, cache, positions, keys, None, None).await
}

async fn fetch_rows_bounded<F: Family, D: Digest>(
    session: &ReadSession,
    cache: &Arc<ReadCache<F, D>>,
    positions: &[Position<F>],
    mut keys: BTreeSet<Key>,
    budgeted_keys: Option<&BTreeSet<Key>>,
    max_row_bytes: Option<usize>,
) -> Result<(HashMap<Key, Bytes>, BTreeMap<Position<F>, Option<Bytes>>), QmdbError> {
    let mut nodes = BTreeMap::new();
    let mut rows = HashMap::new();
    let reservation = cache.reserve(positions);
    nodes.extend(
        reservation
            .hits
            .iter()
            .map(|(&position, bytes)| (position, Some(bytes.clone()))),
    );
    let has_rows = !keys.is_empty();
    for &position in &reservation.owned {
        keys.insert(encode_node_key(position));
    }
    let keys = keys.into_iter().collect::<Vec<_>>();
    if !keys.is_empty() {
        let refs = keys.iter().collect::<Vec<_>>();
        let budget = max_row_bytes.map(ResponseBudget::new);
        for chunk_refs in refs.chunks(MAX_GET_MANY_KEYS) {
            let batch_size = if has_rows {
                OPERATION_FRAME_ROWS as u32
            } else {
                u32::try_from(chunk_refs.len()).unwrap_or(u32::MAX)
            };
            if let Some(budget) = &budget {
                let mut stream = session.get_many(chunk_refs, batch_size).await?;
                while let Some(chunk) = stream.next_chunk().await? {
                    for (key, value) in chunk.entries {
                        if let Some(value) = value {
                            if budgeted_keys.is_none_or(|keys| keys.contains(&key)) {
                                budget.charge(value.len())?;
                            }
                            rows.insert(key, value);
                        }
                    }
                }
            } else {
                rows.extend(
                    session
                        .get_many(chunk_refs, batch_size)
                        .await?
                        .collect()
                        .await?,
                );
            }
        }
    }
    let mut positive = Vec::new();
    for &position in &reservation.owned {
        let bytes = rows.remove(&encode_node_key(position));
        if let Some(bytes) = &bytes {
            positive.push((position, bytes.clone()));
        }
        nodes.insert(position, bytes);
    }
    let pending = reservation.complete(positive);
    nodes.extend(
        pending
            .wait()
            .await
            .into_iter()
            .map(|(position, bytes)| (position, Some(bytes))),
    );

    // Read unresolved followers directly so replacement flights cannot keep delaying this request.
    let remaining = positions
        .iter()
        .copied()
        .filter(|position| !nodes.contains_key(position))
        .collect::<Vec<_>>();
    if !remaining.is_empty() {
        let keys = remaining
            .iter()
            .map(|&position| encode_node_key(position))
            .collect::<Vec<_>>();
        let refs = keys.iter().collect::<Vec<_>>();
        let mut fetched = HashMap::with_capacity(keys.len());
        for chunk_refs in refs.chunks(MAX_GET_MANY_KEYS) {
            let batch_size = u32::try_from(chunk_refs.len()).unwrap_or(u32::MAX);
            fetched.extend(
                session
                    .get_many(chunk_refs, batch_size)
                    .await?
                    .collect()
                    .await?,
            );
        }
        for (position, key) in remaining.into_iter().zip(keys) {
            nodes.insert(position, fetched.remove(&key));
        }
    }
    Ok((rows, nodes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::sha256::Digest;
    use commonware_storage::merkle::mmr;

    #[test]
    fn missing_and_malformed_nodes_follow_requested_order() {
        let positions = [0, 3, 8].map(Position::<mmr::Family>::new);
        for malformed in positions[..2].iter().copied() {
            let mut nodes = BTreeMap::from([
                (positions[0], None),
                (positions[1], None),
                (positions[2], Some(Bytes::from_static(&[0; 32]))),
            ]);
            nodes.insert(malformed, Some(Bytes::from_static(b"invalid")));
            let decoded = decode_nodes::<_, Digest>(&nodes, [positions[2]]).unwrap();
            assert_eq!(decoded[&positions[2]], Digest([0; 32]));
            assert!(decode_nodes::<_, Digest>(&nodes, []).unwrap().is_empty());
            let error = decode_nodes::<_, Digest>(&nodes, positions[..2].iter().copied())
                .unwrap_err()
                .to_string();
            let expected = if malformed == positions[0] {
                merkle::Error::<mmr::Family>::DataCorrupted(
                    "exoware-qmdb node digest has invalid length",
                )
            } else {
                merkle::Error::ElementPruned(positions[0])
            };
            assert!(error.contains(&expected.to_string()), "{error}");
        }
    }
}
