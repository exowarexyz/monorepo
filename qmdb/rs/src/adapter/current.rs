//! Current-state proof reads shared by the ordered and unordered adapters.

use crate::{
    adapter::{
        codec::{
            chunk_index_for_location, clear_below_floor, decode_current_boundary_metadata,
            decode_update_index_value_present, decode_update_location, encode_chunk_key,
            encode_current_meta_key, encode_node_key, encode_operation_key,
            encode_ops_root_witness_key, encode_presence_key, merkle_size_for_tip,
            op_count_for_tip, CurrentBoundaryMetadata,
        },
        core,
        operation_range::root,
        read_cache::{ReadCache, RootContext},
        storage::{
            get_many_rows, load_proof_nodes, tail_chunk, BitmapTail, ProofBitmap, ProofNodes,
        },
    },
    proof::{KeyValueProof, VerifiedKeyValue},
    QmdbError,
};
use bytes::Bytes;
use commonware_codec::{Copying, DecodeExt};
use commonware_cryptography::{Digest, Hasher};
use commonware_macros::boxed;
use commonware_storage::{
    merkle::{ElementPlan, Family, Graftable, Location, Position, RangePlan},
    qmdb::current::proof::{constant::OperationProof, required_chunks, OpsRootWitness, RangeProof},
};
use exoware_sdk::{keys::Key, RangeMode, ReadSession};
use futures::TryFutureExt;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// Current-state values fixed by one published batch boundary.
#[derive(Clone)]
pub(crate) struct CurrentTip<F: Family, D> {
    pub tip: Location<F>,
    /// Canonical current root.
    pub root: D,
    /// Bitmap chunks pruned at this tip.
    pub pruned_chunks: u64,
    /// Floor of the tip's commit, below which no operation is active.
    pub inactivity_floor: Location<F>,
    /// Operations-log root and its inactive peaks.
    pub ops: RootContext<D>,
    /// Bitmap chunks every proof at this tip reads.
    pub tail: BitmapTail,
}

/// The [`CurrentTip`] at `tip`, from `cache` or else loaded and cached.
/// Concurrent callers for one tip share a single load. `commit_floor`
/// decodes the operation at `tip`, which must be a commit, and returns
/// its inactivity floor.
pub(crate) async fn current_tip<F: Graftable, H: Hasher, const N: usize>(
    session: &ReadSession,
    cache: &Arc<ReadCache<F, H::Digest>>,
    tip: Location<F>,
    commit_floor: impl FnOnce(&[u8]) -> Result<Location<F>, QmdbError>,
) -> Result<CurrentTip<F, H::Digest>, QmdbError> {
    let (cached, _guard) = cache.current(tip).await;
    if let Some(cached) = cached {
        return Ok(cached);
    }
    let ops = cache.cached_context(tip);
    let current = load_current_tip::<F, H, N>(session, tip, ops, commit_floor).await?;
    cache.put_current(current.clone());
    Ok(current)
}

/// Load the [`CurrentTip`] at `tip` in one round of concurrent reads,
/// reading the ops root peaks only when `ops` is unknown.
async fn load_current_tip<F: Graftable, H: Hasher, const N: usize>(
    session: &ReadSession,
    tip: Location<F>,
    ops: Option<RootContext<H::Digest>>,
    commit_floor: impl FnOnce(&[u8]) -> Result<Location<F>, QmdbError>,
) -> Result<CurrentTip<F, H::Digest>, QmdbError> {
    // The presence, boundary metadata and commit rows share one batch. The
    // batch also reads the ops root peaks when the root context is not cached.
    let presence_key = encode_presence_key(tip);
    let meta_key = encode_current_meta_key(tip);
    let commit_key = encode_operation_key(tip);
    let peaks = match ops {
        Some(_) => Vec::new(),
        None => F::peaks(merkle_size_for_tip(tip)?)
            .map(|(position, _)| position)
            .collect::<Vec<_>>(),
    };
    let peak_keys = peaks
        .iter()
        .map(|&position| encode_node_key(position))
        .collect::<Vec<_>>();
    let keys = [&presence_key, &meta_key, &commit_key]
        .into_iter()
        .chain(&peak_keys)
        .collect::<Vec<_>>();

    // Tail chunks lie beyond the graftable prefix, so pruning cannot change
    // their indices. Their read can run alongside the metadata read.
    let leaves = op_count_for_tip(tip)?;
    let indices = required_chunks::<F, N>(leaves, leaves.as_u64(), 0, None)
        .map_err(crate::error::current_proof_error)?;
    let (mut rows, tail) = futures::try_join!(
        get_many_rows(session, &keys).map_err(QmdbError::from),
        load_chunk_rows::<F, N>(session, tip, indices),
    )?;

    // A tip exists only at a published batch boundary with stored metadata,
    // and the boundary's commit operation supplies the inactivity floor.
    if !rows.contains_key(&presence_key) {
        return Err(QmdbError::CurrentProofRequiresBatchBoundary { tip: tip.as_u64() });
    }
    let Some(meta) = rows.get(&meta_key) else {
        return Err(QmdbError::CurrentStateMissing { tip: tip.as_u64() });
    };
    let meta = decode_current_boundary_metadata::<H::Digest>(
        meta.as_ref(),
        format_args!("current boundary metadata at {tip}"),
    )?;
    let Some(commit) = rows.get(&commit_key) else {
        return Err(QmdbError::CorruptData(format!(
            "missing operation row at location {tip}"
        )));
    };
    let inactivity_floor = commit_floor(commit.as_ref())?;

    // The ops root depends on the inactivity floor through its inactive peaks.
    let ops = match ops {
        Some(ops) => ops,
        None => {
            let inactive_peaks = core::inactive_peaks(tip, inactivity_floor)?;
            let nodes = peaks
                .iter()
                .zip(&peak_keys)
                .map(|(&position, key)| (position, rows.remove(key)))
                .collect::<BTreeMap<Position<F>, Option<Bytes>>>();
            RootContext {
                root: root::<F, H>(&nodes, tip, inactive_peaks)?,
                inactive_peaks,
            }
        }
    };

    // Tail chunks are cleared below the floor before caching, as [`load_chunk`]
    // and [`load_chunks`] clear every other chunk.
    let tail = tail
        .into_iter()
        .map(|(index, mut chunk)| {
            clear_below_floor::<F, N>(&mut chunk, index, inactivity_floor);
            (index, Bytes::copy_from_slice(&chunk))
        })
        .collect();
    Ok(CurrentTip {
        tip,
        root: meta.root,
        pruned_chunks: meta.pruned_chunks,
        inactivity_floor,
        ops,
        tail,
    })
}

/// Bitmap chunk `index` at the tip, with bits below the floor cleared: the
/// cached tail chunk when it is one, else its latest version at or below the
/// tip.
async fn load_chunk<F: Family, D, const N: usize>(
    session: &ReadSession,
    tip: &CurrentTip<F, D>,
    index: u64,
) -> Result<[u8; N], QmdbError> {
    if let Some(chunk) = tip.tail.get(&index) {
        return tail_chunk(chunk);
    }
    let mut chunk = load_chunk_row::<F, N>(session, tip.tip, index).await?;
    clear_below_floor::<F, N>(&mut chunk, index, tip.inactivity_floor);
    Ok(chunk)
}

/// Store keys bounding every version of bitmap chunk `index` at or below `tip`.
fn chunk_row_bounds<F: Family>(index: u64, tip: Location<F>) -> (Key, Key) {
    (
        encode_chunk_key(index, Location::<F>::new(0)),
        encode_chunk_key(index, tip),
    )
}

/// Decode bitmap chunk `index` from `row`, its latest version at or below `tip`.
fn decode_chunk_row<F: Family, const N: usize>(
    tip: Location<F>,
    index: u64,
    row: Option<(Key, Bytes)>,
) -> Result<[u8; N], QmdbError> {
    let Some((_, bytes)) = row else {
        return Err(QmdbError::CorruptData(format!(
            "missing bitmap chunk {index} at tip {tip}"
        )));
    };
    <[u8; N]>::decode(Copying(bytes.as_ref()))
        .map_err(|e| QmdbError::CorruptData(format!("bitmap chunk {index} decode error: {e}")))
}

/// Bitmap chunk `index`, its latest version at or below `tip`.
#[boxed]
async fn load_chunk_row<F: Family, const N: usize>(
    session: &ReadSession,
    tip: Location<F>,
    index: u64,
) -> Result<[u8; N], QmdbError> {
    let (start, end) = chunk_row_bounds(index, tip);
    let rows = session
        .range_with_mode(&start, &end, 1, RangeMode::Reverse)
        .await?;
    decode_chunk_row(tip, index, rows.into_iter().next())
}

/// Each bitmap chunk in `indices` with its index, in order, at its latest
/// version at or below `tip`. [`core::load_last_rows`] reads them together.
async fn load_chunk_rows<F: Family, const N: usize>(
    session: &ReadSession,
    tip: Location<F>,
    indices: impl IntoIterator<Item = u64>,
) -> Result<Vec<(u64, [u8; N])>, QmdbError> {
    let indices = indices.into_iter().collect::<Vec<_>>();
    let bounds = indices.iter().map(|&index| chunk_row_bounds(index, tip));
    let rows = core::load_last_rows(session, bounds).await?;
    indices
        .into_iter()
        .zip(rows)
        .map(|(index, row)| Ok((index, decode_chunk_row(tip, index, row)?)))
        .collect()
}

/// Maximum bitmap chunks fetched concurrently with an operation range under a byte cap.
pub(crate) const EAGER_RANGE_CHUNKS: usize = 16;

/// Number of bitmap chunks covering `[start, end)`.
pub(crate) fn chunk_count_for_range<F: Family, const N: usize>(
    start: Location<F>,
    end: Location<F>,
) -> usize {
    if start >= end {
        return 0;
    }
    let first = chunk_index_for_location::<F, N>(start);
    let last = chunk_index_for_location::<F, N>(end - 1);
    usize::try_from(last - first)
        .unwrap_or(usize::MAX)
        .saturating_add(1)
}

/// Reserve framed bitmap chunk bytes and reject ranges whose minimum possible size exceeds
/// `max_response_bytes`, returning `(chunk_count, remaining_operation_budget)`.
pub(crate) fn range_operation_budget<F: Family, const N: usize>(
    start: Location<F>,
    end: Location<F>,
    max_response_bytes: Option<usize>,
) -> Result<(usize, Option<usize>), QmdbError> {
    let chunks = chunk_count_for_range::<F, N>(start, end);
    let Some(max_bytes) = max_response_bytes else {
        return Ok((chunks, None));
    };
    let op_count = usize::try_from((*end).saturating_sub(*start)).unwrap_or(usize::MAX);
    let chunk_bytes = chunks.saturating_mul(core::repeated_bytes_wire_len(N));
    let min_bytes = op_count
        .saturating_mul(core::repeated_bytes_wire_len(0))
        .saturating_add(chunk_bytes);
    if min_bytes > max_bytes {
        return Err(crate::error::response_too_large(min_bytes, max_bytes));
    }
    core::check_range_operation_count(op_count)?;
    Ok((chunks, Some(max_bytes - chunk_bytes)))
}

/// Bitmap chunks covering `[start, end)`, with bits below the floor cleared.
/// Chunks of the cached tail are not read again, and the others are read
/// together.
pub(crate) async fn load_chunks<F: Family, D, const N: usize>(
    session: &ReadSession,
    tip: &CurrentTip<F, D>,
    start: Location<F>,
    end: Location<F>,
) -> Result<Vec<[u8; N]>, QmdbError> {
    let first = chunk_index_for_location::<F, N>(start);
    let last = chunk_index_for_location::<F, N>(end - 1);
    let mut chunks = BTreeMap::new();
    let mut uncached = Vec::new();
    for index in first..=last {
        match tip.tail.get(&index) {
            Some(chunk) => {
                chunks.insert(index, tail_chunk(chunk)?);
            }
            None => uncached.push(index),
        }
    }
    for (index, mut chunk) in load_chunk_rows::<F, N>(session, tip.tip, uncached).await? {
        clear_below_floor::<F, N>(&mut chunk, index, tip.inactivity_floor);
        chunks.insert(index, chunk);
    }
    Ok(chunks.into_values().collect())
}

/// The operation row, bitmap chunks and proof nodes for a current proof of one
/// operation, read together by [`load_proof_reads`].
pub(crate) struct ProofReads<F: Family, const N: usize> {
    /// The proof's plan, which the reads cover and its build consumes.
    plan: ElementPlan<F>,
    /// The encoded operation at the plan's location.
    pub(crate) operation: Bytes,
    /// The tip's bitmap tail plus the operation's chunk when the tail lacks it.
    bitmap: ProofBitmap<N>,
    /// The proof node digests the plan's positions resolve to.
    nodes: ProofNodes<F>,
}

/// Location of `key`'s latest update at the tip. `row` is the key's latest
/// update row at the tip, or `None` when it has none. The update must hold a
/// value. An update that holds a value below the inactivity floor contradicts
/// the tip, so the index is corrupt.
pub(crate) fn active_location<F: Family, D>(
    tip: &CurrentTip<F, D>,
    key: &[u8],
    row: Option<(Key, Bytes)>,
) -> Result<Location<F>, QmdbError> {
    let Some((row_key, row_value)) = row else {
        return Err(QmdbError::KeyNotFound {
            tip: tip.tip.as_u64(),
            key: key.to_vec(),
        });
    };
    let location = decode_update_location(&row_key)?;
    if !decode_update_index_value_present(row_value.as_ref())? {
        return Err(QmdbError::KeyNotActive {
            tip: tip.tip.as_u64(),
            key: key.to_vec(),
        });
    }
    if location < tip.inactivity_floor {
        return Err(QmdbError::CorruptData(format!(
            "latest update at {location} holds a value below inactivity floor {}",
            tip.inactivity_floor
        )));
    }
    Ok(location)
}

/// Read everything a current proof of the operation at `location` needs in one
/// phase: its proof nodes as planned by commonware, with the operation row in
/// the first node batch, alongside any uncached bitmap chunk.
pub(crate) async fn load_proof_reads<F: Graftable, H: Hasher, const N: usize>(
    session: &ReadSession,
    cache: &Arc<ReadCache<F, H::Digest>>,
    tip: &CurrentTip<F, H::Digest>,
    location: Location<F>,
) -> Result<ProofReads<F, N>, QmdbError> {
    // Plan the proof and find the one chunk beyond the cached tail it may need,
    // so that chunk's read can join the node reads.
    let leaves = op_count_for_tip(tip.tip)?;
    let plan = ElementPlan::new(leaves, location).map_err(crate::error::merkle_error)?;
    let positions = plan.positions();
    let mut bitmap = ProofBitmap::new(tip.tip, tip.pruned_chunks, &tip.tail)?;
    let chunk_index = bitmap.chunk_to_prove(location)?;
    let operation_key = encode_operation_key(location);
    let ((mut rows, nodes), chunk) = futures::try_join!(
        load_proof_nodes::<F, H::Digest, N>(
            session,
            cache,
            tip.tip,
            tip.pruned_chunks,
            positions,
            BTreeSet::from([operation_key.clone()]),
        ),
        async {
            let Some(index) = chunk_index else {
                return Ok(None);
            };
            load_chunk::<F, H::Digest, N>(session, tip, index)
                .await
                .map(Some)
        },
    )?;

    // The operation row rides in the first node batch, and the loaded chunk
    // completes the bitmap so the proof build reads no storage.
    let Some(operation) = rows.remove(&operation_key) else {
        return Err(QmdbError::CorruptData(format!(
            "missing operation row at location {location}"
        )));
    };
    if let Some((index, chunk)) = chunk_index.zip(chunk) {
        bitmap.insert(index, chunk)?;
    }
    Ok(ProofReads {
        plan,
        operation,
        bitmap,
        nodes,
    })
}

/// The plan and proof nodes for a current range proof, read together by
/// [`load_range_reads`].
pub(crate) struct RangeReads<F: Family> {
    plan: RangePlan<F>,
    nodes: ProofNodes<F>,
}

/// The plan and proof nodes for the current range proof of `[start, end)`.
pub(crate) async fn load_range_reads<F: Graftable, H: Hasher, const N: usize>(
    session: &ReadSession,
    cache: &Arc<ReadCache<F, H::Digest>>,
    tip: &CurrentTip<F, H::Digest>,
    start: Location<F>,
    end: Location<F>,
) -> Result<RangeReads<F>, QmdbError> {
    let leaves = op_count_for_tip(tip.tip)?;
    let plan = RangePlan::new(leaves, start..end).map_err(crate::error::merkle_error)?;
    let (_, nodes) = load_proof_nodes::<F, H::Digest, N>(
        session,
        cache,
        tip.tip,
        tip.pruned_chunks,
        plan.positions(),
        BTreeSet::new(),
    )
    .await?;
    Ok(RangeReads { plan, nodes })
}

/// Current-state proof for the operation `reads` was loaded for, built from
/// `reads` alone.
pub(crate) fn operation_proof<F: Graftable, H: Hasher, const N: usize>(
    tip: &CurrentTip<F, H::Digest>,
    reads: ProofReads<F, N>,
) -> Result<OperationProof<F, H::Digest, N>, QmdbError> {
    let digests = reads
        .nodes
        .digests::<H, N>(tip.pruned_chunks, &reads.plan.positions())
        .map_err(crate::error::merkle_error)?;

    // [`load_proof_reads`] loaded every bitmap chunk and node the plan needs.
    OperationProof::build::<H>(
        &reads.bitmap,
        reads.plan,
        |position| digests.get(&position).copied(),
        tip.inactivity_floor,
        tip.ops.root,
    )
    .map_err(crate::error::current_proof_error)
}

/// Current-state range proof built from [`load_range_reads`].
pub(crate) fn range_proof<F: Graftable, H: Hasher, const N: usize>(
    tip: &CurrentTip<F, H::Digest>,
    reads: RangeReads<F>,
) -> Result<RangeProof<F, H::Digest>, QmdbError> {
    let status = ProofBitmap::new(tip.tip, tip.pruned_chunks, &tip.tail)?;
    let digests = reads
        .nodes
        .digests::<H, N>(tip.pruned_chunks, &reads.plan.positions())
        .map_err(crate::error::merkle_error)?;
    RangeProof::build::<H, N>(
        &status,
        reads.plan,
        |position| digests.get(&position).copied(),
        tip.inactivity_floor,
        tip.ops.root,
    )
    .map_err(crate::error::current_proof_error)
}

async fn load_current_boundary_metadata<F: Family, H: Hasher>(
    session: &ReadSession,
    location: Location<F>,
) -> Result<CurrentBoundaryMetadata<H::Digest>, QmdbError> {
    let Some(bytes) = session.get(&encode_current_meta_key(location)).await? else {
        return Err(QmdbError::CurrentStateMissing {
            tip: location.as_u64(),
        });
    };
    decode_current_boundary_metadata::<H::Digest>(
        bytes.as_ref(),
        format!("current boundary metadata at {location}"),
    )
}

pub(crate) async fn load_current_boundary_root<F: Family, H: Hasher>(
    session: &ReadSession,
    location: Location<F>,
) -> Result<H::Digest, QmdbError> {
    Ok(load_current_boundary_metadata::<F, H>(session, location)
        .await?
        .root)
}

pub(crate) async fn load_ops_root_witness<F: Graftable, H: Hasher>(
    session: &ReadSession,
    location: Location<F>,
) -> Result<Option<OpsRootWitness<F, H::Digest>>, QmdbError> {
    let Some(bytes) = session.get(&encode_ops_root_witness_key(location)).await? else {
        return Ok(None);
    };
    OpsRootWitness::<F, H::Digest>::decode(Copying(bytes.as_ref()))
        .map(Some)
        .map_err(|e| {
            QmdbError::CorruptData(format!(
                "current ops-root witness at {location} decode error: {e}"
            ))
        })
}

pub(crate) fn verified_key_value<D: Digest, Op, F: Graftable, const N: usize>(
    proof: KeyValueProof<D, Op, N, F>,
) -> VerifiedKeyValue<D, Op, F> {
    VerifiedKeyValue {
        root: proof.root,
        location: proof.proof.loc,
        operation: proof.operation,
    }
}
