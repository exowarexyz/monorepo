use crate::{
    adapter::{
        codec::{
            decode_update_index_value_present, decode_update_location, decode_update_raw_key,
            encode_update_key, UPDATE_PREFIX,
        },
        core,
        current::{self, CurrentTip, ProofReads},
        operation_range::{load_operation_range_proof, load_operations_multi_proof},
        read_cache::ReadCache,
    },
    error::{error_key, QmdbError},
    proof::{
        CurrentOperationRangeProof, KeyExclusionProof, KeyLookupProof, KeyRangeProof,
        KeyValueProof, MultiProofOperations, OperationMultiProof, OperationRangeProof,
        VerifiedCurrentOperationRange, VerifiedKeyLookup, VerifiedKeyRange, VerifiedKeyValue,
        VerifiedOperationRange, VerifiedOperations,
    },
    request::{validate_key_range, OperationLocations},
    ResolvedTip, VersionedValue,
};
use bytes::Bytes;
use commonware_codec::{Codec, Copying, Decode, Encode};
use commonware_cryptography::Hasher;
use commonware_storage::{
    merkle::{Family, Graftable, Location},
    qmdb::{
        any::ordered,
        current::ordered::proof::constant::ExclusionProof,
        operation::{Key as QmdbKey, Operation as _},
        value::{ValueEncoding, VariableEncoding},
    },
};
use commonware_utils::range::contains_cyclic;
use exoware_sdk::{keys::Key, PrefixedStoreClient, RangeMode, ReadSession};
use std::sync::Arc;

/// Maximum number of entries in one key range proof request.
const MAX_RANGE_LIMIT: u32 = 1000;
/// Update-index rows in a walk's first request. An exclusion walk usually
/// reads the probed key's own overwritten or deleted versions and stops at
/// its neighbour's newest one.
const UPDATE_WALK_FIRST_PAGE_ROWS: usize = 128;
/// Factor by which each further request grows, so a long run of inactive keys
/// costs round trips logarithmic in its length.
const UPDATE_WALK_PAGE_GROWTH: usize = 8;
/// Largest walk request, the Store's row limit for one range frame.
const UPDATE_WALK_MAX_PAGE_ROWS: usize = 4096;

/// Reader for an ordered QMDB.
///
/// `K::Ord` must match the byte order of `K::as_ref()`. Commonware's ordered
/// index navigates keys by their bytes, and this reader scans its key-ordered
/// update index the same way.
pub struct Ordered<
    F: Family,
    H: Hasher,
    K: QmdbKey,
    V,
    const N: usize,
    E: ValueEncoding<Value = V> = VariableEncoding<V>,
> where
    ordered::Operation<F, K, E>: commonware_codec::Read,
{
    store: PrefixedStoreClient,
    publication: Arc<core::PublicationCache<F>>,
    op_cfg: <ordered::Operation<F, K, E> as commonware_codec::Read>::Cfg,
    key_cfg: K::Cfg,
    read_cache: Arc<ReadCache<F, H::Digest>>,
}

impl<F: Family, H: Hasher, K: QmdbKey, V, const N: usize, E: ValueEncoding<Value = V>> Clone
    for Ordered<F, H, K, V, N, E>
where
    ordered::Operation<F, K, E>: commonware_codec::Read,
{
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
            publication: self.publication.clone(),
            op_cfg: self.op_cfg.clone(),
            key_cfg: self.key_cfg.clone(),
            read_cache: self.read_cache.clone(),
        }
    }
}

impl<F: Family, H: Hasher, K: QmdbKey, V, const N: usize, E: ValueEncoding<Value = V>>
    std::fmt::Debug for Ordered<F, H, K, V, N, E>
where
    ordered::Operation<F, K, E>: commonware_codec::Read,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ordered").finish_non_exhaustive()
    }
}

impl<F, H, K, V, const N: usize, E> crate::adapter::core::LatestValueResolver<F, K, V>
    for Ordered<F, H, K, V, N, E>
where
    F: Graftable,
    H: Hasher,
    K: QmdbKey,
    V: Codec + Clone + Send + Sync,
    E: ValueEncoding<Value = V>,
    ordered::Operation<F, K, E>: Encode + Decode,
{
    fn resolve_latest_value(
        &self,
        location: Location<F>,
        requested_key: &[u8],
        op_bytes: &[u8],
    ) -> Result<VersionedValue<K, V, F>, QmdbError> {
        let (key, value) = match Self::decode_operation(&self.op_cfg, location, op_bytes)? {
            ordered::Operation::Update(update) => (update.key, Some(update.value)),
            ordered::Operation::Delete(key) => (key, None),
            ordered::Operation::Commit(_, _) => {
                return Err(QmdbError::CorruptData(format!(
                    "latest update row at {location} points to a commit operation"
                )));
            }
        };
        if key.as_ref() != requested_key {
            return Err(QmdbError::CorruptData(format!(
                "latest update row at {location} points to a different key"
            )));
        }
        Ok(VersionedValue {
            key,
            location,
            value,
        })
    }
}

impl<F, H, K, V, const N: usize, E> Ordered<F, H, K, V, N, E>
where
    F: Graftable,
    H: Hasher,
    K: QmdbKey,
    E: ValueEncoding<Value = V>,
    ordered::Operation<F, K, E>: commonware_codec::Read,
{
    /// Read client for the Store namespace.
    pub fn new(
        store: PrefixedStoreClient,
        op_cfg: <ordered::Operation<F, K, E> as commonware_codec::Read>::Cfg,
        key_cfg: K::Cfg,
    ) -> Self {
        Self {
            store,
            publication: Arc::new(core::PublicationCache::default()),
            op_cfg,
            key_cfg,
            read_cache: Arc::new(ReadCache::new()),
        }
    }
}

impl<F, H, K, V, const N: usize, E> Ordered<F, H, K, V, N, E>
where
    F: Graftable,
    H: Hasher,
    K: QmdbKey,
    V: Codec + Clone + Send + Sync,
    E: ValueEncoding<Value = V>,
    ordered::Operation<F, K, E>: Encode + Decode,
{
    /// Refresh the watermark evidence and return the greatest watermark observed by this client.
    pub async fn latest_published_watermark(&self) -> Result<Option<Location<F>>, QmdbError> {
        let session = ReadSession::fixed(self.store.clone(), None);
        self.publication.refresh(&session).await
    }

    /// Record a watermark published at `sequence`, as seen by a subscription.
    pub(crate) fn observe_published(&self, location: Location<F>, sequence: u64) {
        self.publication.observe(location, sequence);
    }

    pub(crate) async fn resolve_tip(
        &self,
        tip: Location<F>,
        min_sequence_number: Option<u64>,
    ) -> Result<ResolvedTip<F>, QmdbError> {
        let session = ReadSession::fixed(self.store.clone(), min_sequence_number);
        self.publication.require(&session, tip).await
    }

    /// Canonical root at `tip`, as the source database's `root()` returns
    /// it: the current root when current-state rows were uploaded for this
    /// boundary, otherwise the operations-log root.
    pub async fn root_at(
        &self,
        tip: Location<F>,
        min_sequence_number: Option<u64>,
    ) -> Result<H::Digest, QmdbError> {
        let resolved = self.resolve_tip(tip, min_sequence_number).await?;
        let session = ReadSession::fixed(self.store.clone(), Some(resolved.sequence_number));
        if current::load_ops_root_witness::<F, H>(&session, resolved.tip)
            .await?
            .is_some()
        {
            return current::load_current_boundary_root::<F, H>(&session, resolved.tip).await;
        }
        Self::compute_ops_root(&session, &self.op_cfg, resolved.tip).await
    }

    /// Operations-log root at `tip`, as the source database's `ops_root()`
    /// returns it.
    pub async fn ops_root_at(
        &self,
        tip: Location<F>,
        min_sequence_number: Option<u64>,
    ) -> Result<H::Digest, QmdbError> {
        let resolved = self.resolve_tip(tip, min_sequence_number).await?;
        let session = ReadSession::fixed(self.store.clone(), Some(resolved.sequence_number));
        Self::compute_ops_root(&session, &self.op_cfg, resolved.tip).await
    }

    /// Latest version of each key at or below `tip`, read from the update
    /// index without a proof, in request order.
    pub async fn get_many_at(
        &self,
        tip: Location<F>,
        keys: &[K],
        min_sequence_number: Option<u64>,
    ) -> Result<Vec<Option<VersionedValue<K, V, F>>>, QmdbError> {
        let resolved = self.resolve_tip(tip, min_sequence_number).await?;
        core::get_many_at(&self.store, keys, resolved, self).await
    }

    fn decode_operation(
        op_cfg: &<ordered::Operation<F, K, E> as commonware_codec::Read>::Cfg,
        location: Location<F>,
        bytes: &[u8],
    ) -> Result<ordered::Operation<F, K, E>, QmdbError> {
        ordered::Operation::<F, K, E>::decode_cfg(Copying(bytes), op_cfg).map_err(|e| {
            QmdbError::CorruptData(format!(
                "failed to decode qmdb operation at location {location}: {e}"
            ))
        })
    }

    pub(crate) fn decode_operation_bytes(
        &self,
        location: Location<F>,
        bytes: &[u8],
    ) -> Result<ordered::Operation<F, K, E>, QmdbError> {
        Self::decode_operation(&self.op_cfg, location, bytes)
    }

    pub(crate) fn inspect_operation_kv<T>(
        &self,
        location: Location<F>,
        bytes: &[u8],
        inspect: impl FnOnce(Option<&[u8]>, Option<&[u8]>) -> T,
    ) -> Result<T, QmdbError>
    where
        V: AsRef<[u8]>,
    {
        let op = Self::decode_operation(&self.op_cfg, location, bytes)?;
        let key = op.key().map(<K as AsRef<[u8]>>::as_ref);
        let value: Option<&[u8]> = match &op {
            ordered::Operation::Update(update) => Some(update.value.as_ref()),
            ordered::Operation::Commit(Some(value), _) => Some(value.as_ref()),
            ordered::Operation::Delete(_) | ordered::Operation::Commit(None, _) => None,
        };
        Ok(inspect(key, value))
    }

    /// Verified contiguous range of operations.
    pub async fn operation_range(
        &self,
        tip: Location<F>,
        start_location: Location<F>,
        max_locations: u32,
        min_sequence_number: Option<u64>,
    ) -> Result<VerifiedOperationRange<H::Digest, ordered::Operation<F, K, E>, F>, QmdbError> {
        let proof = self
            .operation_range_proof(tip, start_location, max_locations, min_sequence_number)
            .await?;
        let operations = proof
            .encoded_operations
            .iter()
            .enumerate()
            .map(|(offset, bytes)| {
                let location = proof.start_location + offset as u64;
                self.decode_operation_bytes(location, bytes)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(VerifiedOperationRange {
            tip: proof.tip,
            root: proof.canonical_root::<H>(),
            start_location: proof.start_location,
            operations,
        })
    }

    /// Verified operations at `locations` of `tip`, in request order.
    pub async fn operations(
        &self,
        tip: Location<F>,
        locations: &[Location<F>],
        min_sequence_number: Option<u64>,
    ) -> Result<VerifiedOperations<H::Digest, ordered::Operation<F, K, E>, F>, QmdbError> {
        let proof = self
            .operation_multi_proof(tip, locations, min_sequence_number)
            .await?;
        let root = proof.canonical_root::<H>();
        let operations = proof
            .encoded_operations
            .into_iter()
            .map(|(location, bytes)| Ok((location, self.decode_operation_bytes(location, &bytes)?)))
            .collect::<Result<Vec<_>, QmdbError>>()?;
        Ok(VerifiedOperations {
            tip: proof.tip,
            root,
            operations,
        })
    }

    /// Verified proof for a contiguous operation range, with the pinned nodes
    /// and encoded operations needed to verify and extend it.
    pub async fn operation_range_proof(
        &self,
        tip: Location<F>,
        start_location: Location<F>,
        max_locations: u32,
        min_sequence_number: Option<u64>,
    ) -> Result<OperationRangeProof<H::Digest, F>, QmdbError> {
        let resolved = self.resolve_tip(tip, min_sequence_number).await?;
        self.operation_range_proof_at(resolved, start_location, max_locations, None)
            .await
    }

    pub(crate) async fn operation_range_proof_at(
        &self,
        resolved: ResolvedTip<F>,
        start_location: Location<F>,
        max_locations: u32,
        max_response_bytes: Option<usize>,
    ) -> Result<OperationRangeProof<H::Digest, F>, QmdbError> {
        let session = ReadSession::fixed(self.store.clone(), Some(resolved.sequence_number));
        let tip = resolved.tip;
        let end = crate::proof::resolve_range_bounds(tip, start_location, max_locations)?;
        let session = &session;
        let proof = load_operation_range_proof::<F, H, _>(
            session,
            &self.read_cache,
            tip,
            start_location,
            end,
            true,
            max_response_bytes,
            |bytes| async move {
                let operation = Self::decode_operation(&self.op_cfg, tip, bytes.as_ref())?;
                let floor =
                    Self::load_ops_inactivity_floor_from(session, &self.op_cfg, tip, operation)
                        .await?;
                core::inactive_peaks(tip, floor)
            },
        )
        .await?;
        Ok(proof)
    }

    /// Prove a nonempty set of strictly ascending operation locations at or below `tip`.
    /// `min_sequence_number` is the minimum Store sequence for the watermark lookup.
    pub async fn operation_multi_proof(
        &self,
        tip: Location<F>,
        locations: &[Location<F>],
        min_sequence_number: Option<u64>,
    ) -> Result<OperationMultiProof<H::Digest, F>, QmdbError> {
        // Validate the request and Merkle family bounds before reading the Store.
        let requested = locations
            .iter()
            .map(|location| location.as_u64())
            .collect::<Vec<_>>();
        OperationLocations::with_max_leaves(tip.as_u64(), &requested, F::MAX_LEAVES.as_u64())?;

        let resolved = self.resolve_tip(tip, min_sequence_number).await?;
        self.operation_multi_proof_at(resolved, MultiProofOperations::Read(locations), None)
            .await
    }

    /// Multi-proof at a resolved tip, built from the same cached reads
    /// as [`Self::operation_range_proof_at`].
    pub(crate) async fn operation_multi_proof_at(
        &self,
        resolved: ResolvedTip<F>,
        operations: MultiProofOperations<'_, F>,
        max_response_bytes: Option<usize>,
    ) -> Result<OperationMultiProof<H::Digest, F>, QmdbError> {
        let session = ReadSession::fixed(self.store.clone(), Some(resolved.sequence_number));
        let tip = resolved.tip;
        let session = &session;
        load_operations_multi_proof::<F, H, _>(
            session,
            &self.read_cache,
            tip,
            operations,
            true,
            max_response_bytes,
            |bytes| async move {
                let operation = Self::decode_operation(&self.op_cfg, tip, bytes.as_ref())?;
                let floor =
                    Self::load_ops_inactivity_floor_from(session, &self.op_cfg, tip, operation)
                        .await?;
                core::inactive_peaks(tip, floor)
            },
        )
        .await
    }

    /// Verified current-state proof for a contiguous operation range.
    pub async fn current_operation_range_proof(
        &self,
        tip: Location<F>,
        start_location: Location<F>,
        max_locations: u32,
        min_sequence_number: Option<u64>,
    ) -> Result<CurrentOperationRangeProof<H::Digest, ordered::Operation<F, K, E>, N, F>, QmdbError>
    {
        self.current_operation_range_proof_bounded(
            tip,
            start_location,
            max_locations,
            min_sequence_number,
            None,
        )
        .await
    }

    pub(crate) async fn current_operation_range_proof_bounded(
        &self,
        tip: Location<F>,
        start_location: Location<F>,
        max_locations: u32,
        min_sequence_number: Option<u64>,
        max_response_bytes: Option<usize>,
    ) -> Result<CurrentOperationRangeProof<H::Digest, ordered::Operation<F, K, E>, N, F>, QmdbError>
    {
        let resolved = self.resolve_tip(tip, min_sequence_number).await?;
        let end = crate::proof::resolve_range_bounds(resolved.tip, start_location, max_locations)?;
        let (chunk_count, op_budget) =
            current::range_operation_budget::<F, N>(start_location, end, max_response_bytes)?;
        let session = ReadSession::fixed(self.store.clone(), Some(resolved.sequence_number));
        let tip = self.current_tip(&session, resolved.tip).await?;
        let (reads, operations, chunks) = if op_budget.is_some()
            && chunk_count > current::EAGER_RANGE_CHUNKS
        {
            let operations =
                Self::load_operation_range(&session, &self.op_cfg, start_location, end, op_budget)
                    .await?;
            let (reads, chunks) = futures::try_join!(
                current::load_range_reads::<F, H, N>(
                    &session,
                    &self.read_cache,
                    &tip,
                    start_location,
                    end
                ),
                current::load_chunks::<F, H::Digest, N>(&session, &tip, start_location, end),
            )?;
            (reads, operations, chunks)
        } else {
            futures::try_join!(
                current::load_range_reads::<F, H, N>(
                    &session,
                    &self.read_cache,
                    &tip,
                    start_location,
                    end
                ),
                Self::load_operation_range(&session, &self.op_cfg, start_location, end, op_budget,),
                current::load_chunks::<F, H::Digest, N>(&session, &tip, start_location, end),
            )?
        };
        let proof = current::range_proof::<F, H, N>(&tip, reads)?;
        let proof = CurrentOperationRangeProof {
            tip: resolved.tip,
            root: tip.root,
            start_location,
            proof,
            operations,
            chunks,
        };
        if !proof.verify::<H>() {
            return Err(QmdbError::ProofVerification {
                kind: crate::ProofKind::CurrentOperationRange,
            });
        }
        Ok(proof)
    }

    /// Verified contiguous range from the current-state variant (with bitmap chunks).
    pub async fn current_operation_range(
        &self,
        tip: Location<F>,
        start_location: Location<F>,
        max_locations: u32,
        min_sequence_number: Option<u64>,
    ) -> Result<
        VerifiedCurrentOperationRange<H::Digest, ordered::Operation<F, K, E>, N, F>,
        QmdbError,
    > {
        let proof = self
            .current_operation_range_proof(tip, start_location, max_locations, min_sequence_number)
            .await?;
        Ok(VerifiedCurrentOperationRange {
            tip: proof.tip,
            root: proof.root,
            start_location: proof.start_location,
            operations: proof.operations,
            chunks: proof.chunks,
        })
    }

    /// The [`CurrentTip`] at `tip`, which must be a published batch boundary.
    async fn current_tip(
        &self,
        session: &ReadSession,
        tip: Location<F>,
    ) -> Result<CurrentTip<F, H::Digest>, QmdbError> {
        current::current_tip::<F, H, N>(session, &self.read_cache, tip, |bytes| {
            match Self::decode_operation(&self.op_cfg, tip, bytes)? {
                ordered::Operation::Commit(_, floor) => Ok(floor),
                _ => Err(QmdbError::CorruptData(format!(
                    "expected Commit at tip {tip}"
                ))),
            }
        })
        .await
    }

    /// Rows and nodes for current proofs of `locations` at the tip, read together.
    async fn proof_reads(
        &self,
        session: &ReadSession,
        tip: &CurrentTip<F, H::Digest>,
        location: Location<F>,
    ) -> Result<ProofReads<F, N>, QmdbError> {
        current::load_proof_reads::<F, H, N>(session, &self.read_cache, tip, location).await
    }

    /// Current proof for `key`. `row` is its latest update row at the tip.
    async fn key_value_proof<Q: AsRef<[u8]>>(
        &self,
        session: &ReadSession,
        tip: &CurrentTip<F, H::Digest>,
        key: Q,
        row: Option<(Key, Bytes)>,
        budget: Option<&core::ResponseBudget>,
    ) -> Result<KeyValueProof<H::Digest, ordered::Operation<F, K, E>, N, F>, QmdbError> {
        let location = current::active_location(tip, key.as_ref(), row)?;
        let reads = self.proof_reads(session, tip, location).await?;
        Self::active_key_proof(&self.op_cfg, tip, reads, key, location, budget)
    }

    /// Current proof for `key`, active at the tip with its latest update at `location`.
    fn active_key_proof<Q: AsRef<[u8]>>(
        op_cfg: &<ordered::Operation<F, K, E> as commonware_codec::Read>::Cfg,
        current_tip: &CurrentTip<F, H::Digest>,
        reads: ProofReads<F, N>,
        key: Q,
        location: Location<F>,
        budget: Option<&core::ResponseBudget>,
    ) -> Result<KeyValueProof<H::Digest, ordered::Operation<F, K, E>, N, F>, QmdbError> {
        let tip = current_tip.tip;
        let operation = Self::decode_operation(op_cfg, location, &reads.operation)?;
        let ordered::Operation::Update(update) = &operation else {
            return Err(QmdbError::KeyNotActive {
                tip: tip.as_u64(),
                key: error_key(&key),
            });
        };
        if update.key.as_ref() != key.as_ref() {
            return Err(QmdbError::CorruptData(format!(
                "latest active ordered key row at {location} points to a different key"
            )));
        }
        if let Some(budget) = budget {
            budget.charge(reads.operation.len())?;
        }
        let proof = current::operation_proof::<F, H, N>(current_tip, reads)?;
        let proof = KeyValueProof {
            tip,
            root: current_tip.root,
            proof,
            operation,
        };
        if !proof.verify::<H>() {
            return Err(QmdbError::ProofVerification {
                kind: crate::ProofKind::KeyValue,
            });
        }
        Ok(proof)
    }

    async fn key_value_proof_at_tip<Q: AsRef<[u8]>>(
        &self,
        resolved: ResolvedTip<F>,
        key: Q,
    ) -> Result<KeyValueProof<H::Digest, ordered::Operation<F, K, E>, N, F>, QmdbError> {
        let session = ReadSession::fixed(self.store.clone(), Some(resolved.sequence_number));
        let tip = self.current_tip(&session, resolved.tip).await?;
        let row = core::load_latest_update_row(&session, tip.tip, key.as_ref()).await?;
        self.key_value_proof(&session, &tip, key, row, None).await
    }

    /// Verified current-state proof for a single key.
    pub async fn get_proof(
        &self,
        tip: Location<F>,
        key: &K,
        min_sequence_number: Option<u64>,
    ) -> Result<KeyValueProof<H::Digest, ordered::Operation<F, K, E>, N, F>, QmdbError> {
        let resolved = self.resolve_tip(tip, min_sequence_number).await?;
        self.key_value_proof_at_tip(resolved, key).await
    }

    /// Verified current-state value for a single key, with its proof checked
    /// and dropped. The returned `operation` is the matching `Update`. Its
    /// `next_key` is the value the proof was verified against.
    pub async fn get(
        &self,
        tip: Location<F>,
        key: &K,
        min_sequence_number: Option<u64>,
    ) -> Result<VerifiedKeyValue<H::Digest, ordered::Operation<F, K, E>, F>, QmdbError> {
        let proof = self.get_proof(tip, key, min_sequence_number).await?;
        Ok(current::verified_key_value(proof))
    }

    /// Verified current-state lookups for `keys`: a hit with its value proof,
    /// or a miss proven by exclusion, in request order.
    pub async fn get_many(
        &self,
        tip: Location<F>,
        keys: &[K],
        min_sequence_number: Option<u64>,
    ) -> Result<Vec<VerifiedKeyLookup<H::Digest, K, V, F, E>>, QmdbError> {
        let proofs = self.get_many_proofs(tip, keys, min_sequence_number).await?;
        Ok(proofs
            .into_iter()
            .map(|lookup| match lookup {
                KeyLookupProof::Hit(proof) => {
                    VerifiedKeyLookup::Hit(current::verified_key_value(proof))
                }
                KeyLookupProof::Miss(proof) => VerifiedKeyLookup::Miss {
                    root: proof.root,
                    key: proof.requested_key,
                },
            })
            .collect())
    }

    /// Verified ordered current-state range for `[start_key, end_key)`, at most
    /// `limit` entries.
    pub async fn get_range(
        &self,
        tip: Location<F>,
        start_key: K,
        end_key: Option<K>,
        limit: u32,
        min_sequence_number: Option<u64>,
    ) -> Result<VerifiedKeyRange<H::Digest, K, V, F, E>, QmdbError> {
        let proof = self
            .get_range_proof(
                tip,
                start_key.clone(),
                end_key.clone(),
                limit,
                min_sequence_number,
            )
            .await?;
        let start_successor = proof
            .start_proof
            .map(|start_proof| match start_proof.proof {
                ExclusionProof::KeyValue(_, update) => Some(update.next_key),
                ExclusionProof::Commit(_, _) => None,
            });
        let entries = proof
            .entries
            .into_iter()
            .map(current::verified_key_value)
            .collect::<Vec<_>>();
        let keys = entries
            .iter()
            .map(|entry| match &entry.operation {
                ordered::Operation::Update(update) => Ok((&update.key, &update.next_key)),
                _ => Err(QmdbError::CorruptData(
                    "key range entry is not an update".to_string(),
                )),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let next_start_key = validate_key_range(
            &start_key,
            end_key.as_ref(),
            limit,
            &keys,
            start_successor.flatten().as_ref(),
        )
        .map_err(QmdbError::RangeMismatch)?
        .cloned();
        Ok(VerifiedKeyRange {
            root: proof.root,
            entries,
            next_start_key,
        })
    }

    /// Visit keys of the key-ordered update index in `[start, end]`, in `mode`
    /// order, with each key's latest version at or below `tip` as
    /// `(raw key, location, value present)`. Stops when `visit` returns
    /// `false`, so a walk reads only up to the keys its caller needs. Index
    /// order is raw key byte order, which [`Ordered`] requires to match `K::Ord`.
    ///
    /// A key is visited as soon as its rows settle it, and later requests skip the rest of a
    /// settled key's rows. With `tip` at 5 and each row named by its key and location, the walk
    /// does this at each row:
    ///
    /// ```text
    /// forward   a2        a4        a7                    b3
    ///           hold a2   hold a4   above tip, visit a4   hold b3, visit it at the end
    ///
    /// reverse   b3        a7          a4         a2
    ///           visit b3  above tip   visit a4   skip
    /// ```
    ///
    /// The first page holds `first_page_rows` rows, raised to at least
    /// [`UPDATE_WALK_FIRST_PAGE_ROWS`]. Each later page is [`UPDATE_WALK_PAGE_GROWTH`] times
    /// larger, and no page exceeds [`UPDATE_WALK_MAX_PAGE_ROWS`], so the Store reads little past
    /// the row where `visit` stops.
    async fn walk_latest_updates(
        session: &ReadSession,
        start: &Key,
        end: &Key,
        mode: RangeMode,
        tip: Location<F>,
        first_page_rows: usize,
        mut visit: impl FnMut(Vec<u8>, Location<F>, bool) -> Result<bool, QmdbError>,
    ) -> Result<(), QmdbError> {
        let (mut start, mut end) = (start.clone(), end.clone());
        let mut page_rows =
            first_page_rows.clamp(UPDATE_WALK_FIRST_PAGE_ROWS, UPDATE_WALK_MAX_PAGE_ROWS);
        let mut last_row_key: Option<Key> = None;

        // Rows arrive grouped by key, with versions oldest first forward and newest first reverse.
        // A key's versions may span pages, so the settled and pending keys carry across them.
        let mut settled_raw_key: Option<Vec<u8>> = None;

        // Forward, the newest version at or below `tip` so far of the current key.
        let mut pending: Option<(Vec<u8>, Location<F>, bool)> = None;
        loop {
            let rows = session
                .range_with_mode(&start, &end, page_rows, mode)
                .await?;
            let exhausted = rows.len() < page_rows;
            // Each page after the first restarts at the previous page's last row, inclusive.
            let repeats_last_row = rows
                .first()
                .is_some_and(|(row_key, _)| last_row_key.as_ref() == Some(row_key));
            for (row_key, row_value) in rows.into_iter().skip(usize::from(repeats_last_row)) {
                let raw_key = decode_update_raw_key(&row_key)?;
                last_row_key = Some(row_key.clone());
                if settled_raw_key.as_ref() == Some(&raw_key) {
                    continue;
                }
                // Forward, a new key settles the pending one
                if let Some((pending_raw_key, location, value_present)) =
                    pending.take_if(|(pending_raw_key, _, _)| *pending_raw_key != raw_key)
                {
                    if !visit(pending_raw_key, location, value_present)? {
                        return Ok(());
                    }
                }
                let location = decode_update_location(&row_key)?;
                if location > tip {
                    // Forward, versions above `tip` follow every eligible one
                    if mode == RangeMode::Forward {
                        settled_raw_key = Some(raw_key);
                        if let Some((pending_raw_key, location, value_present)) = pending.take() {
                            if !visit(pending_raw_key, location, value_present)? {
                                return Ok(());
                            }
                        }
                    }
                    continue;
                }
                let value_present = decode_update_index_value_present(&row_value)?;
                match mode {
                    RangeMode::Forward => pending = Some((raw_key, location, value_present)),
                    RangeMode::Reverse => {
                        settled_raw_key = Some(raw_key.clone());
                        if !visit(raw_key, location, value_present)? {
                            return Ok(());
                        }
                    }
                }
            }
            let Some(last_row_key) = last_row_key.clone().filter(|_| !exhausted) else {
                break;
            };
            // Past a settled key, resume beyond its remaining versions
            let last_raw_key = decode_update_raw_key(&last_row_key)?;
            let last_key_settled = settled_raw_key.as_ref() == Some(&last_raw_key);
            match mode {
                RangeMode::Forward => {
                    start = if last_key_settled {
                        encode_update_key(&last_raw_key, Location::<F>::new(u64::MAX))?
                    } else {
                        last_row_key
                    };
                    if start > end {
                        break;
                    }
                }
                RangeMode::Reverse => {
                    end = if last_key_settled {
                        encode_update_key(&last_raw_key, Location::<F>::new(0))?
                    } else {
                        last_row_key
                    };
                    if end < start {
                        break;
                    }
                }
            }
            page_rows = page_rows
                .saturating_mul(UPDATE_WALK_PAGE_GROWTH)
                .min(UPDATE_WALK_MAX_PAGE_ROWS);
        }
        if let Some((pending_raw_key, location, value_present)) = pending {
            visit(pending_raw_key, location, value_present)?;
        }
        Ok(())
    }

    /// Greatest key active at `tip` in `[start, end]`, as `(raw key, location)`.
    /// Fails if `absent_key` is active, since an exclusion proof requires it not to be.
    async fn greatest_active_key(
        session: &ReadSession,
        start: &Key,
        end: &Key,
        tip: Location<F>,
        inactivity_floor: Location<F>,
        absent_key: &[u8],
    ) -> Result<Option<(Vec<u8>, Location<F>)>, QmdbError> {
        let mut found = None;
        Self::walk_latest_updates(
            session,
            start,
            end,
            RangeMode::Reverse,
            tip,
            UPDATE_WALK_FIRST_PAGE_ROWS,
            |raw_key, location, value_present| {
                if !value_present || location < inactivity_floor {
                    return Ok(true);
                }
                if raw_key == absent_key {
                    return Err(QmdbError::CorruptData(
                        "cannot build exclusion proof for active key".to_string(),
                    ));
                }
                found = Some((raw_key, location));
                Ok(false)
            },
        )
        .await?;
        Ok(found)
    }

    /// The active key whose span covers the inactive `key`, as `(raw key,
    /// location)`: the greatest active key below it or, when none is, the
    /// greatest active key overall, whose span wraps. `None` when no key is
    /// active.
    async fn covering_key(
        session: &ReadSession,
        tip: Location<F>,
        inactivity_floor: Location<F>,
        key: &K,
    ) -> Result<Option<(Vec<u8>, Location<F>)>, QmdbError> {
        let (index_start, index_end) = UPDATE_PREFIX.bounds();
        let through_key = encode_update_key(key.as_ref(), tip)?;
        let mut found = Self::greatest_active_key(
            session,
            &index_start,
            &through_key,
            tip,
            inactivity_floor,
            key.as_ref(),
        )
        .await?;
        if found.is_none() {
            // Nothing below `key` is active, so only keys above it can cover the wrap.
            let after_key = encode_update_key(key.as_ref(), Location::<F>::new(u64::MAX))?;
            found = Self::greatest_active_key(
                session,
                &after_key,
                &index_end,
                tip,
                inactivity_floor,
                key.as_ref(),
            )
            .await?;
        }
        Ok(found)
    }

    /// The update operation behind the active index entry `(key, location)`.
    fn active_update(
        op_cfg: &<ordered::Operation<F, K, E> as commonware_codec::Read>::Cfg,
        reads: &ProofReads<F, N>,
        key: &[u8],
        location: Location<F>,
    ) -> Result<ordered::Update<K, E>, QmdbError> {
        let operation = Self::decode_operation(op_cfg, location, &reads.operation)?;
        let ordered::Operation::Update(update) = operation else {
            return Err(QmdbError::CorruptData(format!(
                "latest active key row at {location} does not point to an update operation"
            )));
        };
        if update.key.as_ref() != key {
            return Err(QmdbError::CorruptData(format!(
                "active update key mismatch at {location}"
            )));
        }
        Ok(update)
    }

    /// The operation an exclusion proof of `key` proves: its covering key's
    /// update, or the tip's commit when no key is active.
    async fn exclusion_target(
        session: &ReadSession,
        tip: &CurrentTip<F, H::Digest>,
        key: &K,
    ) -> Result<ExclusionTarget<F>, QmdbError> {
        let covering = Self::covering_key(session, tip.tip, tip.inactivity_floor, key).await?;
        Ok(match covering {
            Some((key, location)) => ExclusionTarget::Covering { key, location },
            None => ExclusionTarget::Commit(tip.tip),
        })
    }

    async fn key_exclusion_proof(
        &self,
        session: &ReadSession,
        tip: &CurrentTip<F, H::Digest>,
        key: &K,
        budget: Option<&core::ResponseBudget>,
    ) -> Result<KeyExclusionProof<H::Digest, K, V, N, F, E>, QmdbError> {
        let target = Self::exclusion_target(session, tip, key).await?;
        let reads = self.proof_reads(session, tip, target.location()).await?;
        Self::exclusion_proof(&self.op_cfg, tip, reads, key, target, budget)
    }

    /// Exclusion proof of `key` against `target`, from `reads` covering it.
    fn exclusion_proof(
        op_cfg: &<ordered::Operation<F, K, E> as commonware_codec::Read>::Cfg,
        current_tip: &CurrentTip<F, H::Digest>,
        reads: ProofReads<F, N>,
        key: &K,
        target: ExclusionTarget<F>,
        budget: Option<&core::ResponseBudget>,
    ) -> Result<KeyExclusionProof<H::Digest, K, V, N, F, E>, QmdbError> {
        let tip = current_tip.tip;
        let proof = if let ExclusionTarget::Covering {
            key: active_key,
            location,
        } = target
        {
            let update = Self::active_update(op_cfg, &reads, &active_key, location)?;
            if !contains_cyclic(&update.key..&update.next_key, key) {
                return Err(QmdbError::CorruptData(format!(
                    "no ordered active-key span contains requested key {key:?}"
                )));
            }
            if let Some(budget) = budget {
                budget.charge(reads.operation.len())?;
            }
            let op_proof = current::operation_proof::<F, H, N>(current_tip, reads)?;
            ExclusionProof::KeyValue(op_proof, update)
        } else {
            let operation = Self::decode_operation(op_cfg, tip, &reads.operation)?;
            let ordered::Operation::Commit(value, floor) = operation else {
                return Err(QmdbError::CorruptData(format!(
                    "empty ordered exclusion proof expected Commit at tip {tip}"
                )));
            };
            if floor != tip {
                return Err(QmdbError::CorruptData(format!(
                    "empty ordered exclusion proof expected floor {tip}, got {floor}"
                )));
            }
            if let Some(budget) = budget {
                if value.is_some() {
                    budget.charge(reads.operation.len())?;
                }
            }
            let op_proof = current::operation_proof::<F, H, N>(current_tip, reads)?;
            ExclusionProof::Commit(op_proof, value)
        };

        let proof = KeyExclusionProof {
            tip,
            root: current_tip.root,
            requested_key: key.clone(),
            proof,
        };
        if !proof.verify::<H>() {
            return Err(QmdbError::ProofVerification {
                kind: crate::ProofKind::KeyExclusion,
            });
        }
        Ok(proof)
    }

    /// Verified current-state lookup proofs for explicit keys, preserving request order.
    pub async fn get_many_proofs(
        &self,
        tip: Location<F>,
        keys: &[K],
        min_sequence_number: Option<u64>,
    ) -> Result<Vec<KeyLookupProof<H::Digest, K, V, N, F, E>>, QmdbError> {
        self.get_many_proofs_bounded(tip, keys, min_sequence_number, None)
            .await
    }

    pub(crate) async fn get_many_proofs_bounded(
        &self,
        tip: Location<F>,
        keys: &[K],
        min_sequence_number: Option<u64>,
        max_response_bytes: Option<usize>,
    ) -> Result<Vec<KeyLookupProof<H::Digest, K, V, N, F, E>>, QmdbError> {
        core::validate_get_many_keys(keys)?;

        let resolved = self.resolve_tip(tip, min_sequence_number).await?;
        let session = ReadSession::fixed(self.store.clone(), Some(resolved.sequence_number));
        let tip = self.current_tip(&session, resolved.tip).await?;
        let rows = core::load_latest_update_rows(&session, tip.tip, keys).await?;
        let budget = max_response_bytes.map(core::ResponseBudget::new);

        // Keys are independent at a fixed session and tip, so prove them together.
        let located = keys.iter().zip(rows);
        core::try_join_bounded(located, async |(key, row)| {
            let proof = self.key_value_proof(&session, &tip, key.as_ref(), row, budget.as_ref());
            match proof.await {
                Ok(proof) => Ok(KeyLookupProof::Hit(proof)),
                Err(QmdbError::KeyNotFound { .. } | QmdbError::KeyNotActive { .. }) => self
                    .key_exclusion_proof(&session, &tip, key, budget.as_ref())
                    .await
                    .map(KeyLookupProof::Miss),
                Err(err) => Err(err),
            }
        })
        .await
    }

    /// Verified ordered current-state range proof for `[start_key, end_key)`.
    pub async fn get_range_proof(
        &self,
        tip: Location<F>,
        start_key: K,
        end_key: Option<K>,
        limit: u32,
        min_sequence_number: Option<u64>,
    ) -> Result<KeyRangeProof<H::Digest, K, V, N, F, E>, QmdbError> {
        self.get_range_proof_bounded(tip, start_key, end_key, limit, min_sequence_number, None)
            .await
    }

    pub(crate) async fn get_range_proof_bounded(
        &self,
        tip: Location<F>,
        start_key: K,
        end_key: Option<K>,
        limit: u32,
        min_sequence_number: Option<u64>,
        max_response_bytes: Option<usize>,
    ) -> Result<KeyRangeProof<H::Digest, K, V, N, F, E>, QmdbError> {
        if limit == 0 {
            return Err(QmdbError::InvalidRangeLength);
        }
        if limit > MAX_RANGE_LIMIT {
            return Err(QmdbError::RangeLimitTooLarge {
                limit,
                max: MAX_RANGE_LIMIT,
            });
        }
        if let Some(end) = end_key.as_ref() {
            if end <= &start_key {
                return Err(QmdbError::InvalidKeyRange {
                    start_key: error_key(&start_key),
                    end_key: error_key(end),
                });
            }
        }

        let resolved = self.resolve_tip(tip, min_sequence_number).await?;

        let session = ReadSession::fixed(self.store.clone(), Some(resolved.sequence_number));
        let tip = self.current_tip(&session, resolved.tip).await?;
        let start = encode_update_key(start_key.as_ref(), Location::<F>::new(0))?;

        // Keys at or past `end_key` that are written only above the tip never reach
        // `visit`, so bound the Store scan too. An end key too large to encode bounds nothing.
        let end = end_key
            .as_ref()
            .and_then(|end| encode_update_key(end.as_ref(), Location::<F>::new(0)).ok())
            .unwrap_or_else(|| UPDATE_PREFIX.bounds().1);
        let mut active = Vec::new();
        // Settling the `limit`th active key can take a row of the key after it.
        let first_page_rows = (limit as usize).saturating_add(1);
        Self::walk_latest_updates(
            &session,
            &start,
            &end,
            RangeMode::Forward,
            resolved.tip,
            first_page_rows,
            |raw_key, location, value_present| {
                if end_key
                    .as_ref()
                    .is_some_and(|end| raw_key.as_slice() >= end.as_ref())
                {
                    return Ok(false);
                }
                if value_present && location >= tip.inactivity_floor {
                    active.push((raw_key, location));
                }
                Ok(active.len() < limit as usize)
            },
        )
        .await?;

        let budget = max_response_bytes.map(core::ResponseBudget::new);

        // The walk found each entry's location, so entries skip the key lookup. The entry
        // proofs and the start proof need only the session and tip, so they run together.
        let entries = core::try_join_bounded(&active, async |(key, location)| {
            let reads = self.proof_reads(&session, &tip, *location).await?;
            Self::active_key_proof(
                &self.op_cfg,
                &tip,
                reads,
                key.as_slice(),
                *location,
                budget.as_ref(),
            )
        });
        let start_proof = async {
            // A start key the walk found needs no exclusion proof. Its entry's proof checks that
            // the operation holds that key.
            if active
                .first()
                .is_some_and(|(key, _)| key.as_slice() == start_key.as_ref())
            {
                return Ok(None);
            }
            self.key_exclusion_proof(&session, &tip, &start_key, budget.as_ref())
                .await
                .map(Some)
        };
        let (entries, start_proof) = futures::future::try_join(entries, start_proof).await?;

        Ok(KeyRangeProof {
            tip: resolved.tip,
            root: tip.root,
            entries,
            start_proof,
        })
    }

    async fn compute_ops_root(
        session: &ReadSession,
        op_cfg: &<ordered::Operation<F, K, E> as commonware_codec::Read>::Cfg,
        tip: Location<F>,
    ) -> Result<H::Digest, QmdbError> {
        let inactive_peaks = Self::ops_inactive_peaks_at(session, op_cfg, tip).await?;
        core::compute_ops_root::<F, H>(session, tip, inactive_peaks).await
    }

    async fn load_ops_inactivity_floor_at(
        session: &ReadSession,
        op_cfg: &<ordered::Operation<F, K, E> as commonware_codec::Read>::Cfg,
        tip: Location<F>,
    ) -> Result<Location<F>, QmdbError> {
        let operation = Self::load_operation_at(session, op_cfg, tip).await?;
        Self::load_ops_inactivity_floor_from(session, op_cfg, tip, operation).await
    }

    async fn load_ops_inactivity_floor_from(
        session: &ReadSession,
        op_cfg: &<ordered::Operation<F, K, E> as commonware_codec::Read>::Cfg,
        tip: Location<F>,
        mut operation: ordered::Operation<F, K, E>,
    ) -> Result<Location<F>, QmdbError> {
        let mut location = tip;
        loop {
            if let ordered::Operation::Commit(_, floor) = operation {
                return Ok(floor);
            }
            if *location == 0 {
                return Err(QmdbError::CorruptData(format!(
                    "no Commit found at or before tip {tip}"
                )));
            }
            location -= 1;
            operation = Self::load_operation_at(session, op_cfg, location).await?;
        }
    }

    async fn ops_inactive_peaks_at(
        session: &ReadSession,
        op_cfg: &<ordered::Operation<F, K, E> as commonware_codec::Read>::Cfg,
        tip: Location<F>,
    ) -> Result<usize, QmdbError> {
        let inactivity_floor = Self::load_ops_inactivity_floor_at(session, op_cfg, tip).await?;
        core::inactive_peaks(tip, inactivity_floor)
    }

    async fn load_operation_at(
        session: &ReadSession,
        op_cfg: &<ordered::Operation<F, K, E> as commonware_codec::Read>::Cfg,
        location: Location<F>,
    ) -> Result<ordered::Operation<F, K, E>, QmdbError> {
        let bytes = core::load_operation_bytes_at(session, location).await?;
        Self::decode_operation(op_cfg, location, &bytes)
    }

    async fn load_operation_range(
        session: &ReadSession,
        op_cfg: &<ordered::Operation<F, K, E> as commonware_codec::Read>::Cfg,
        start_location: Location<F>,
        end_location_exclusive: Location<F>,
        max_bytes: Option<usize>,
    ) -> Result<Vec<ordered::Operation<F, K, E>>, QmdbError> {
        core::load_operation_bytes_range(session, start_location, end_location_exclusive, max_bytes)
            .await?
            .into_iter()
            .enumerate()
            .map(|(offset, bytes)| {
                Self::decode_operation(op_cfg, start_location + offset as u64, &bytes)
            })
            .collect()
    }
}

/// The operation an ordered exclusion proof proves.
enum ExclusionTarget<F: Family> {
    /// The active key whose span covers the excluded key.
    Covering { key: Vec<u8>, location: Location<F> },
    /// The tip's commit, when no key is active.
    Commit(Location<F>),
}

impl<F: Family> ExclusionTarget<F> {
    const fn location(&self) -> Location<F> {
        match self {
            Self::Covering { location, .. } => *location,
            Self::Commit(location) => *location,
        }
    }
}
