use crate::{
    adapter::{
        core,
        operation_range::{load_operation_range_checkpoint, load_operations_multi_proof},
        read_cache::ReadCache,
    },
    error::QmdbError,
    proof::{
        MultiProofOperations, OperationRangeCheckpoint, RawBatchMultiProof, VerifiedOperationRange,
    },
    request::OperationLocations,
    PublishedWatermark,
};
use commonware_codec::{Codec, Copying, Decode, Encode, Read as CodecRead};
use commonware_cryptography::Hasher;
use commonware_storage::{
    merkle::{Family, Graftable, Location},
    qmdb::{
        keyless,
        value::{ValueEncoding, VariableEncoding},
    },
};
use exoware_sdk::{PrefixedStoreClient, ReadSession};
use std::{marker::PhantomData, sync::Arc};

pub struct Keyless<
    F: Family,
    H: Hasher,
    V: Codec + Send + Sync,
    E: ValueEncoding<Value = V> = VariableEncoding<V>,
> where
    keyless::Operation<F, E>: CodecRead,
{
    store: PrefixedStoreClient,
    publication: Arc<core::PublicationCache<F>>,
    op_cfg: <keyless::Operation<F, E> as CodecRead>::Cfg,
    read_cache: Arc<ReadCache<F, H::Digest>>,
    _marker: PhantomData<(F, H, E)>,
}

impl<F, H, V, E> Clone for Keyless<F, H, V, E>
where
    F: Family,
    H: Hasher,
    V: Codec + Send + Sync,
    E: ValueEncoding<Value = V>,
    keyless::Operation<F, E>: CodecRead,
{
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
            publication: self.publication.clone(),
            op_cfg: self.op_cfg.clone(),
            read_cache: self.read_cache.clone(),
            _marker: PhantomData,
        }
    }
}

impl<F, H, V, E> std::fmt::Debug for Keyless<F, H, V, E>
where
    F: Family,
    H: Hasher,
    V: Codec + Send + Sync,
    E: ValueEncoding<Value = V>,
    keyless::Operation<F, E>: CodecRead,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyless").finish_non_exhaustive()
    }
}

impl<F, H, V, E> Keyless<F, H, V, E>
where
    F: Graftable,
    H: Hasher,
    V: Codec + Clone + Send + Sync,
    E: ValueEncoding<Value = V>,
    keyless::Operation<F, E>: Encode + Decode + Clone,
{
    /// Read client for the Store namespace.
    pub fn new(
        store: PrefixedStoreClient,
        op_cfg: <keyless::Operation<F, E> as CodecRead>::Cfg,
    ) -> Self {
        Self {
            store,
            publication: Arc::new(core::PublicationCache::default()),
            op_cfg,
            read_cache: Arc::new(ReadCache::new()),
            _marker: PhantomData,
        }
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
        let op =
            keyless::Operation::<F, E>::decode_cfg(Copying(bytes), &self.op_cfg).map_err(|e| {
                QmdbError::CorruptData(format!(
                    "failed to decode keyless operation at location {location}: {e}"
                ))
            })?;
        let value: Option<&[u8]> = match &op {
            keyless::Operation::Append(value) => Some(value.as_ref()),
            keyless::Operation::Commit(Some(value), _) => Some(value.as_ref()),
            keyless::Operation::Commit(None, _) => None,
        };
        Ok(inspect(None, value))
    }

    /// Refresh publication evidence and return the greatest watermark observed by this client.
    pub async fn latest_published_watermark(&self) -> Result<Option<Location<F>>, QmdbError> {
        let session = ReadSession::fixed(self.store.clone(), None);
        self.publication.refresh(&session).await
    }

    /// Record a watermark published at `sequence`, as seen by a subscription.
    pub(crate) fn observe_published(&self, location: Location<F>, sequence: u64) {
        self.publication.observe(location, sequence);
    }

    pub(crate) async fn resolve_watermark(
        &self,
        watermark: Location<F>,
        min_sequence_number: Option<u64>,
    ) -> Result<PublishedWatermark<F>, QmdbError> {
        let session = ReadSession::fixed(self.store.clone(), min_sequence_number);
        self.publication.require(&session, watermark).await
    }

    pub async fn root_at(&self, watermark: Location<F>) -> Result<H::Digest, QmdbError> {
        let watermark = self.resolve_watermark(watermark, None).await?;
        let session = ReadSession::fixed(self.store.clone(), Some(watermark.sequence_number));
        let inactive_peaks =
            inactive_peaks_at::<F, V, E>(&session, watermark.location, &self.op_cfg).await?;
        core::compute_ops_root::<F, H>(&session, watermark.location, inactive_peaks).await
    }

    pub async fn get_at(
        &self,
        location: Location<F>,
        watermark: Location<F>,
    ) -> Result<Option<V>, QmdbError> {
        let watermark = self.resolve_watermark(watermark, None).await?;
        let session = ReadSession::fixed(self.store.clone(), Some(watermark.sequence_number));
        let count = watermark
            .location
            .checked_add(1)
            .ok_or_else(|| QmdbError::CorruptData("watermark overflow".to_string()))?;
        if location >= count {
            return Err(QmdbError::RangeStartOutOfBounds {
                start: location.as_u64(),
                count: count.as_u64(),
            });
        }
        let operation = core::load_operation_at::<F, keyless::Operation<F, E>>(
            &session,
            location,
            &self.op_cfg,
        )
        .await?;
        Ok(operation.into_value())
    }

    /// Operation-range checkpoint: the proof, pinned nodes, and encoded operations.
    pub async fn operation_range_checkpoint(
        &self,
        tip: Location<F>,
        start_location: Location<F>,
        max_locations: u32,
        min_sequence_number: Option<u64>,
    ) -> Result<OperationRangeCheckpoint<H::Digest, F>, QmdbError> {
        let watermark = self.resolve_watermark(tip, min_sequence_number).await?;
        self.operation_range_checkpoint_at(watermark, start_location, max_locations, None)
            .await
    }

    pub(crate) async fn operation_range_checkpoint_at(
        &self,
        watermark: PublishedWatermark<F>,
        start_location: Location<F>,
        max_locations: u32,
        max_response_bytes: Option<usize>,
    ) -> Result<OperationRangeCheckpoint<H::Digest, F>, QmdbError> {
        let session = ReadSession::fixed(self.store.clone(), Some(watermark.sequence_number));
        let watermark = watermark.location;
        let end = crate::proof::resolve_range_bounds(watermark, start_location, max_locations)?;
        let proof = load_operation_range_checkpoint::<F, H, _>(
            &session,
            &self.read_cache,
            watermark,
            start_location,
            end,
            false,
            max_response_bytes,
            |bytes| async move {
                let operation = core::decode_operation_at::<F, keyless::Operation<F, E>>(
                    bytes.as_ref(),
                    watermark,
                    &self.op_cfg,
                )?;
                inactive_peaks_from_operation::<F, V, E>(watermark, operation)
            },
        )
        .await?;
        Ok(proof)
    }

    /// Prove a nonempty set of strictly ascending operation locations at or below `tip`.
    /// `min_sequence_number` is the minimum Store sequence for the publication lookup.
    pub async fn operation_multi_proof(
        &self,
        tip: Location<F>,
        locations: &[Location<F>],
        min_sequence_number: Option<u64>,
    ) -> Result<RawBatchMultiProof<H::Digest, F>, QmdbError> {
        // Validate the request and Merkle family bounds before reading the Store.
        let requested = locations
            .iter()
            .map(|location| location.as_u64())
            .collect::<Vec<_>>();
        OperationLocations::with_max_leaves(tip.as_u64(), &requested, F::MAX_LEAVES.as_u64())?;

        // `min_sequence_number` bounds the publication lookup. Proof reads use
        // the observed publication sequence as their minimum.
        let watermark = self.resolve_watermark(tip, min_sequence_number).await?;
        self.multi_proof_at(watermark, MultiProofOperations::Read(locations), None)
            .await
    }

    /// Multi-proof at a published watermark, built from the same cached reads
    /// as [`Self::operation_range_checkpoint_at`].
    pub(crate) async fn multi_proof_at(
        &self,
        watermark: PublishedWatermark<F>,
        operations: MultiProofOperations<'_, F>,
        max_response_bytes: Option<usize>,
    ) -> Result<RawBatchMultiProof<H::Digest, F>, QmdbError> {
        let session = ReadSession::fixed(self.store.clone(), Some(watermark.sequence_number));
        let watermark = watermark.location;
        load_operations_multi_proof::<F, H, _>(
            &session,
            &self.read_cache,
            watermark,
            operations,
            false,
            max_response_bytes,
            |bytes| async move {
                let operation = core::decode_operation_at::<F, keyless::Operation<F, E>>(
                    bytes.as_ref(),
                    watermark,
                    &self.op_cfg,
                )?;
                inactive_peaks_from_operation::<F, V, E>(watermark, operation)
            },
        )
        .await
    }

    /// Verified contiguous range of operations.
    pub async fn operation_range(
        &self,
        tip: Location<F>,
        start_location: Location<F>,
        max_locations: u32,
        min_sequence_number: Option<u64>,
    ) -> Result<VerifiedOperationRange<H::Digest, keyless::Operation<F, E>, F>, QmdbError> {
        let checkpoint = self
            .operation_range_checkpoint(tip, start_location, max_locations, min_sequence_number)
            .await?;
        let operations = checkpoint
            .encoded_operations
            .iter()
            .enumerate()
            .map(|(offset, bytes)| {
                let location = checkpoint.start_location + offset as u64;
                keyless::Operation::<F, E>::decode_cfg(Copying(bytes.as_ref()), &self.op_cfg)
                    .map_err(|e| {
                        QmdbError::CorruptData(format!(
                            "failed to decode authenticated operation at location {location}: {e}"
                        ))
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(VerifiedOperationRange {
            tip: checkpoint.watermark,
            root: checkpoint.canonical_root::<H>(),
            start_location: checkpoint.start_location,
            operations,
        })
    }
}

async fn inactive_peaks_at<F, V, E>(
    session: &ReadSession,
    watermark: Location<F>,
    op_cfg: &<keyless::Operation<F, E> as CodecRead>::Cfg,
) -> Result<usize, QmdbError>
where
    F: Graftable,
    V: Codec + Clone + Send + Sync,
    E: ValueEncoding<Value = V>,
    keyless::Operation<F, E>: Decode,
{
    let operation =
        core::load_operation_at::<F, keyless::Operation<F, E>>(session, watermark, op_cfg).await?;
    inactive_peaks_from_operation::<F, V, E>(watermark, operation)
}

fn inactive_peaks_from_operation<F, V, E>(
    watermark: Location<F>,
    operation: keyless::Operation<F, E>,
) -> Result<usize, QmdbError>
where
    F: Graftable,
    V: Codec + Clone + Send + Sync,
    E: ValueEncoding<Value = V>,
{
    let keyless::Operation::Commit(_, floor) = operation else {
        return Err(QmdbError::CorruptData(format!(
            "keyless watermark {watermark} does not point at a Commit operation"
        )));
    };
    core::inactive_peaks(watermark, floor)
}
