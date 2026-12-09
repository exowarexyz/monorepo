//! Unordered QMDB services: operation log, current operation ranges, and
//! key lookups. Lookups prove hits only: unordered QMDB has no exclusion proofs,
//! so missing keys are omitted from `GetMany`.

use super::{
    CurrentOperationReader, CurrentOperationServer, KeyLookupReader, KeyLookupServer,
    OperationLogReader, OperationLogServer,
};
use crate::{
    adapter::Unordered,
    proof::{
        CurrentOperationRangeProofResult, MultiProofOperations, OperationRangeCheckpoint,
        RawBatchMultiProof, RawKeyValueProof,
    },
    service::proto::qmdb::v1::{
        CurrentOperationServiceServer, KeyLookupServiceServer, OperationLogServiceServer,
    },
    PublishedWatermark, QmdbError,
};
use commonware_codec::{Decode, Encode, Read};
use commonware_cryptography::Hasher;
use commonware_storage::{
    merkle::{Graftable, Location},
    qmdb::{any::unordered, operation::Key as QmdbKey, value::ValueEncoding},
};
use connectrpc::{Chain, ConnectRpcService};
use exoware_sdk::PrefixedStoreClient;
use std::{future::Future, sync::Arc};

impl<F, H, K, V, const N: usize, E> OperationLogReader for Unordered<F, H, K, V, N, E>
where
    F: Graftable,
    H: Hasher + Send + Sync + 'static,
    K: QmdbKey + commonware_codec::Codec + Send + Sync + 'static,
    V: commonware_codec::Codec + Clone + AsRef<[u8]> + Send + Sync + 'static,
    E: ValueEncoding<Value = V> + Send + Sync + 'static,
    unordered::Operation<F, K, E>: Encode + Decode,
{
    type Family = F;
    type Digest = H::Digest;

    fn inspect_operation_kv<T>(
        &self,
        location: Location<F>,
        bytes: &[u8],
        inspect: impl FnOnce(Option<&[u8]>, Option<&[u8]>) -> T,
    ) -> Result<T, QmdbError> {
        Self::inspect_operation_kv(self, location, bytes, inspect)
    }

    fn resolve_watermark(
        &self,
        watermark: Location<F>,
        min_sequence_number: Option<u64>,
    ) -> impl Future<Output = Result<PublishedWatermark<F>, QmdbError>> + Send {
        Self::resolve_watermark(self, watermark, min_sequence_number)
    }

    fn observe_published(&self, location: Location<F>, sequence: u64) {
        Self::observe_published(self, location, sequence)
    }

    fn operation_range_checkpoint_at(
        &self,
        watermark: PublishedWatermark<F>,
        start_location: Location<F>,
        max_locations: u32,
        max_response_bytes: Option<usize>,
    ) -> impl Future<Output = Result<OperationRangeCheckpoint<Self::Digest, F>, QmdbError>> + Send
    {
        Self::operation_range_checkpoint_at(
            self,
            watermark,
            start_location,
            max_locations,
            max_response_bytes,
        )
    }

    fn multi_proof_at(
        &self,
        watermark: PublishedWatermark<F>,
        operations: MultiProofOperations<'_, F>,
        max_response_bytes: Option<usize>,
    ) -> impl Future<Output = Result<RawBatchMultiProof<Self::Digest, F>, QmdbError>> + Send {
        Self::multi_proof_at(self, watermark, operations, max_response_bytes)
    }
}

impl<F, H, K, V, const N: usize, E> CurrentOperationReader<N> for Unordered<F, H, K, V, N, E>
where
    F: Graftable,
    H: Hasher + Send + Sync + 'static,
    K: QmdbKey + commonware_codec::Codec + Send + Sync + 'static,
    V: commonware_codec::Codec + Clone + AsRef<[u8]> + Send + Sync + 'static,
    E: ValueEncoding<Value = V> + Send + Sync + 'static,
    unordered::Operation<F, K, E>: Encode + Decode,
{
    type Family = F;
    type Digest = H::Digest;
    type Operation = unordered::Operation<F, K, E>;

    fn current_operation_range(
        &self,
        watermark: Location<F>,
        start_location: Location<F>,
        max_locations: u32,
        min_sequence_number: Option<u64>,
        max_response_bytes: Option<usize>,
    ) -> impl Future<
        Output = Result<
            CurrentOperationRangeProofResult<Self::Digest, Self::Operation, N, F>,
            QmdbError,
        >,
    > + Send {
        Self::current_operation_range_raw_bounded(
            self,
            watermark,
            start_location,
            max_locations,
            min_sequence_number,
            max_response_bytes,
        )
    }
}

impl<F, H, K, V, const N: usize, E> KeyLookupReader<N> for Unordered<F, H, K, V, N, E>
where
    F: Graftable,
    H: Hasher + Send + Sync + 'static,
    K: QmdbKey + commonware_codec::Codec + Send + Sync + 'static,
    V: commonware_codec::Codec + Clone + AsRef<[u8]> + Send + Sync + 'static,
    E: ValueEncoding<Value = V> + Send + Sync + 'static,
    unordered::Operation<F, K, E>: Encode + Decode,
{
    type Family = F;
    type Digest = H::Digest;
    type Key = K;
    type Operation = unordered::Operation<F, K, E>;
    type Lookup = RawKeyValueProof<H::Digest, unordered::Operation<F, K, E>, N, F>;

    fn key_value_proof(
        &self,
        tip: Location<F>,
        key: &K,
        min_sequence_number: Option<u64>,
    ) -> impl Future<Output = Result<RawKeyValueProof<Self::Digest, Self::Operation, N, F>, QmdbError>>
           + Send {
        Self::get_raw(self, tip, key.as_ref(), min_sequence_number)
    }

    fn key_lookup_proofs(
        &self,
        tip: Location<F>,
        keys: &[K],
        min_sequence_number: Option<u64>,
        max_response_bytes: Option<usize>,
    ) -> impl Future<Output = Result<Vec<Self::Lookup>, QmdbError>> + Send {
        Self::get_many_raw_bounded(self, tip, keys, min_sequence_number, max_response_bytes)
    }
}

/// Mount all unordered-QMDB services on one endpoint: key lookups (hits
/// only), current operation ranges, and the operation log.
pub fn unordered_stack<
    F: Graftable,
    H: Hasher + Send + Sync + 'static,
    K: QmdbKey + commonware_codec::Codec + Send + Sync + 'static,
    V: commonware_codec::Codec + Clone + AsRef<[u8]> + Send + Sync + 'static,
    const N: usize,
    E: ValueEncoding<Value = V> + Send + Sync + 'static,
>(
    raw_store: PrefixedStoreClient,
    op_cfg: <unordered::Operation<F, K, E> as Read>::Cfg,
    key_cfg: K::Cfg,
) -> ConnectRpcService<impl ::connectrpc::Dispatcher>
where
    unordered::Operation<F, K, E>: Encode + Decode,
{
    let reader = Arc::new(Unordered::<F, H, K, V, N, E>::new(
        raw_store.clone(),
        op_cfg,
    ));
    super::stack(Chain(
        KeyLookupServiceServer::new(KeyLookupServer::<_, N>::new(reader.clone(), key_cfg)),
        Chain(
            CurrentOperationServiceServer::new(CurrentOperationServer::<_, N>::new(reader.clone())),
            OperationLogServiceServer::new(OperationLogServer::new(reader, raw_store)),
        ),
    ))
}

/// Mount only the unordered-QMDB operation log.
pub fn unordered_operation_log_stack<
    F: Graftable,
    H: Hasher + Send + Sync + 'static,
    K: QmdbKey + commonware_codec::Codec + Send + Sync + 'static,
    V: commonware_codec::Codec + Clone + AsRef<[u8]> + Send + Sync + 'static,
    const N: usize,
    E: ValueEncoding<Value = V> + Send + Sync + 'static,
>(
    raw_store: PrefixedStoreClient,
    op_cfg: <unordered::Operation<F, K, E> as Read>::Cfg,
) -> ConnectRpcService<impl ::connectrpc::Dispatcher>
where
    unordered::Operation<F, K, E>: Encode + Decode,
{
    let reader = Arc::new(Unordered::<F, H, K, V, N, E>::new(
        raw_store.clone(),
        op_cfg,
    ));
    super::stack(OperationLogServiceServer::new(OperationLogServer::new(
        reader, raw_store,
    )))
}
