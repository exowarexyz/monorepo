//! Immutable QMDB services: the operation log only. Key reads are Rust
//! helpers on [`crate::adapter::Immutable`].

use super::{OperationLogReader, OperationLogServer};
use crate::{
    adapter::Immutable,
    proof::{MultiProofOperations, OperationMultiProof, OperationRangeProof},
    service::proto::qmdb::v1::OperationLogServiceServer,
    QmdbError, ResolvedTip,
};
use commonware_codec::{Decode, Read};
use commonware_cryptography::Hasher;
use commonware_storage::{
    merkle::{Graftable, Location},
    qmdb::{immutable, operation::Key as QmdbKey, value::ValueEncoding},
};
use connectrpc::ConnectRpcService;
use exoware_sdk::PrefixedStoreClient;
use std::{future::Future, num::NonZeroU32, sync::Arc};

impl<F, H, K, V, E> OperationLogReader for Immutable<F, H, K, V, E>
where
    F: Graftable,
    H: Hasher,
    K: QmdbKey,
    V: AsRef<[u8]> + 'static,
    E: ValueEncoding<Value = V>,
    immutable::Operation<F, K, E>: Decode,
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

    fn resolve_tip(
        &self,
        tip: Location<F>,
        min_sequence_number: Option<u64>,
    ) -> impl Future<Output = Result<ResolvedTip<F>, QmdbError>> + Send {
        Self::resolve_tip(self, tip, min_sequence_number)
    }

    fn observe_published(&self, location: Location<F>, sequence: u64) {
        Self::observe_published(self, location, sequence)
    }

    fn operation_range_proof_at(
        &self,
        resolved: ResolvedTip<F>,
        start_location: Location<F>,
        max_locations: NonZeroU32,
        max_response_bytes: Option<usize>,
    ) -> impl Future<Output = Result<OperationRangeProof<Self::Digest, F>, QmdbError>> + Send {
        Self::operation_range_proof_at(
            self,
            resolved,
            start_location,
            max_locations,
            max_response_bytes,
        )
    }

    fn operation_multi_proof_at(
        &self,
        resolved: ResolvedTip<F>,
        operations: MultiProofOperations<'_, F>,
        max_response_bytes: Option<usize>,
    ) -> impl Future<Output = Result<OperationMultiProof<Self::Digest, F>, QmdbError>> + Send {
        Self::operation_multi_proof_at(self, resolved, operations, max_response_bytes)
    }
}

/// Mount the immutable-QMDB operation log, the only service immutable QMDB serves.
pub fn immutable_operation_log_stack<
    F: Graftable,
    H: Hasher,
    K: QmdbKey,
    V: AsRef<[u8]> + 'static,
    E: ValueEncoding<Value = V>,
>(
    store: PrefixedStoreClient,
    op_cfg: <immutable::Operation<F, K, E> as Read>::Cfg,
) -> ConnectRpcService<impl ::connectrpc::Dispatcher>
where
    immutable::Operation<F, K, E>: Decode,
{
    let reader = Arc::new(Immutable::<F, H, K, V, E>::new(store.clone(), op_cfg));
    super::stack(OperationLogServiceServer::new(OperationLogServer::new(
        reader, store,
    )))
}
