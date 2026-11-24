//! Verifying client for keyless QMDB.

use super::rpc::{OperationLogClient, OperationLogSubscription};
use crate::{
    proof::VerifiedOperationRange,
    service::proto::qmdb::v1::{GetOperationRangeRequest, SubscribeRequest},
    QmdbError,
};
use commonware_codec::{Encode, Read};
use commonware_cryptography::Hasher;
use commonware_storage::{
    merkle::{Family, Graftable, Location},
    qmdb::{keyless, value::ValueEncoding},
};
use connectrpc::client::{ClientConfig, ClientTransport};
use exoware_sdk::proto::PreferZstdHttpClient;
use http_body::Body;
use std::{fmt::Display, num::NonZeroU32};

/// Verifying client for a keyless-QMDB endpoint: the operation log.
pub struct Keyless<T, F, H, V, E>
where
    F: Family,
    E: ValueEncoding<Value = V>,
    keyless::Operation<F, E>: Read,
{
    operation_log: OperationLogClient<T, F, H, keyless::Operation<F, E>>,
}

impl<F, H, V, E> Keyless<PreferZstdHttpClient, F, H, V, E>
where
    F: Graftable,
    H: Hasher,
    E: ValueEncoding<Value = V>,
    keyless::Operation<F, E>: Encode + Read,
{
    pub fn plaintext(base: &str, op_cfg: <keyless::Operation<F, E> as Read>::Cfg) -> Self {
        Self::new(
            PreferZstdHttpClient::plaintext(),
            ClientConfig::new(base.parse().expect("qmdb uri")),
            op_cfg,
        )
    }
}

impl<T, F, H, V, E> Keyless<T, F, H, V, E>
where
    T: ClientTransport,
    <T::ResponseBody as Body>::Error: Display,
    F: Graftable,
    H: Hasher,
    E: ValueEncoding<Value = V>,
    keyless::Operation<F, E>: Encode + Read,
{
    pub fn new(
        transport: T,
        config: ClientConfig,
        op_cfg: <keyless::Operation<F, E> as Read>::Cfg,
    ) -> Self {
        Self {
            operation_log: OperationLogClient::new(transport, config, op_cfg),
        }
    }

    /// Verified contiguous operations `[start_location, start_location + max_locations)`,
    /// capped at `tip`.
    pub async fn operation_range(
        &self,
        tip: Location<F>,
        start_location: Location<F>,
        max_locations: NonZeroU32,
        min_sequence_number: Option<u64>,
        root: &H::Digest,
    ) -> Result<VerifiedOperationRange<H::Digest, keyless::Operation<F, E>, F>, QmdbError> {
        self.operation_log
            .get_operation_range(
                GetOperationRangeRequest {
                    tip: tip.as_u64(),
                    start_location: start_location.as_u64(),
                    max_locations: max_locations.get(),
                    min_sequence_number,
                    ..Default::default()
                },
                root,
            )
            .await
    }

    /// Subscribe to proof-carrying batches of the operation log.
    pub async fn subscribe(
        &self,
        request: SubscribeRequest,
    ) -> Result<OperationLogSubscription<T::ResponseBody, F, H, keyless::Operation<F, E>>, QmdbError>
    where
        T::ResponseBody: Unpin,
    {
        self.operation_log.subscribe(request).await
    }
}
