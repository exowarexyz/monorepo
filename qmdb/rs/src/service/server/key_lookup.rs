//! `qmdb.v1.KeyLookupService`: current-state proofs for explicit keys.

pub(crate) use super::encode::LookupResult;
use super::{encode, qmdb_error_to_connect, MAX_CONNECTRPC_BODY_BYTES};
use crate::{
    proof::RawKeyValueProof,
    service::proto::qmdb::v1::{
        GetManyRequest, GetManyResponse, GetRequest, GetResponse, KeyLookupService,
    },
    QmdbError,
};
use commonware_codec::{Copying, Decode, Encode, Read};
use commonware_storage::merkle::{Graftable, Location};
use connectrpc::{ConnectError, PreEncoded, RequestContext as Context, ServiceRequest};
use std::{future::Future, sync::Arc};

/// Maximum keys in one `GetManyRequest`, matching `proto/qmdb/v1/key_lookup.proto`.
const MAX_GET_MANY_KEYS: usize = 1024;

/// Read capabilities needed by [`KeyLookupServer`].
pub(crate) trait KeyLookupReader<const N: usize>: Send + Sync + 'static {
    type Family: Graftable;
    type Digest: commonware_cryptography::Digest;
    type Key: Read + Send + Sync + 'static;
    type Operation: Encode;
    /// One `GetMany` result: ordered QMDB proves hits and misses, unordered
    /// QMDB proves hits only.
    type Lookup: LookupResult + Send;

    fn key_value_proof(
        &self,
        tip: Location<Self::Family>,
        key: &Self::Key,
        min_sequence_number: Option<u64>,
    ) -> impl Future<
        Output = Result<
            RawKeyValueProof<Self::Digest, Self::Operation, N, Self::Family>,
            QmdbError,
        >,
    > + Send;

    fn key_lookup_proofs(
        &self,
        tip: Location<Self::Family>,
        keys: &[Self::Key],
        min_sequence_number: Option<u64>,
        max_response_bytes: Option<usize>,
    ) -> impl Future<Output = Result<Vec<Self::Lookup>, QmdbError>> + Send;
}

/// `KeyLookupService` handler over any [`KeyLookupReader`].
pub(crate) struct KeyLookupServer<R: KeyLookupReader<N>, const N: usize> {
    reader: Arc<R>,
    key_cfg: Arc<<R::Key as Read>::Cfg>,
    max_response_bytes: usize,
}

impl<R: KeyLookupReader<N>, const N: usize> Clone for KeyLookupServer<R, N> {
    fn clone(&self) -> Self {
        Self {
            reader: self.reader.clone(),
            key_cfg: self.key_cfg.clone(),
            max_response_bytes: self.max_response_bytes,
        }
    }
}

impl<R: KeyLookupReader<N>, const N: usize> KeyLookupServer<R, N> {
    pub(crate) fn new(reader: Arc<R>, key_cfg: <R::Key as Read>::Cfg) -> Self {
        Self {
            reader,
            key_cfg: Arc::new(key_cfg),
            max_response_bytes: MAX_CONNECTRPC_BODY_BYTES,
        }
    }

    #[cfg(test)]
    pub(super) const fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }
}

pub(super) fn decode_key<K: Read>(bytes: &[u8], cfg: &K::Cfg) -> Result<K, ConnectError> {
    K::decode_cfg(Copying(bytes), cfg)
        .map_err(|error| ConnectError::invalid_argument(format!("invalid QMDB key: {error}")))
}

impl<R: KeyLookupReader<N>, const N: usize> KeyLookupService for KeyLookupServer<R, N> {
    fn get(
        &self,
        _ctx: Context,
        request: ServiceRequest<'_, GetRequest>,
    ) -> impl Future<Output = connectrpc::ServiceResult<PreEncoded<GetResponse>>> + Send {
        let reader = self.reader.clone();
        let key_cfg = self.key_cfg.clone();
        let max_response_bytes = self.max_response_bytes;
        async move {
            let key = decode_key::<R::Key>(request.key, &key_cfg)?;
            let proof = reader
                .key_value_proof(
                    Location::new(request.tip),
                    &key,
                    request.min_sequence_number,
                )
                .await
                .map_err(qmdb_error_to_connect)?;
            connectrpc::Response::ok(encode::get_response(&proof, max_response_bytes)?)
        }
    }

    fn get_many(
        &self,
        _ctx: Context,
        request: ServiceRequest<'_, GetManyRequest>,
    ) -> impl Future<Output = connectrpc::ServiceResult<PreEncoded<GetManyResponse>>> + Send {
        let reader = self.reader.clone();
        let key_cfg = self.key_cfg.clone();
        let max_response_bytes = self.max_response_bytes;
        async move {
            if request.keys.len() > MAX_GET_MANY_KEYS {
                return Err(ConnectError::invalid_argument(format!(
                    "get_many request has {} keys, exceeding limit of {MAX_GET_MANY_KEYS}",
                    request.keys.len()
                )));
            }
            let keys = request
                .keys
                .iter()
                .map(|key| decode_key::<R::Key>(key, &key_cfg))
                .collect::<Result<Vec<_>, _>>()?;
            let proofs = reader
                .key_lookup_proofs(
                    Location::new(request.tip),
                    &keys,
                    request.min_sequence_number,
                    Some(max_response_bytes),
                )
                .await
                .map_err(qmdb_error_to_connect)?;
            connectrpc::Response::ok(encode::get_many_response(&proofs, max_response_bytes)?)
        }
    }
}
