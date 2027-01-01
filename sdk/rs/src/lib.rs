//! Store Rust SDK Client.
//!
//! Provides typed access to the store put/get/query APIs plus
//! HTTP health/readiness probes.
//!
//! ## Errors
//!
//! RPC failures surface as [`ClientError::Rpc`] carrying a native [`ConnectError`]. Use
//! [`ClientError::decoded_rpc_error`] (or [`decode_connect_error`] on a bare [`ConnectError`]) to
//! unpack protobuf `google.rpc` details (and `store.query.v1.Detail` on query RPC errors), not
//! string parsing.
//! Idempotent reads honor `google.rpc.RetryInfo` when deciding backoff (see `retry_delay_for_error`).

mod credential;
pub mod keys;
pub mod kv_codec;
pub mod limits;
pub mod proto;
pub mod prune_policy;
#[cfg(test)]
mod put_retry_tests;
#[cfg(test)]
mod read_session_log_tests;
pub mod retention;
pub mod selector;
pub mod stream_filter;
pub use credential::API_KEY_ENV;
pub use keys::{Key, KeyMut, KeyValidationError, Prefix, PrefixError, Value, MAX_KEY_LEN};
pub use proto::*;
extern crate self as exoware_proto;

use crate::proto::{
    transport::{
        BalancedHttp2Config as ProtoBalancedHttp2Config,
        BalancedHttp2Transport as ProtoBalancedHttp2Transport,
        ErasedClientTransport as ProtoErasedClientTransport,
        ErasedResponseBody as ProtoErasedResponseBody, DEFAULT_REQUEST_TIMEOUT,
    },
    zstd_codec::ZstdCodec,
};
use bytes::Bytes;
use connectrpc::client::{ClientConfig, ServerStream as ConnectServerStream};
pub use connectrpc::{ConnectError, ErrorCode};
use credential::{client_error_from_connect, ApiKey, Credential, UnusableEnvKey};
use exoware_proto::{
    connect_compression_registry as proto_connect_compression_registry,
    decode_connect_error as proto_decode_connect_error,
    ingest::ServiceClient as IngestServiceClient,
    log::ingest::v1::PutRequest as ProtoPutRequest,
    prune::ServiceClient as PruneServiceClient,
    query as proto_query,
    query::ServiceClient as QueryServiceClient,
    store::{
        prune::v1::PruneRequest as ProtoPruneRequest,
        query::v1::{
            GetManyRequest as ProtoGetManyRequest, GetRequest as ProtoGetRequest,
            RangeManyRange as ProtoRangeManyRange, RangeManyRequest as ProtoRangeManyRequest,
            RangeRequest as ProtoRangeRequest, ReduceManyRange as ProtoReduceManyRange,
            ReduceManyRequest as ProtoReduceManyRequest, ReduceRequest as ProtoWireReduceRequest,
        },
    },
    to_domain_reduce_response as proto_to_domain_reduce_response,
    to_proto_reduce_params as proto_to_proto_reduce_params,
    PreferZstdHttpClient as ProtoPreferZstdHttpClient,
    RangeReduceParams as DomainRangeReduceParams,
};
use futures::{future::BoxFuture, stream::BoxStream, StreamExt};
use keys::is_valid_key_size;
use kv_codec::{KvExpr, KvFieldRef, KvReducedValue};
use limits::{
    put_entry_encoded_len, PutTooLarge, INGEST_ADMISSION_EXHAUSTED_REASON, INGEST_ERROR_DOMAIN,
    MAX_RESPONSE_ELEMENT_MEMORY_BYTES, MAX_RESPONSE_MESSAGE_BYTES, PUT_TOO_LARGE_REASON,
};
use rand::RngExt as _;
use rustls_platform_verifier::ConfigVerifierExt;
use std::{
    collections::HashMap,
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

const DEFAULT_RETRY_MAX_ATTEMPTS: NonZeroUsize = NonZeroUsize::new(3).unwrap();
const DEFAULT_RETRY_INITIAL_BACKOFF_MS: u64 = 100;
const DEFAULT_RETRY_MAX_BACKOFF_MS: u64 = 2_000;

/// Converts caller-provided write values into the byte owner stored by
/// [`StoreWriteBatch`].
pub trait IntoStoreWriteValue {
    fn into_store_write_value(self) -> Bytes;
}

impl IntoStoreWriteValue for Bytes {
    fn into_store_write_value(self) -> Bytes {
        self
    }
}

impl IntoStoreWriteValue for &Bytes {
    fn into_store_write_value(self) -> Bytes {
        self.clone()
    }
}

impl IntoStoreWriteValue for Vec<u8> {
    fn into_store_write_value(self) -> Bytes {
        self.into()
    }
}

impl IntoStoreWriteValue for &Vec<u8> {
    fn into_store_write_value(self) -> Bytes {
        Bytes::copy_from_slice(self)
    }
}

impl IntoStoreWriteValue for &[u8] {
    fn into_store_write_value(self) -> Bytes {
        Bytes::copy_from_slice(self)
    }
}

impl<const N: usize> IntoStoreWriteValue for &[u8; N] {
    fn into_store_write_value(self) -> Bytes {
        Bytes::copy_from_slice(self)
    }
}

/// Codec used to compress **outgoing** RPC request bodies when compression applies.
///
/// Request compression is disabled by default because large ingest batches are
/// often CPU-bound before they are network-bound. Use [`Zstd`](Self::Zstd) when
/// upload bandwidth matters more than client CPU. Response decompression
/// still follows [`PreferZstdHttpClient`] and the shared
/// [`connect_compression_registry`].
///
/// To drive this from configuration or environment variables, map your setting to this enum and
/// pass it to [`StoreClientBuilder::connect_request_compression`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConnectRequestCompression {
    /// Do not compress outgoing request bodies.
    #[default]
    None,
    /// Zstd request compression using the library's native level semantics.
    Zstd { level: i32 },
}

impl ConnectRequestCompression {
    const fn wire_name(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Zstd { .. } => Some("zstd"),
        }
    }
}

/// Store client defaults: [`connect_compression_registry`] for codecs;
/// [`PreferZstdHttpClient`] reorders the request's accepted encodings to `zstd, gzip`.
///
/// Request body compression uses [`ConnectRequestCompression`] (default none);
/// connectrpc only supports one request encoding per config (see
/// [`ConnectRequestCompression`]).
fn store_connect_client_config(
    base_uri: http::Uri,
    request_compression: ConnectRequestCompression,
    timeout: Option<Duration>,
) -> ClientConfig {
    let mut compression = proto_connect_compression_registry();
    if let ConnectRequestCompression::Zstd { level } = request_compression {
        compression = compression.register(ZstdCodec::with_level(level));
    }

    let config = ClientConfig::new(base_uri)
        .with_compression(compression)
        .with_default_max_message_size(MAX_RESPONSE_MESSAGE_BYTES)
        .with_default_element_memory_limit(MAX_RESPONSE_ELEMENT_MEMORY_BYTES);
    let config = match timeout {
        Some(timeout) => config.with_default_timeout(timeout),
        None => config,
    };
    match request_compression.wire_name() {
        Some(name) => config.compress_requests(name),
        None => config,
    }
}

/// Store client error.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("RPC error ({0})")]
    Rpc(Box<ConnectError>),
    #[error("store key prefix error: {0}")]
    Prefix(#[from] StoreKeyPrefixError),
    #[error("invalid key length: expected {expected}, got {got}")]
    InvalidKeyLength { expected: usize, got: usize },
    #[error("wire format error: {0}")]
    WireFormat(String),
}

impl ClientError {
    pub fn rpc_error(&self) -> Option<&ConnectError> {
        match self {
            Self::Rpc(err) => Some(err.as_ref()),
            _ => None,
        }
    }

    pub fn rpc_code(&self) -> Option<ErrorCode> {
        self.rpc_error().map(|err| err.code)
    }

    pub fn decoded_rpc_error(
        &self,
    ) -> Result<Option<exoware_proto::DecodedConnectError>, buffa::DecodeError> {
        self.rpc_error().map(proto_decode_connect_error).transpose()
    }

    /// Decode an ingest size rejection while retaining the original RPC error.
    ///
    /// Returns `None` for unrelated errors or malformed details.
    pub fn put_too_large(&self) -> Option<PutTooLarge> {
        let decoded = self.decoded_rpc_error().ok()??;
        let info = decoded.error_info?;
        if decoded.code != ErrorCode::InvalidArgument
            || info.domain != INGEST_ERROR_DOMAIN
            || info.reason != PUT_TOO_LARGE_REASON
        {
            return None;
        }
        Some(PutTooLarge {
            entries: info.metadata.get("entries")?.parse().ok()?,
            max_entries: info.metadata.get("max_entries")?.parse().ok()?,
        })
    }
}

/// Errors returned by [`StoreKeyPrefix`] when a logical key cannot be mapped
/// into the prefixed physical keyspace.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreKeyPrefixError {
    #[error("key does not belong to this store prefix")]
    PrefixMismatch,
    #[error("key offset {offset} plus store prefix shift {shift} exceeds u16")]
    KeyOffsetOverflow { offset: u16, shift: u16 },
    #[error("key prefix error: {0}")]
    Prefix(#[from] PrefixError),
}

/// A client-side namespace layered over raw Store keys.
///
/// The prefix prepends a fixed byte string to each physical Store key and
/// stores the caller's logical key in the remaining bytes. QMDB, SQL, and
/// other higher-level instances continue to build their own logical keys as
/// before. A [`PrefixedStoreClient`] maps those keys on the wire and maps
/// returned keys back before callers see them.
///
/// It wraps the general key codec [`Prefix`] to add what a Store client
/// needs: logical range encoding, next-key search, selector scoping, and
/// [`StoreKeyPrefixError`] failures.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StoreKeyPrefix {
    inner: Prefix,
}

impl StoreKeyPrefix {
    pub fn new(prefix: impl Into<Bytes>) -> Result<Self, StoreKeyPrefixError> {
        Ok(Self {
            inner: Prefix::new(prefix)?,
        })
    }

    /// The zero-width identity prefix: maps every logical key to itself, so
    /// encode/decode/range/match are all no-ops and keys pass through
    /// un-namespaced.
    pub const fn identity() -> Self {
        Self {
            inner: Prefix::identity(),
        }
    }

    /// The raw prefix bytes.
    #[inline]
    pub const fn prefix(&self) -> &Bytes {
        self.inner.as_bytes()
    }

    /// True when `key` starts with this prefix. The identity prefix matches
    /// every key.
    #[inline]
    pub fn matches(&self, key: &[u8]) -> bool {
        self.inner.matches(key)
    }

    /// Maximum logical key bytes available under this prefix.
    #[inline]
    pub const fn max_logical_key_len(&self) -> usize {
        self.inner.max_payload_len()
    }

    /// Encode a logical key into the physical Store keyspace. The identity
    /// prefix returns a refcount-only clone of `key`.
    pub fn encode_key(&self, key: &Key) -> Result<Key, StoreKeyPrefixError> {
        Ok(self.inner.encode_key(key)?)
    }

    /// Decode a physical Store key back into the logical keyspace as a
    /// zero-copy slice of `key`'s backing storage.
    pub fn decode_key(&self, key: &Key) -> Result<Key, StoreKeyPrefixError> {
        self.inner
            .strip(key)
            .map_err(|_| StoreKeyPrefixError::PrefixMismatch)
    }

    /// Return the smallest valid logical key strictly greater than `key`, or
    /// `None` when no later key remains under this prefix.
    pub fn next_key(&self, key: &Key) -> Result<Option<Key>, StoreKeyPrefixError> {
        let physical = self.encode_key(key)?;
        Ok(crate::keys::next_key(&physical).and_then(|next| self.decode_key(&next).ok()))
    }

    /// Return the greatest valid logical key strictly less than `key`, or
    /// `None` when no earlier key remains under this prefix.
    pub fn previous_key(&self, key: &Key) -> Result<Option<Key>, StoreKeyPrefixError> {
        let physical = self.encode_key(key)?;
        Ok(crate::keys::previous_key(&physical).and_then(|prev| self.decode_key(&prev).ok()))
    }

    /// Encode an inclusive logical range into the physical Store keyspace.
    ///
    /// Empty `end` means unbounded in the logical keyspace and is narrowed to
    /// this prefix's physical upper bound. Long logical upper bounds are
    /// clamped to the maximum logical key length representable under this
    /// prefix; this keeps scans over full-width prefix bounds (whose upper
    /// bound is intentionally `MAX_KEY_LEN` bytes) working.
    pub fn encode_range(&self, start: &Key, end: &Key) -> Result<(Key, Key), StoreKeyPrefixError> {
        let start = self.encode_key(start)?;
        let end = if end.is_empty() {
            self.inner.bounds().1
        } else {
            let max_len = self.max_logical_key_len();
            if end.len() > max_len {
                self.encode_key(&end.slice(..max_len))?
            } else {
                self.encode_key(end)?
            }
        };
        Ok((start, end))
    }

    fn prefix_selector(
        &self,
        selector: &crate::selector::Selector,
    ) -> Result<crate::selector::Selector, StoreKeyPrefixError> {
        let prefix = self.inner.join(&Prefix::new(selector.prefix.clone())?)?;
        Ok(crate::selector::Selector {
            prefix: prefix.as_bytes().clone(),
            payload_regex: selector.payload_regex.clone(),
        })
    }
}

/// A physical [`StoreClient`] paired with a [`StoreKeyPrefix`] that namespaces
/// every key on the wire. Build one with [`StoreClient::prefixed`], or with
/// [`StoreClient::unprefixed`] for the zero-width [`StoreKeyPrefix::identity`].
#[derive(Clone, Debug)]
pub struct PrefixedStoreClient {
    client: StoreClient,
    prefix: StoreKeyPrefix,
}

impl PrefixedStoreClient {
    const fn new(client: StoreClient, prefix: StoreKeyPrefix) -> Self {
        Self { client, prefix }
    }

    /// The configured key prefix.
    pub const fn key_prefix(&self) -> &StoreKeyPrefix {
        &self.prefix
    }

    /// Borrow the underlying physical transport. Operations performed directly
    /// on it are *not* namespaced; prefer the methods on this type.
    pub const fn client(&self) -> &StoreClient {
        &self.client
    }

    // --- key translation -----------------------------------------------------

    /// Encode a logical key as it will appear in the physical Store.
    pub fn encode_store_key(&self, key: &Key) -> Result<Key, ClientError> {
        Ok(self.prefix.encode_key(key)?)
    }

    /// Decode a physical Store key into this client's logical keyspace.
    pub fn decode_store_key(&self, key: &Key) -> Result<Key, ClientError> {
        Ok(self.prefix.decode_key(key)?)
    }

    fn encode_store_range(&self, start: &Key, end: &Key) -> Result<(Key, Key), ClientError> {
        Ok(self.prefix.encode_range(start, end)?)
    }

    fn prefix_prune_policies(
        &self,
        policies: &[crate::prune_policy::PrunePolicy],
    ) -> Result<Vec<crate::prune_policy::PrunePolicy>, ClientError> {
        policies
            .iter()
            .map(|policy| {
                use crate::prune_policy::PrunePolicy;
                let mut scope = policy.scope.clone();
                scope.selector = self.prefix.prefix_selector(&scope.selector)?;
                Ok(PrunePolicy {
                    scope,
                    retain: policy.retain.clone(),
                })
            })
            .collect::<Result<Vec<_>, StoreKeyPrefixError>>()
            .map_err(ClientError::from)
    }

    fn prefix_stream_filter(
        &self,
        filter: crate::stream_filter::StreamFilter,
    ) -> Result<crate::stream_filter::StreamFilter, ClientError> {
        let selectors = filter
            .selectors
            .iter()
            .map(|mk| self.prefix.prefix_selector(mk))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(crate::stream_filter::StreamFilter {
            selectors,
            value_filters: filter.value_filters,
        })
    }

    fn prefix_reduce_params(
        &self,
        params: &DomainRangeReduceParams,
    ) -> Result<DomainRangeReduceParams, ClientError> {
        let mut params = params.clone();
        shift_reduce_params_key_offsets(self.prefix.prefix().len(), &mut params)?;
        Ok(params)
    }

    // --- service-grouped accessors -------------------------------------------

    /// Typed access to the `log.ingest.v1` service.
    pub const fn ingest(&self) -> Ingest<'_> {
        Ingest { c: self }
    }

    /// Typed access to the `store.query.v1` service.
    pub const fn query(&self) -> Query<'_> {
        Query { c: self }
    }

    /// Typed access to the `store.prune.v1` service.
    pub const fn prune(&self) -> Prune<'_> {
        Prune { c: self }
    }

    /// Typed access to the `log.retention.v1` service.
    pub const fn retention(&self) -> Retention<'_> {
        Retention { c: self }
    }

    /// Typed access to the `log.stream.v1` service.
    pub const fn stream(&self) -> Stream<'_> {
        Stream { c: self }
    }

    /// Create a monotonic read session with no initial floor over this namespace.
    pub fn create_session(&self) -> ReadSession {
        ReadSession::monotonic(self.clone(), None)
    }

    /// Create a monotonic read session whose read floor starts at `min_sequence_number`.
    pub fn create_session_with_min_sequence_number(&self, min_sequence_number: u64) -> ReadSession {
        ReadSession::monotonic(self.clone(), Some(min_sequence_number))
    }

    // --- writes --------------------------------------------------------------

    pub(crate) async fn put(&self, kvs: &[(&Key, &[u8])]) -> Result<u64, ClientError> {
        let mut entries = Vec::with_capacity(kvs.len());
        for (key, value) in kvs {
            entries.push(exoware_proto::common::Entry {
                key: self.encode_store_key(key)?,
                value: Bytes::copy_from_slice(value),
                ..Default::default()
            });
        }
        self.client.send_put(entries).await
    }

    // --- reads ---------------------------------------------------------------

    pub(crate) async fn send_get(
        &self,
        key: &Key,
        min_sequence_number: Option<u64>,
    ) -> Result<(Option<Bytes>, Option<u64>), ClientError> {
        self.client
            .send_get(&self.encode_store_key(key)?, min_sequence_number)
            .await
    }

    pub(crate) async fn get(&self, key: &Key) -> Result<Option<Bytes>, ClientError> {
        self.client.get(&self.encode_store_key(key)?).await
    }

    pub(crate) async fn get_with_min_sequence_number(
        &self,
        key: &Key,
        min_sequence_number: u64,
    ) -> Result<Option<Bytes>, ClientError> {
        self.client
            .get_with_min_sequence_number(&self.encode_store_key(key)?, min_sequence_number)
            .await
    }

    pub(crate) async fn get_many(
        &self,
        keys: &[&Key],
        batch_size: NonZeroUsize,
    ) -> Result<GetManyStream, ClientError> {
        self.get_many_internal(keys, batch_size, None, None).await
    }

    pub(crate) async fn get_many_with_min_sequence_number(
        &self,
        keys: &[&Key],
        batch_size: NonZeroUsize,
        min_sequence_number: u64,
    ) -> Result<GetManyStream, ClientError> {
        self.get_many_internal(keys, batch_size, Some(min_sequence_number), None)
            .await
    }

    pub(crate) async fn get_many_internal(
        &self,
        keys: &[&Key],
        batch_size: NonZeroUsize,
        min_sequence_number: Option<u64>,
        observed_sequence: Option<Arc<ObservedSequence>>,
    ) -> Result<GetManyStream, ClientError> {
        if !(1..=limits::MAX_GET_MANY_KEYS).contains(&keys.len()) {
            return Err(ClientError::WireFormat(format!(
                "get_many needs between 1 and {} keys, got {}",
                limits::MAX_GET_MANY_KEYS,
                keys.len()
            )));
        }
        let mut proto_keys: Vec<Key> = Vec::with_capacity(keys.len());
        for key in keys {
            // `encode_store_key` already rejects keys over `MAX_KEY_LEN`, and
            // `MIN_KEY_LEN` is 0, so the encoded key is a valid size.
            proto_keys.push(self.encode_store_key(key)?);
        }
        let mut stream = self
            .client
            .get_many_internal(
                proto_keys,
                batch_size,
                min_sequence_number,
                observed_sequence,
            )
            .await?;
        stream.key_prefix = Some(self.prefix.clone());
        Ok(stream)
    }

    /// Opens a `RangeMany` stream over `ranges`, with keys under this client's prefix. Opening
    /// the stream and reading its first frame are retried.
    pub(crate) async fn range_many_internal(
        &self,
        ranges: &[RangeManyRange],
        batch_size: NonZeroUsize,
        options: QueryStreamReadOptions,
    ) -> Result<RangeManyStream, ClientError> {
        if !(1..=limits::MAX_RANGE_MANY_RANGES).contains(&ranges.len()) {
            return Err(ClientError::WireFormat(format!(
                "range_many needs between 1 and {} ranges, got {}",
                limits::MAX_RANGE_MANY_RANGES,
                ranges.len()
            )));
        }
        let config = self
            .client
            .streaming_client_config(self.client.query_uri.clone());
        let client = QueryServiceClient::new(self.client.connect_http.clone(), config);
        let mut physical = Vec::with_capacity(ranges.len());
        for range in ranges {
            let (start, end) = self.encode_store_range(&range.start, &range.end)?;
            physical.push(ProtoRangeManyRange {
                start,
                end,
                limit: (range.limit != usize::MAX)
                    .then(|| u32::try_from(range.limit).unwrap_or(u32::MAX)),
                mode: range.mode.to_proto().into(),
                ..Default::default()
            });
        }
        let request = ProtoRangeManyRequest {
            ranges: physical,
            min_sequence_number: options.min_sequence_number,
            batch_size: u32::try_from(batch_size.get()).unwrap_or(u32::MAX),
            ..Default::default()
        };
        let (mut stream, first) = self
            .client
            .send_with_retry(|| {
                within_timeout(self.client.rpc_timeout, async {
                    let response = client.range_many(request.clone()).await?;
                    let mut stream = RangeManyStream::from_connect_stream(
                        response,
                        ranges,
                        options.min_sequence_number,
                        options.observed_sequence.clone(),
                        self.prefix.clone(),
                        self.client.credential,
                        self.client.rpc_timeout,
                    );
                    // Every range reports, so a response with no frames is a failed attempt.
                    let first = stream.read_frame().await?.ok_or_else(|| {
                        ConnectError::new(
                            ErrorCode::Internal,
                            "range_many stream returned no frames",
                        )
                    })?;
                    Ok((stream, first))
                })
            })
            .await?;
        // Check the first frame outside the retry, since a malformed frame is not retried.
        stream.pending = Some(stream.accept_frame(first)?);
        Ok(stream)
    }

    pub(crate) async fn range(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
    ) -> Result<Vec<(Key, Bytes)>, ClientError> {
        self.range_internal(start, end, limit, RangeMode::Forward, None)
            .await
    }

    pub(crate) async fn range_with_mode(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        mode: RangeMode,
    ) -> Result<Vec<(Key, Bytes)>, ClientError> {
        self.range_internal(start, end, limit, mode, None).await
    }

    pub(crate) async fn range_with_min_sequence_number(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        min_sequence_number: u64,
    ) -> Result<Vec<(Key, Bytes)>, ClientError> {
        self.range_internal(
            start,
            end,
            limit,
            RangeMode::Forward,
            Some(min_sequence_number),
        )
        .await
    }

    pub(crate) async fn range_with_mode_and_min_sequence_number(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        mode: RangeMode,
        min_sequence_number: u64,
    ) -> Result<Vec<(Key, Bytes)>, ClientError> {
        self.range_internal(start, end, limit, mode, Some(min_sequence_number))
            .await
    }

    async fn range_internal(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        mode: RangeMode,
        min_sequence_number: Option<u64>,
    ) -> Result<Vec<(Key, Bytes)>, ClientError> {
        self.range_stream_internal(
            start,
            end,
            limit,
            NonZeroUsize::new(limit).unwrap_or(NonZeroUsize::MIN),
            mode,
            QueryStreamReadOptions {
                min_sequence_number,
                observed_sequence: None,
            },
        )
        .await?
        .collect()
        .await
    }

    pub(crate) async fn range_stream(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        batch_size: NonZeroUsize,
    ) -> Result<RangeStream, ClientError> {
        self.range_stream_internal(
            start,
            end,
            limit,
            batch_size,
            RangeMode::Forward,
            QueryStreamReadOptions::default(),
        )
        .await
    }

    pub(crate) async fn range_stream_with_mode(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        batch_size: NonZeroUsize,
        mode: RangeMode,
    ) -> Result<RangeStream, ClientError> {
        self.range_stream_internal(start, end, limit, batch_size, mode, Default::default())
            .await
    }

    pub(crate) async fn range_stream_with_min_sequence_number(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        batch_size: NonZeroUsize,
        min_sequence_number: u64,
    ) -> Result<RangeStream, ClientError> {
        self.range_stream_internal(
            start,
            end,
            limit,
            batch_size,
            RangeMode::Forward,
            QueryStreamReadOptions {
                min_sequence_number: Some(min_sequence_number),
                observed_sequence: None,
            },
        )
        .await
    }

    pub(crate) async fn range_stream_with_mode_and_min_sequence_number(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        batch_size: NonZeroUsize,
        mode: RangeMode,
        min_sequence_number: u64,
    ) -> Result<RangeStream, ClientError> {
        self.range_stream_internal(
            start,
            end,
            limit,
            batch_size,
            mode,
            QueryStreamReadOptions {
                min_sequence_number: Some(min_sequence_number),
                observed_sequence: None,
            },
        )
        .await
    }

    pub(crate) async fn range_stream_internal(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        batch_size: NonZeroUsize,
        mode: RangeMode,
        options: QueryStreamReadOptions,
    ) -> Result<RangeStream, ClientError> {
        let (start, end) = self.encode_store_range(start, end)?;
        let mut stream = self
            .client
            .range_stream_internal(&start, &end, limit, batch_size, mode, options)
            .await?;
        stream.key_prefix = Some(self.prefix.clone());
        Ok(stream)
    }

    pub(crate) async fn range_reduce_stream_internal(
        &self,
        start: &Key,
        end: &Key,
        params: &DomainRangeReduceParams,
        options: QueryStreamReadOptions,
    ) -> Result<ReduceStream, ClientError> {
        let (start, end) = self.encode_store_range(start, end)?;
        let params = self.prefix_reduce_params(params)?;
        self.client
            .range_reduce_stream_internal(&start, &end, params, options)
            .await
    }

    /// Opens a `ReduceMany` stream over `ranges`, with keys and params under this client's
    /// prefix.
    pub(crate) async fn range_reduce_many_stream_internal(
        &self,
        params: &[DomainRangeReduceParams],
        ranges: &[ReduceManyRange],
        options: QueryStreamReadOptions,
    ) -> Result<ReduceManyStream, ClientError> {
        let shapes = reduce_many_shapes(params, ranges)?;
        let request = ProtoReduceManyRequest {
            params: params
                .iter()
                .map(|params| {
                    Ok(proto_to_proto_reduce_params(
                        self.prefix_reduce_params(params)?,
                    ))
                })
                .collect::<Result<_, ClientError>>()?,
            ranges: ranges
                .iter()
                .map(|range| {
                    let (start, end) = self.encode_store_range(&range.start, &range.end)?;
                    Ok(ProtoReduceManyRange {
                        start,
                        end,
                        // `reduce_many_shapes` checked the index. The server allows no more
                        // params than ranges.
                        params_index: range.params_index as u32,
                        ..Default::default()
                    })
                })
                .collect::<Result<_, ClientError>>()?,
            ..Default::default()
        };
        self.client
            .range_reduce_many_stream_internal(request, shapes, options)
            .await
    }

    pub(crate) async fn apply_prune_policies(
        &self,
        policies: &[crate::prune_policy::PrunePolicy],
    ) -> Result<(), ClientError> {
        let policies = self.prefix_prune_policies(policies)?;
        self.client.prune(&policies).await
    }

    pub(crate) async fn subscribe(
        &self,
        filter: crate::stream_filter::StreamFilter,
        since_sequence_number: Option<u64>,
    ) -> Result<StreamSubscription, ClientError> {
        // Byte-aligned payloads let the server apply the caller's payload_regex
        // exactly against the post-prefix payload, so there is no client-side
        // re-filter: the prefix only namespaces keys on the wire.
        let filter = self.prefix_stream_filter(filter)?;
        let mut sub = self
            .client
            .subscribe_physical(filter, since_sequence_number)
            .await?;
        sub.key_prefix = Some(self.prefix.clone());
        Ok(sub)
    }

    async fn get_batch(&self, sequence_number: u64) -> Result<Option<StoreBatch>, ClientError> {
        let Some(owned) = self.client.stream_get_physical(sequence_number).await? else {
            return Ok(None);
        };
        let mut out = Vec::with_capacity(owned.entries.len());
        for entry in owned.entries {
            let key = match self.prefix.decode_key(&entry.key) {
                Ok(key) => key,
                // Keys outside this prefix belong to other namespaces.
                Err(StoreKeyPrefixError::PrefixMismatch) => continue,
                Err(err) => return Err(err.into()),
            };
            out.push(StoreBatchEntry {
                key,
                value: entry.value,
            });
        }
        Ok(Some(StoreBatch {
            sequence_number: owned.sequence_number,
            entries: out,
        }))
    }

    pub(crate) async fn set_retention(
        &self,
        policy: Option<crate::retention::RetentionPolicy>,
    ) -> Result<Option<u64>, ClientError> {
        // Retention operates on sequence numbers, not keys, so there is no
        // per-namespace prefixing to apply here.
        self.client.set_retention(policy).await
    }
}

/// Returns the sole scalar frame after validating its shape and consuming the final status.
pub async fn scalar_reduce_response(
    mut stream: ReduceStream,
    params: &DomainRangeReduceParams,
) -> Result<connectrpc::StreamMessage<proto_query::ReduceResponse>, ClientError> {
    if !params.group_by.is_empty() {
        return Err(ClientError::WireFormat(
            "grouped reductions require range_reduce_stream".to_string(),
        ));
    }
    let response = stream.next().await.transpose()?.ok_or_else(|| {
        ClientError::WireFormat("scalar reduction stream returned no results".to_string())
    })?;
    let view = response.view();
    if !view.groups.is_empty() || view.results.len() != params.reducers.len() {
        return Err(ClientError::WireFormat(
            "scalar reduction returned an invalid result shape".to_string(),
        ));
    }
    if stream.next().await.transpose()?.is_some() {
        return Err(ClientError::WireFormat(
            "scalar reduction returned more than one frame".to_string(),
        ));
    }
    Ok(response)
}

async fn scalar_reduce_results(
    stream: ReduceStream,
    params: &DomainRangeReduceParams,
) -> Result<Vec<Option<KvReducedValue>>, ClientError> {
    let response = scalar_reduce_response(stream, params).await?;
    let decoded =
        proto_to_domain_reduce_response(response.view()).map_err(ClientError::WireFormat)?;
    Ok(decoded
        .results
        .into_iter()
        .map(|result| result.value)
        .collect())
}

/// A physical Store write batch assembled from one or more logical clients.
///
/// Use [`Self::push`] with the specific prefixed client that produced each
/// logical key, then [`Self::commit`] once to submit all entries in one atomic
/// Store `Put`.
#[derive(Clone, Debug, Default)]
pub struct StoreWriteBatch {
    entries: Vec<(Key, Bytes)>,
    encoded_len: usize,
}

/// A batch cannot be split under the supplied limits.
#[derive(Debug, Clone, Copy, Eq, PartialEq, thiserror::Error)]
pub enum SplitError {
    #[error(
        "entry {index} needs {encoded_bytes} encoded bytes but the limit is {max_encoded_bytes}"
    )]
    EntryTooLarge {
        index: usize,
        encoded_bytes: usize,
        max_encoded_bytes: usize,
    },
}

impl StoreWriteBatch {
    pub fn new() -> Self {
        Self::default()
    }

    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Exact uncompressed protobuf `PutRequest` size, including physical key prefixes.
    pub const fn encoded_len(&self) -> usize {
        self.encoded_len
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.encoded_len = 0;
    }

    pub fn reserve(&mut self, additional: usize) {
        self.entries.reserve(additional);
    }

    /// Stage a logical entry under `store`'s namespace.
    ///
    /// The key is encoded as it is staged, so entries from several namespaces
    /// can share one batch. [`Self::commit`] writes the encoded entries
    /// verbatim through the physical client.
    pub fn push(
        &mut self,
        store: &PrefixedStoreClient,
        key: &Key,
        value: impl IntoStoreWriteValue,
    ) -> Result<&mut Self, ClientError> {
        let key = store.encode_store_key(key)?;
        let value = value.into_store_write_value();
        self.encoded_len += put_entry_encoded_len(&key, &value);
        self.entries.push((key, value));
        Ok(self)
    }

    /// The staged physical entries, in staging order.
    pub fn entries(&self) -> &[(Key, Bytes)] {
        &self.entries
    }

    /// Split into ordered batches that each fit both limits without copying payloads.
    ///
    /// Committing the resulting batches is not atomic across batches.
    /// Concurrent commits may be sequenced in a different order from the returned batches.
    ///
    /// Entries that cannot fit alone return an error. An empty batch produces no batches.
    pub fn split(
        self,
        max_entries: NonZeroUsize,
        max_encoded_bytes: NonZeroUsize,
    ) -> Result<Vec<Self>, SplitError> {
        let (max_entries, max_encoded_bytes) = (max_entries.get(), max_encoded_bytes.get());
        let mut batches = Vec::new();
        let mut entries = self.entries.into_iter();
        let mut offset = 0;
        while !entries.as_slice().is_empty() {
            // Byte limits can make chunks much smaller than max_entries.
            let mut count = 0;
            let mut encoded_len = 0;
            for (key, value) in entries.as_slice().iter().take(max_entries) {
                let entry_encoded_len = put_entry_encoded_len(key, value);
                if entry_encoded_len > max_encoded_bytes {
                    return Err(SplitError::EntryTooLarge {
                        index: offset + count,
                        encoded_bytes: entry_encoded_len,
                        max_encoded_bytes,
                    });
                }
                if entry_encoded_len > max_encoded_bytes - encoded_len {
                    break;
                }
                count += 1;
                encoded_len += entry_encoded_len;
            }

            let mut batch_entries = Vec::with_capacity(count);
            batch_entries.extend(entries.by_ref().take(count));
            batches.push(Self {
                entries: batch_entries,
                encoded_len,
            });
            offset += count;
        }
        Ok(batches)
    }

    /// Submit all entries in one atomic `Put` without applying local size limits.
    pub async fn commit(&self, client: &StoreClient) -> Result<u64, ClientError> {
        client.put_prepared_physical(&self.entries).await
    }
}

/// A writer that can stage an already-prepared upload into a shared Store
/// write batch and then be notified of the batch outcome.
///
/// Implementations should keep `prepare_*` methods as inherent APIs because
/// each writer's input shape differs. Once a caller has a prepared handle,
/// this trait provides the common lifecycle:
///
/// 1. stage entries into a [`StoreWriteBatch`], consuming staged payloads if useful
/// 2. commit that batch
/// 3. mark the prepared handle persisted with the returned Store sequence
///    number, or failed if staging/commit does not complete
pub trait StoreWriteBatchUpload {
    type Prepared: Send;
    type Receipt: Send;
    type Error: std::fmt::Display + Send;

    fn store(&self) -> &PrefixedStoreClient;

    fn stage_upload(
        &self,
        prepared: &mut Self::Prepared,
        batch: &mut StoreWriteBatch,
    ) -> Result<(), Self::Error>;

    fn commit_error(&self, error: ClientError) -> Self::Error;

    fn mark_upload_persisted<'a>(
        &'a self,
        prepared: Self::Prepared,
        sequence_number: u64,
    ) -> BoxFuture<'a, Self::Receipt>
    where
        Self: Sync + 'a,
        Self::Prepared: 'a;

    fn mark_upload_failed<'a>(
        &'a self,
        prepared: Self::Prepared,
        error: String,
    ) -> BoxFuture<'a, ()>
    where
        Self: Sync + 'a,
        Self::Prepared: 'a;

    fn commit_upload<'a>(
        &'a self,
        prepared: Self::Prepared,
    ) -> BoxFuture<'a, Result<Self::Receipt, Self::Error>>
    where
        Self: Sync + Sized + 'a,
        Self::Prepared: 'a,
        Self::Receipt: 'a,
        Self::Error: 'a,
    {
        Box::pin(async move {
            let mut prepared = prepared;
            let mut batch = StoreWriteBatch::new();
            if let Err(err) = self.stage_upload(&mut prepared, &mut batch) {
                let message = err.to_string();
                self.mark_upload_failed(prepared, message).await;
                return Err(err);
            }
            match batch.commit(self.store().client()).await {
                Ok(sequence_number) => {
                    Ok(self.mark_upload_persisted(prepared, sequence_number).await)
                }
                Err(err) => {
                    let message = err.to_string();
                    self.mark_upload_failed(prepared, message).await;
                    Err(self.commit_error(err))
                }
            }
        })
    }
}

/// Traversal mode for range queries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RangeMode {
    Forward,
    Reverse,
}

/// Records a stream frame's sequence number in the session, if there is one.
fn observe_frame_detail(
    observed_sequence: Option<&ObservedSequence>,
    detail: Option<&proto_query::DetailView<'_>>,
) {
    if let (Some(sequence_store), Some(detail)) = (observed_sequence, detail) {
        sequence_store.observe(detail.sequence_number);
    }
}

/// Builds the owned `Detail` a chunk exposes. Converting just the detail, not the whole
/// frame, leaves `Detail.extra` as the only allocation.
fn owned_frame_detail(detail: Option<&proto_query::DetailView<'_>>) -> Option<proto_query::Detail> {
    detail.map(|detail| {
        buffa::MessageView::to_owned_message(detail)
            .expect("a wire-decoded view always converts to its owned message")
    })
}

/// Slices a stream row's key out of its frame buffer and strips the client's prefix.
fn decode_frame_key(
    key_prefix: Option<&StoreKeyPrefix>,
    wire: &Bytes,
    key: &[u8],
) -> Result<Key, StoreKeyPrefixError> {
    let key = match key_prefix {
        Some(prefix) => prefix
            .inner
            .strip_slice(key)
            .ok_or(StoreKeyPrefixError::PrefixMismatch)?,
        None => key,
    };
    // Every borrowed field of a decoded frame points into `wire`.
    Ok(wire.slice_ref(key))
}

#[derive(Clone, Debug)]
enum StreamFailure {
    Connect(ConnectError),
    Prefix(StoreKeyPrefixError),
}

impl StreamFailure {
    fn to_client_error(&self, credential: Credential) -> ClientError {
        match self {
            Self::Connect(err) => client_error_from_connect(err.clone(), credential),
            Self::Prefix(err) => ClientError::Prefix(err.clone()),
        }
    }
}

/// Lifecycle of a server-streaming query response. Transitioning out of `Open` drops the
/// underlying transport stream and its HTTP body, and `Failed` replays on every later read so
/// a failed stream never reads as ended.
enum StreamState<S, E> {
    Open(S),
    Finished,
    Failed(E),
}

impl<RespView> StreamState<ConnectServerStream<ProtoErasedResponseBody, RespView>, StreamFailure> {
    /// Returns the sticky error when the stream has already failed.
    fn check_failed(&self, credential: Credential) -> Result<(), ClientError> {
        if let Self::Failed(err) = self {
            return Err(err.to_client_error(credential));
        }
        Ok(())
    }

    /// Transitions to `Failed` with a prefix mismatch error, dropping any open transport stream.
    fn fail_prefix(&mut self, err: StoreKeyPrefixError) -> ClientError {
        *self = Self::Failed(StreamFailure::Prefix(err.clone()));
        ClientError::Prefix(err)
    }

    /// Reads the next frame without a timeout and returns the raw transport error.
    ///
    /// Transitions to `Finished` on EOF and `Failed` on error. Non-`Open` states return `Ok(None)`.
    async fn next_message<M>(
        &mut self,
    ) -> Result<Option<connectrpc::StreamMessage<M>>, ConnectError>
    where
        RespView: buffa::MessageView<'static, Owned = M> + Send,
        M: buffa::view::HasMessageView<View<'static> = RespView> + serde::de::DeserializeOwned,
    {
        let Self::Open(stream) = self else {
            return Ok(None);
        };
        match stream.message().await {
            Ok(Some(frame)) => Ok(Some(frame)),
            Ok(None) => {
                *self = Self::Finished;
                Ok(None)
            }
            Err(err) => {
                *self = Self::Failed(StreamFailure::Connect(err.clone()));
                Err(err)
            }
        }
    }

    /// Reads the next frame within `timeout`, replaying any sticky failure before polling.
    ///
    /// Transitions to `Finished` on EOF and `Failed` on transport or timeout error.
    async fn next_message_within<M>(
        &mut self,
        timeout: Duration,
        credential: Credential,
    ) -> Result<Option<connectrpc::StreamMessage<M>>, ClientError>
    where
        RespView: buffa::MessageView<'static, Owned = M> + Send,
        M: buffa::view::HasMessageView<View<'static> = RespView> + serde::de::DeserializeOwned,
    {
        self.check_failed(credential)?;
        let Self::Open(stream) = self else {
            return Ok(None);
        };
        match within_timeout(timeout, stream.message()).await {
            Ok(Some(frame)) => Ok(Some(frame)),
            Ok(None) => {
                *self = Self::Finished;
                Ok(None)
            }
            Err(err) => {
                *self = Self::Failed(StreamFailure::Connect(err.clone()));
                Err(client_error_from_connect(err, credential))
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct RangeChunk {
    /// Rows returned in this stream frame.
    pub rows: Vec<(Key, Bytes)>,
    /// Query detail reported after reading this chunk.
    pub detail: Option<proto_query::Detail>,
}

#[derive(Clone, Debug)]
pub struct GetManyChunk {
    /// Lookup entries returned in this stream frame.
    pub entries: Vec<(Key, Option<Bytes>)>,
    /// Query detail reported after reading this chunk.
    pub detail: Option<proto_query::Detail>,
}

/// Iterator-like async range stream.
pub struct RangeStream {
    state: StreamState<
        ConnectServerStream<ProtoErasedResponseBody, exoware_proto::query::RangeFrameView<'static>>,
        StreamFailure,
    >,
    pending_frame: Option<connectrpc::StreamMessage<exoware_proto::query::RangeFrame>>,
    rows_seen: usize,
    final_count: Option<usize>,
    observed_sequence: Option<Arc<ObservedSequence>>,
    key_prefix: Option<StoreKeyPrefix>,
    credential: Credential,
    frame_timeout: Duration,
}

impl RangeStream {
    const fn from_connect_stream(
        stream: ConnectServerStream<
            ProtoErasedResponseBody,
            exoware_proto::query::RangeFrameView<'static>,
        >,
        observed_sequence: Option<Arc<ObservedSequence>>,
        key_prefix: Option<StoreKeyPrefix>,
        credential: Credential,
        frame_timeout: Duration,
    ) -> Self {
        Self {
            state: StreamState::Open(stream),
            pending_frame: None,
            rows_seen: 0,
            final_count: None,
            observed_sequence,
            key_prefix,
            credential,
            frame_timeout,
        }
    }

    pub const fn final_count(&self) -> Option<usize> {
        self.final_count
    }

    async fn prefetch_first_frame(&mut self) -> Result<(), ConnectError> {
        if self.pending_frame.is_some() {
            return Ok(());
        }
        match self.state.next_message().await? {
            Some(frame) => {
                observe_frame_detail(
                    self.observed_sequence.as_deref(),
                    frame.view().detail.as_option(),
                );
                self.pending_frame = Some(frame);
            }
            None if matches!(self.state, StreamState::Finished) => {
                self.final_count = Some(self.rows_seen);
            }
            None => {}
        }
        Ok(())
    }

    pub async fn next_chunk(&mut self) -> Result<Option<RangeChunk>, ClientError> {
        loop {
            self.state.check_failed(self.credential)?;
            let frame = if let Some(frame) = self.pending_frame.take() {
                frame
            } else {
                let Some(frame) = self
                    .state
                    .next_message_within(self.frame_timeout, self.credential)
                    .await?
                else {
                    self.final_count = Some(self.rows_seen);
                    return Ok(None);
                };
                observe_frame_detail(
                    self.observed_sequence.as_deref(),
                    frame.view().detail.as_option(),
                );
                frame
            };

            let view = frame.view();
            let n = view.results.len();

            // Hide default/empty wire frames from the SDK's semantic chunk stream.
            if n == 0 && view.detail.as_option().is_none() {
                continue;
            }

            let wire = frame.bytes();
            let mut out = Vec::with_capacity(n);
            for entry in view.results.iter() {
                let key = decode_frame_key(self.key_prefix.as_ref(), wire, entry.key)
                    .map_err(|err| self.state.fail_prefix(err))?;
                out.push((key, wire.slice_ref(entry.value)));
            }
            self.rows_seen += n;
            return Ok(Some(RangeChunk {
                rows: out,
                detail: owned_frame_detail(view.detail.as_option()),
            }));
        }
    }

    pub async fn collect(mut self) -> Result<Vec<(Key, Bytes)>, ClientError> {
        let mut entries = Vec::new();
        while let Some(chunk) = self.next_chunk().await? {
            entries.extend(chunk.rows);
        }
        Ok(entries)
    }
}

/// Final reduction results, delivered in bounded frames without collecting all groups.
///
/// Each item retains its wire buffer and exposes a borrowed response through `view()`.
/// Dropping the stream cancels the request. Only opening the stream and receiving
/// its first frame may be retried. Errors after that frame are returned to the caller.
pub type ReduceStream =
    BoxStream<'static, Result<connectrpc::StreamMessage<proto_query::ReduceResponse>, ClientError>>;

/// One range of a `range_reduce_many` read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReduceManyRange {
    /// Lower bound, inclusive.
    pub start: Key,
    /// Upper bound, inclusive. Empty means unbounded above.
    pub end: Key,
    /// Index of the params to reduce this range with.
    pub params_index: usize,
}

/// Stream of `ReduceMany` frames.
///
/// Results arrive in request order: every result of range 0, then of range 1, and so on.
/// Each frame is checked against that order and against its range's params: a scalar range
/// reports once with one result per reducer, and a grouped range reports groups only, each
/// with one key value per present key slot, or one result with no groups. A stream that ends
/// before its last range reports is an error. Only opening the stream and receiving its first
/// frame may be retried. The server sends a frame when it is full or the response ends,
/// so every reduction of a one-frame response has finished by the time that frame arrives.
/// Only a failure while the stream then closes is left without a retry.
pub type ReduceManyStream = BoxStream<
    'static,
    Result<connectrpc::StreamMessage<proto_query::ReduceManyFrame>, ClientError>,
>;

/// What one range of a `ReduceMany` request must report.
#[derive(Clone, Copy, Debug)]
enum ReduceManyShape {
    /// One result with this many values, one per reducer.
    Scalar { reducers: usize },
    /// Groups, in any number of results. Each has this many key slots and values.
    Grouped { keys: usize, reducers: usize },
}

/// Checks a request's range count and params indexes, and returns the shape of each range.
fn reduce_many_shapes(
    params: &[DomainRangeReduceParams],
    ranges: &[ReduceManyRange],
) -> Result<Arc<[ReduceManyShape]>, ClientError> {
    if !(1..=limits::MAX_REDUCE_MANY_RANGES).contains(&ranges.len()) {
        return Err(ClientError::WireFormat(format!(
            "range_reduce_many needs between 1 and {} ranges, got {}",
            limits::MAX_REDUCE_MANY_RANGES,
            ranges.len()
        )));
    }
    ranges
        .iter()
        .enumerate()
        .map(|(index, range)| {
            let params = params.get(range.params_index).ok_or_else(|| {
                ClientError::WireFormat(format!(
                    "range_reduce_many range {index} names params {}, but only {} were given",
                    range.params_index,
                    params.len()
                ))
            })?;
            Ok(if params.group_by.is_empty() {
                ReduceManyShape::Scalar {
                    reducers: params.reducers.len(),
                }
            } else {
                ReduceManyShape::Grouped {
                    keys: params.group_by.len(),
                    reducers: params.reducers.len(),
                }
            })
        })
        .collect()
}

/// Checks that `ReduceMany` results follow request order and each range's shape.
struct ReduceManyOrder {
    /// The shape of each requested range, by index.
    shapes: Arc<[ReduceManyShape]>,
    /// The range that reported last.
    last: Option<usize>,
    /// Whether the range that reported last reported no groups, which it may do only once.
    last_empty: bool,
    /// The sequence number of the first frame. Every later frame must carry the same one.
    sequence: Option<u64>,
    /// The lowest sequence number the request accepts.
    min_sequence_number: Option<u64>,
}

impl ReduceManyOrder {
    /// Checks the sequence number and results of one frame.
    fn check(&mut self, frame: &proto_query::ReduceManyFrameView<'_>) -> Result<(), ClientError> {
        let Some(detail) = frame.detail.as_option() else {
            return Err(ClientError::WireFormat(
                "range_reduce_many frame carries no sequence number".to_string(),
            ));
        };
        let sequence = detail.sequence_number;
        if let Some(min) = self.min_sequence_number.filter(|min| sequence < *min) {
            return Err(ClientError::WireFormat(format!(
                "range_reduce_many frame is at sequence number {sequence}, below the requested minimum {min}"
            )));
        }
        let first = *self.sequence.get_or_insert(sequence);
        if sequence != first {
            return Err(ClientError::WireFormat(format!(
                "range_reduce_many frame is at sequence number {sequence}, but an earlier frame was at {first}"
            )));
        }
        for result in frame.results.iter() {
            let range = result.range_index as usize;
            let shape = *self.shapes.get(range).ok_or_else(|| {
                ClientError::WireFormat(format!(
                    "range_reduce_many result names range {range}, but the request has {} ranges",
                    self.shapes.len()
                ))
            })?;
            let expected = self.last.map_or(0, |last| last + 1);
            let repeat = self.last == Some(range);
            if range != expected && !repeat {
                return Err(ClientError::WireFormat(format!(
                    "range_reduce_many result for range {range} arrived out of order, expected {expected}"
                )));
            }
            match shape {
                ReduceManyShape::Scalar { .. } if repeat => {
                    return Err(ClientError::WireFormat(format!(
                        "range_reduce_many scalar range {range} reported more than once"
                    )));
                }
                ReduceManyShape::Scalar { reducers }
                    if result.results.len() != reducers || !result.groups.is_empty() =>
                {
                    return Err(ClientError::WireFormat(format!(
                        "range_reduce_many scalar range {range} returned an invalid result shape"
                    )));
                }
                ReduceManyShape::Grouped { .. } if !result.results.is_empty() => {
                    return Err(ClientError::WireFormat(format!(
                        "range_reduce_many grouped range {range} returned scalar results"
                    )));
                }
                ReduceManyShape::Grouped { .. }
                    if repeat && (self.last_empty || result.groups.is_empty()) =>
                {
                    return Err(ClientError::WireFormat(format!(
                        "range_reduce_many grouped range {range} reported no groups beside another result"
                    )));
                }
                ReduceManyShape::Grouped { keys, reducers }
                    if result.groups.iter().any(|group| {
                        group.group_values_present.len() != keys
                            || group.results.len() != reducers
                            || group.group_values.len()
                                != group
                                    .group_values_present
                                    .iter()
                                    .filter(|present| **present)
                                    .count()
                    }) =>
                {
                    return Err(ClientError::WireFormat(format!(
                        "range_reduce_many grouped range {range} returned a group of an invalid shape"
                    )));
                }
                _ => {}
            }
            self.last = Some(range);
            self.last_empty = result.groups.is_empty();
        }
        Ok(())
    }

    /// Checks that every range reported, once the stream has ended.
    fn finish(&self) -> Result<(), ClientError> {
        let reported = self.last.map_or(0, |last| last + 1);
        if reported != self.shapes.len() {
            return Err(ClientError::WireFormat(format!(
                "range_reduce_many stream ended after {reported} of {} ranges",
                self.shapes.len()
            )));
        }
        Ok(())
    }
}

/// Rejects params with a group-by, which the scalar `range_reduce_many` calls cannot return.
/// Called before the request is sent, so a mistaken call reads nothing and leaves a session's
/// floor alone.
fn ensure_scalar_params(params: &[DomainRangeReduceParams]) -> Result<(), ClientError> {
    if params.iter().any(|params| !params.group_by.is_empty()) {
        return Err(ClientError::WireFormat(
            "grouped reductions require range_reduce_many_stream".to_string(),
        ));
    }
    Ok(())
}

/// Every range's reducer results of a scalar-only `ReduceMany` stream, indexed like the
/// request. The stream checks order and shape, so each range has exactly one result.
async fn scalar_reduce_many_results(
    mut stream: ReduceManyStream,
) -> Result<Vec<Vec<Option<KvReducedValue>>>, ClientError> {
    let mut ranges = Vec::new();
    while let Some(frame) = stream.next().await.transpose()? {
        for result in frame.view().results.iter() {
            let values = result
                .results
                .iter()
                .map(|result| {
                    result
                        .value
                        .as_option()
                        .map(exoware_proto::to_domain_reduced_value_from_view)
                        .transpose()
                        .map_err(ClientError::WireFormat)
                })
                .collect::<Result<Vec<_>, _>>()?;
            ranges.push(values);
        }
    }
    Ok(ranges)
}

pub struct GetManyStream {
    state: StreamState<
        ConnectServerStream<
            ProtoErasedResponseBody,
            exoware_proto::query::GetManyFrameView<'static>,
        >,
        StreamFailure,
    >,
    pending_frame: Option<connectrpc::StreamMessage<exoware_proto::query::GetManyFrame>>,
    observed_sequence: Option<Arc<ObservedSequence>>,
    key_prefix: Option<StoreKeyPrefix>,
    credential: Credential,
    frame_timeout: Duration,
}

impl GetManyStream {
    const fn from_connect_stream(
        stream: ConnectServerStream<
            ProtoErasedResponseBody,
            exoware_proto::query::GetManyFrameView<'static>,
        >,
        observed_sequence: Option<Arc<ObservedSequence>>,
        key_prefix: Option<StoreKeyPrefix>,
        credential: Credential,
        frame_timeout: Duration,
    ) -> Self {
        Self {
            state: StreamState::Open(stream),
            pending_frame: None,
            observed_sequence,
            key_prefix,
            credential,
            frame_timeout,
        }
    }

    async fn prefetch_first_frame(&mut self) -> Result<(), ConnectError> {
        if self.pending_frame.is_some() {
            return Ok(());
        }
        if let Some(frame) = self.state.next_message().await? {
            observe_frame_detail(
                self.observed_sequence.as_deref(),
                frame.view().detail.as_option(),
            );
            self.pending_frame = Some(frame);
        }
        Ok(())
    }

    pub async fn next_chunk(&mut self) -> Result<Option<GetManyChunk>, ClientError> {
        loop {
            self.state.check_failed(self.credential)?;
            let frame = if let Some(frame) = self.pending_frame.take() {
                frame
            } else {
                let Some(frame) = self
                    .state
                    .next_message_within(self.frame_timeout, self.credential)
                    .await?
                else {
                    return Ok(None);
                };
                observe_frame_detail(
                    self.observed_sequence.as_deref(),
                    frame.view().detail.as_option(),
                );
                frame
            };

            let view = frame.view();
            let n = view.results.len();

            // Hide default/empty wire frames from the SDK's semantic chunk stream.
            if n == 0 && view.detail.as_option().is_none() {
                continue;
            }

            let wire = frame.bytes();
            let mut out = Vec::with_capacity(n);
            for entry in view.results.iter() {
                let key = decode_frame_key(self.key_prefix.as_ref(), wire, entry.key)
                    .map_err(|err| self.state.fail_prefix(err))?;
                out.push((key, entry.value.map(|value| wire.slice_ref(value))));
            }
            return Ok(Some(GetManyChunk {
                entries: out,
                detail: owned_frame_detail(view.detail.as_option()),
            }));
        }
    }

    pub async fn collect(mut self) -> Result<HashMap<Key, Bytes>, ClientError> {
        let mut map = HashMap::new();
        while let Some(chunk) = self.next_chunk().await? {
            for (key, value) in chunk.entries {
                if let Some(v) = value {
                    map.insert(key, v);
                }
            }
        }
        Ok(map)
    }
}

/// One range of a `range_many` read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeManyRange {
    /// Lower bound, inclusive.
    pub start: Key,
    /// Upper bound, inclusive. Empty means unbounded above.
    pub end: Key,
    /// Most rows to return. `usize::MAX` means no limit.
    pub limit: usize,
    /// Order in which rows are returned.
    pub mode: RangeMode,
}

/// The results of one `RangeMany` frame.
#[derive(Clone, Debug)]
pub struct RangeManyChunk {
    /// Rows returned in this stream frame, by index into the requested ranges.
    pub results: Vec<(usize, Vec<(Key, Bytes)>)>,
    /// Query detail reported with this chunk. Every chunk carries one, with the sequence number
    /// every range is read at.
    pub detail: Option<proto_query::Detail>,
}

/// The results of a `RangeMany` request, read one frame at a time.
pub struct RangeManyStream {
    /// Stream lifecycle. Transitioning out of `Open` drops the transport handle and its HTTP body.
    state: StreamState<
        ConnectServerStream<
            ProtoErasedResponseBody,
            exoware_proto::query::RangeManyFrameView<'static>,
        >,
        (),
    >,
    /// The first frame's results, checked while opening the stream and not yet handed out.
    pending: Option<RangeManyChunk>,
    /// The sequence number of the frames so far. Every frame must carry the same one.
    sequence_number: Option<u64>,
    /// The lowest sequence number the request accepts, if it named one.
    min_sequence_number: Option<u64>,
    /// Each requested range and what it has reported, by index.
    ranges: Vec<RangeManyProgress>,
    /// Where a session records each frame's sequence number.
    observed_sequence: Option<Arc<ObservedSequence>>,
    /// Prefix removed from returned keys.
    key_prefix: StoreKeyPrefix,
    /// The client's credential, used to explain authentication errors.
    credential: Credential,
    /// Bounds each wait for a frame after the first.
    frame_timeout: Duration,
}

impl RangeManyStream {
    fn from_connect_stream(
        stream: ConnectServerStream<
            ProtoErasedResponseBody,
            exoware_proto::query::RangeManyFrameView<'static>,
        >,
        ranges: &[RangeManyRange],
        min_sequence_number: Option<u64>,
        observed_sequence: Option<Arc<ObservedSequence>>,
        key_prefix: StoreKeyPrefix,
        credential: Credential,
        frame_timeout: Duration,
    ) -> Self {
        Self {
            state: StreamState::Open(stream),
            pending: None,
            sequence_number: None,
            min_sequence_number,
            ranges: ranges
                .iter()
                .map(|spec| RangeManyProgress {
                    spec: spec.clone(),
                    rows: 0,
                    last: None,
                    reported: false,
                })
                .collect(),
            observed_sequence,
            key_prefix,
            credential,
            frame_timeout,
        }
    }

    /// Reads the next frame, unchecked.
    async fn read_frame(&mut self) -> Result<Option<proto_query::RangeManyFrame>, ConnectError> {
        let StreamState::Open(stream) = &mut self.state else {
            return Ok(None);
        };
        let frame = stream.message().await?;
        Ok(frame.map(|frame| frame.to_owned_message()))
    }

    /// The next frame's results. Rows of one range arrive in that range's order, and a range
    /// with no rows is reported once with no rows. An error ends the stream, and every later
    /// call fails too, so a failed stream never reads as one that ended.
    pub async fn next_chunk(&mut self) -> Result<Option<RangeManyChunk>, ClientError> {
        match &self.state {
            StreamState::Failed(()) => {
                return Err(ClientError::WireFormat(
                    "range_many stream already failed".to_string(),
                ));
            }
            StreamState::Finished => return Ok(None),
            StreamState::Open(_) => {}
        }
        if let Some(chunk) = self.pending.take() {
            return Ok(Some(chunk));
        }
        let chunk = match within_timeout(self.frame_timeout, self.read_frame()).await {
            Ok(Some(frame)) => self.accept_frame(frame).map(Some),
            Ok(None) => match self.ranges.iter().position(|range| !range.reported) {
                Some(range) => Err(ClientError::WireFormat(format!(
                    "range_many stream ended without reporting range {range}"
                ))),
                None => Ok(None),
            },
            Err(err) => Err(client_error_from_connect(err, self.credential)),
        };
        match &chunk {
            Ok(Some(_)) => {}
            Ok(None) => self.state = StreamState::Finished,
            Err(_) => self.state = StreamState::Failed(()),
        }
        chunk
    }

    /// Checks and decodes one frame. A session records the frame's sequence number only if
    /// every check passes.
    fn accept_frame(
        &mut self,
        frame: proto_query::RangeManyFrame,
    ) -> Result<RangeManyChunk, ClientError> {
        let Some(detail) = frame.detail.as_option() else {
            return Err(ClientError::WireFormat(
                "range_many frame carries no sequence number".to_string(),
            ));
        };
        let sequence_number = detail.sequence_number;
        if let Some(min) = self
            .min_sequence_number
            .filter(|min| sequence_number < *min)
        {
            return Err(ClientError::WireFormat(format!(
                "range_many frame is at sequence number {sequence_number}, below the requested minimum {min}"
            )));
        }
        let first = *self.sequence_number.get_or_insert(sequence_number);
        if sequence_number != first {
            return Err(ClientError::WireFormat(format!(
                "range_many frame is at sequence number {sequence_number}, but an earlier frame was at {first}"
            )));
        }
        let mut results = Vec::with_capacity(frame.results.len());
        for result in frame.results {
            let range = result.range_index as usize;
            let Some(progress) = self.ranges.get_mut(range) else {
                return Err(ClientError::WireFormat(format!(
                    "range_many result names range {range}, but the request has {} ranges",
                    self.ranges.len()
                )));
            };
            let rows = progress.accept(range, result.entries, &self.key_prefix)?;
            results.push((range, rows));
        }
        if let Some(observed) = &self.observed_sequence {
            observed.observe(sequence_number);
        }
        Ok(RangeManyChunk {
            results,
            detail: Some(detail.clone()),
        })
    }

    /// Each range's remaining rows, indexed like the request. Fails if the stream ends without
    /// reporting some range, or if `next_chunk` already returned an error.
    pub async fn collect(mut self) -> Result<Vec<Vec<(Key, Bytes)>>, ClientError> {
        let mut ranges = vec![Vec::new(); self.ranges.len()];
        while let Some(chunk) = self.next_chunk().await? {
            for (range, rows) in chunk.results {
                // A range's first rows move in without being copied.
                if ranges[range].is_empty() {
                    ranges[range] = rows;
                } else {
                    ranges[range].extend(rows);
                }
            }
        }
        Ok(ranges)
    }
}

/// One range of a `RangeManyStream` and what it has reported so far.
struct RangeManyProgress {
    /// The range as requested, with logical keys.
    spec: RangeManyRange,
    /// Rows received so far.
    rows: usize,
    /// The last key received.
    last: Option<Key>,
    /// Whether the range has reported, with rows or without.
    reported: bool,
}

impl RangeManyProgress {
    /// Checks and decodes one result for range `range`. Fails if the range already reported
    /// no rows, reports no rows after rows, exceeds its limit, or returns a key outside its
    /// bounds or out of its order.
    fn accept(
        &mut self,
        range: usize,
        entries: Vec<exoware_proto::common::Entry>,
        key_prefix: &StoreKeyPrefix,
    ) -> Result<Vec<(Key, Bytes)>, ClientError> {
        if self.reported && self.rows == 0 {
            return Err(ClientError::WireFormat(format!(
                "range_many reported range {range} again after reporting it empty"
            )));
        }
        if self.reported && entries.is_empty() {
            return Err(ClientError::WireFormat(format!(
                "range_many reported range {range} empty after returning its rows"
            )));
        }
        self.reported = true;
        let limit = self.spec.limit;
        if entries.len() > limit - self.rows {
            return Err(ClientError::WireFormat(format!(
                "range_many returned more than limit {limit} rows for range {range}"
            )));
        }
        self.rows += entries.len();
        let RangeManyRange {
            start, end, mode, ..
        } = &self.spec;
        let mut rows: Vec<(Key, Bytes)> = Vec::with_capacity(entries.len());
        for entry in entries {
            let key = key_prefix.decode_key(&entry.key)?;
            let previous = rows.last().map(|(key, _)| key).or(self.last.as_ref());
            let in_order = previous.is_none_or(|previous| match mode {
                RangeMode::Forward => key > *previous,
                RangeMode::Reverse => key < *previous,
            });
            if !in_order {
                return Err(ClientError::WireFormat(format!(
                    "range_many returned a key out of order for range {range}"
                )));
            }
            rows.push((key, entry.value));
        }
        // The rows are in order, so only the first and last can fall outside the bounds.
        if let (Some((first, _)), Some((last, _))) = (rows.first(), rows.last()) {
            let (low, high) = match mode {
                RangeMode::Forward => (first, last),
                RangeMode::Reverse => (last, first),
            };
            if low < start || (!end.is_empty() && high > end) {
                return Err(ClientError::WireFormat(format!(
                    "range_many returned a key outside range {range}"
                )));
            }

            // Copy so the kept key does not retain the reply frame buffer. Skip once the range
            // reaches its limit, since any later row is rejected before `last` is read.
            if self.rows < limit {
                self.last = Some(Key::copy_from_slice(last));
            }
        }
        Ok(rows)
    }
}

impl RangeMode {
    const fn to_proto(self) -> proto_query::TraversalMode {
        match self {
            Self::Forward => proto_query::TraversalMode::TRAVERSAL_MODE_FORWARD,
            Self::Reverse => proto_query::TraversalMode::TRAVERSAL_MODE_REVERSE,
        }
    }
}

/// One key/value entry in a Store batch.
#[derive(Clone, Debug)]
pub struct StoreBatchEntry {
    pub key: Key,
    pub value: Bytes,
}

/// Entries from one atomic Store write, returned by a log read or subscription.
#[derive(Clone, Debug)]
pub struct StoreBatch {
    pub sequence_number: u64,
    pub entries: Vec<StoreBatchEntry>,
}

/// Async stream of `StoreBatch`. Backed by the generated
/// connectrpc server stream.
pub struct StreamSubscription {
    stream: ConnectServerStream<
        ProtoErasedResponseBody,
        exoware_proto::log::stream::v1::SubscribeResponseView<'static>,
    >,
    key_prefix: Option<StoreKeyPrefix>,
    credential: Credential,
    observed_sequence: Option<Arc<ObservedSequence>>,
}

impl std::fmt::Debug for StreamSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamSubscription").finish_non_exhaustive()
    }
}

impl StreamSubscription {
    /// Pull the next frame. `Ok(None)` = server closed the stream cleanly.
    ///
    /// The wait has no timeout, because a subscription with nothing to deliver is healthy.
    pub async fn next(&mut self) -> Result<Option<StoreBatch>, ClientError> {
        loop {
            match self
                .stream
                .message()
                .await
                .map_err(|err| client_error_from_connect(err, self.credential))?
            {
                Some(view) => {
                    let owned = view.to_owned_message();
                    let mut entries = Vec::with_capacity(owned.entries.len());
                    for entry in owned.entries {
                        let key = match &self.key_prefix {
                            Some(prefix) => prefix.decode_key(&entry.key)?,
                            None => entry.key,
                        };
                        entries.push(StoreBatchEntry {
                            key,
                            value: entry.value,
                        });
                    }
                    if entries.is_empty() {
                        continue;
                    }
                    let frame = StoreBatch {
                        sequence_number: owned.sequence_number,
                        entries,
                    };
                    if let Some(observed) = &self.observed_sequence {
                        observed.observe(frame.sequence_number);
                    }
                    return Ok(Some(frame));
                }
                None => {
                    if let Some(err) = self.stream.error() {
                        return Err(client_error_from_connect(err.clone(), self.credential));
                    } else {
                        return Ok(None);
                    }
                }
            }
        }
    }
}

/// Inspect a Connect error for `log.stream.BATCH_EVICTED` / `BATCH_NOT_FOUND`
/// `ErrorInfo` details. Used by `get_batch` to collapse both into `Ok(None)`.
fn is_batch_missing_error(err: &ConnectError) -> bool {
    match proto_decode_connect_error(err) {
        Ok(decoded) => decoded.error_info.is_some_and(|info| {
            info.domain == "log.stream"
                && matches!(info.reason.as_str(), "BATCH_EVICTED" | "BATCH_NOT_FOUND")
        }),
        Err(_) => false,
    }
}

/// Retry policy for idempotent reads and puts rejected before admission.
#[derive(Clone, Copy, Debug)]
pub struct RetryConfig {
    max_attempts: NonZeroUsize,
    initial_backoff: Duration,
    max_backoff: Duration,
}

impl RetryConfig {
    pub const fn standard() -> Self {
        Self {
            max_attempts: DEFAULT_RETRY_MAX_ATTEMPTS,
            initial_backoff: Duration::from_millis(DEFAULT_RETRY_INITIAL_BACKOFF_MS),
            max_backoff: Duration::from_millis(DEFAULT_RETRY_MAX_BACKOFF_MS),
        }
    }

    pub const fn disabled() -> Self {
        Self::standard().with_max_attempts(NonZeroUsize::MIN)
    }

    pub const fn with_max_attempts(mut self, max_attempts: NonZeroUsize) -> Self {
        self.max_attempts = max_attempts;
        self
    }

    pub const fn with_initial_backoff(mut self, initial_backoff: Duration) -> Self {
        self.initial_backoff = initial_backoff;
        self
    }

    pub const fn with_max_backoff(mut self, max_backoff: Duration) -> Self {
        self.max_backoff = max_backoff;
        self
    }

    pub(crate) fn sanitized(self) -> Self {
        Self {
            max_backoff: self.max_backoff.max(self.initial_backoff),
            ..self
        }
    }
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self::standard()
    }
}

fn trim_connect_base(url: &str) -> String {
    url.trim_end_matches('/').to_string()
}

fn parse_connect_uri(url: &str) -> Result<http::Uri, ClientBuildError> {
    let uri: http::Uri = url.parse().map_err(|source| ClientBuildError::InvalidUrl {
        url: url.to_string(),
        source,
    })?;
    if uri.authority().is_none() || !matches!(uri.scheme_str(), Some("http" | "https")) {
        return Err(ClientBuildError::InvalidEndpointUrl {
            url: url.to_string(),
        });
    }
    Ok(uri)
}

fn new_health_client() -> reqwest::Client {
    reqwest::Client::builder()
        .pool_max_idle_per_host(32)
        .timeout(Duration::from_secs(30))
        .build()
        .expect("failed to build HTTP client")
}

/// Error returned while building a [`StoreClient`].
#[derive(Debug, thiserror::Error)]
pub enum ClientBuildError {
    #[error("StoreClientBuilder: missing health URL (set health_url or url)")]
    MissingHealthUrl,
    #[error("StoreClientBuilder: missing ingest URL (set ingest_url or url)")]
    MissingIngestUrl,
    #[error("StoreClientBuilder: missing query URL (set query_url or url)")]
    MissingQueryUrl,
    #[error("StoreClientBuilder: missing prune URL (set prune_url or url)")]
    MissingPruneUrl,
    #[error("StoreClientBuilder: missing retention URL (set retention_url or url)")]
    MissingRetentionUrl,
    #[error("StoreClientBuilder: missing stream URL (set stream_url or url)")]
    MissingStreamUrl,
    #[error("StoreClientBuilder: invalid URL \"{url}\": {source}")]
    InvalidUrl {
        url: String,
        source: http::uri::InvalidUri,
    },
    #[error(
        "StoreClientBuilder: invalid endpoint URL \"{url}\" (expected absolute HTTP or HTTPS URL)"
    )]
    InvalidEndpointUrl { url: String },
    #[error("StoreClientBuilder: failed to configure platform TLS verifier: {0}")]
    TlsConfig(#[source] connectrpc::rustls::Error),
    #[error(
        "StoreClientBuilder: API key is not valid in an HTTP header (check for control or non-ASCII characters)"
    )]
    InvalidApiKey,
    #[error(
        "{API_KEY_ENV} is set to a value that cannot be an HTTP header. Remove any control or non-ASCII characters from it"
    )]
    InvalidApiKeyEnv,
}

#[derive(Debug)]
enum RpcTransportChoice {
    Custom(ProtoErasedClientTransport),
    BalancedHttp2(ProtoBalancedHttp2Config),
}

/// Configures a [`StoreClient`] with explicit bases for health probes and store services.
///
/// Use [`StoreClient::builder()`] to construct. Call [`Self::url`] to point every
/// service at the same origin, or set each base separately. Finish with [`Self::build`].
/// HTTP and HTTPS service URLs may be mixed. HTTPS uses the platform certificate verifier.
#[derive(Debug, Default)]
pub struct StoreClientBuilder {
    health_url: Option<String>,
    ingest_url: Option<String>,
    query_url: Option<String>,
    prune_url: Option<String>,
    retention_url: Option<String>,
    stream_url: Option<String>,
    retry_config: RetryConfig,
    connect_request_compression: ConnectRequestCompression,
    api_key: Option<ApiKey>,
    rpc_transport: Option<RpcTransportChoice>,
    request_timeout: Option<Duration>,
}

impl StoreClientBuilder {
    /// Sets the same base URL for all services (health, ingest, query, prune,
    /// retention, stream).
    pub fn url(mut self, url: &str) -> Self {
        let u = trim_connect_base(url);
        self.health_url = Some(u.clone());
        self.ingest_url = Some(u.clone());
        self.query_url = Some(u.clone());
        self.prune_url = Some(u.clone());
        self.retention_url = Some(u.clone());
        self.stream_url = Some(u);
        self
    }

    /// Base URL for `GET /health` and `GET /ready` (often the query worker).
    pub fn health_url(mut self, url: &str) -> Self {
        self.health_url = Some(trim_connect_base(url));
        self
    }

    /// Base URL for the ingest service (`log.ingest.v1.Service`).
    pub fn ingest_url(mut self, url: &str) -> Self {
        self.ingest_url = Some(trim_connect_base(url));
        self
    }

    /// Base URL for the query service (`store.query.v1.Service`).
    pub fn query_url(mut self, url: &str) -> Self {
        self.query_url = Some(trim_connect_base(url));
        self
    }

    /// Base URL for the prune service (`store.prune.v1.Service`).
    pub fn prune_url(mut self, url: &str) -> Self {
        self.prune_url = Some(trim_connect_base(url));
        self
    }

    /// Base URL for the retention service (`log.retention.v1.Service`).
    pub fn retention_url(mut self, url: &str) -> Self {
        self.retention_url = Some(trim_connect_base(url));
        self
    }

    /// Base URL for the stream service (`log.stream.v1.Service`).
    pub fn stream_url(mut self, url: &str) -> Self {
        self.stream_url = Some(trim_connect_base(url));
        self
    }

    /// API key sent as `Authorization: Bearer <key>` on every RPC.
    ///
    /// Leaving this unset falls back to the `EXOWARE_API_KEY` environment variable, if present.
    ///
    /// Ignored for [`StoreClient::health`] and [`StoreClient::ready`].
    pub fn api_key(mut self, key: &str) -> Self {
        self.api_key = Some(ApiKey(key.to_string()));
        self
    }

    /// Retry policy for idempotent reads and puts rejected before admission.
    pub fn retry_config(mut self, retry: RetryConfig) -> Self {
        self.retry_config = retry.sanitized();
        self
    }

    /// Codec for compressing **outgoing** RPC request bodies (default [`ConnectRequestCompression::None`]).
    pub const fn connect_request_compression(
        mut self,
        compression: ConnectRequestCompression,
    ) -> Self {
        self.connect_request_compression = compression;
        self
    }

    /// Bounds how long an RPC may wait on the server, on every RPC transport.
    ///
    /// A unary call must finish within the timeout. A query stream must open and deliver its
    /// first frame within it. After that each wait for the next frame is bounded by it, so a
    /// stream that keeps delivering is never cut off. A stream that fails a wait delivers nothing
    /// more. Every later `next_chunk` call fails too, and a reduction stream ends after its error.
    /// A subscription must return its response headers within it and is unbounded afterwards,
    /// because a subscription with nothing to deliver is healthy.
    ///
    /// Defaults to 30 seconds on every transport, so a call on a dead connection fails instead of
    /// waiting forever. Overrides the timeout supplied by [`Self::balanced_http2_transport`].
    pub const fn request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = Some(timeout);
        self
    }

    /// Uses a consumer-supplied raw connectrpc transport for every Store RPC.
    ///
    /// The transport must route absolute request URIs to the configured service origins. The SDK
    /// applies authentication, cookies, compression preferences, and request compression.
    /// Health and readiness probes are unaffected. [`crate::transport`] re-exports the exact trait
    /// and body types. Tower middleware that exposes `tower::BoxError` must map it into a concrete
    /// [`std::error::Error`] before constructing [`crate::transport::ServiceTransport`].
    /// connectrpc reports transport failures as `unavailable`.
    pub fn client_transport<T>(mut self, transport: T) -> Self
    where
        T: connectrpc::client::ClientTransport,
        <T::ResponseBody as http_body::Body>::Error: std::fmt::Display,
    {
        self.rpc_transport = Some(RpcTransportChoice::Custom(ProtoErasedClientTransport::new(
            transport,
        )));
        self
    }

    /// Uses independent HTTP/2 connection pools for each distinct Store RPC origin.
    ///
    /// HTTP origins must accept prior-knowledge h2c. HTTPS origins require HTTP/2 through ALPN.
    /// The configured request timeout applies as described on [`Self::request_timeout`]. Each
    /// connection also sends HTTP/2 keepalive pings, so an open subscription fails when its
    /// connection dies.
    pub fn balanced_http2_transport(mut self, config: ProtoBalancedHttp2Config) -> Self {
        self.rpc_transport = Some(RpcTransportChoice::BalancedHttp2(config));
        self
    }

    /// Build the client, or return an error if any required URL was not set.
    /// Takes the API key from [`API_KEY_ENV`] unless [`Self::api_key`] set one, and fails if
    /// either cannot be an HTTP header.
    pub fn build(self) -> Result<StoreClient, ClientBuildError> {
        self.build_with(std::env::var(API_KEY_ENV).ok(), UnusableEnvKey::Reject)
    }

    /// Takes the environment lookup as an argument, so a test can cover every credential case
    /// without mutating a variable that the rest of the process is reading.
    fn build_with(
        self,
        env_api_key: Option<String>,
        unusable_env_key: UnusableEnvKey,
    ) -> Result<StoreClient, ClientBuildError> {
        let health_url = self.health_url.ok_or(ClientBuildError::MissingHealthUrl)?;
        let ingest_url = self.ingest_url.ok_or(ClientBuildError::MissingIngestUrl)?;
        let query_url = self.query_url.ok_or(ClientBuildError::MissingQueryUrl)?;
        let prune_url = self.prune_url.ok_or(ClientBuildError::MissingPruneUrl)?;
        let retention_url = self
            .retention_url
            .ok_or(ClientBuildError::MissingRetentionUrl)?;
        let stream_url = self.stream_url.ok_or(ClientBuildError::MissingStreamUrl)?;
        let ingest_uri = parse_connect_uri(&ingest_url)?;
        let query_uri = parse_connect_uri(&query_url)?;
        let prune_uri = parse_connect_uri(&prune_url)?;
        let retention_uri = parse_connect_uri(&retention_url)?;
        let stream_uri = parse_connect_uri(&stream_url)?;
        let rpc_uris = [
            &ingest_uri,
            &query_uri,
            &prune_uri,
            &retention_uri,
            &stream_uri,
        ];
        let uses_tls = rpc_uris
            .into_iter()
            .any(|uri| uri.scheme_str() == Some("https"));

        let resolved =
            credential::resolve(self.api_key.map(|key| key.0), env_api_key, unusable_env_key)?;
        let credential = resolved.credential;
        let request_timeout = self.request_timeout.unwrap_or(DEFAULT_REQUEST_TIMEOUT);
        let (connect_http, rpc_timeout) = match self.rpc_transport {
            None => {
                let connect_http = if uses_tls {
                    let tls_config = connectrpc::rustls::ClientConfig::with_platform_verifier()
                        .map_err(ClientBuildError::TlsConfig)?;
                    ProtoPreferZstdHttpClient::with_tls(Arc::new(tls_config))
                } else {
                    ProtoPreferZstdHttpClient::plaintext()
                };
                let connect_http = match resolved.header {
                    Some(value) => connect_http.with_authorization(value),
                    None => connect_http,
                };
                (
                    ProtoErasedClientTransport::new(connect_http),
                    request_timeout,
                )
            }
            Some(RpcTransportChoice::Custom(transport)) => {
                (transport.with_metadata(resolved.header), request_timeout)
            }
            Some(RpcTransportChoice::BalancedHttp2(mut config)) => {
                if let Some(timeout) = self.request_timeout {
                    config.request_timeout = timeout;
                }
                let rpc_timeout = config.request_timeout;
                if uses_tls && config.tls_config.is_none() {
                    config = config.with_tls_config(Arc::new(
                        connectrpc::rustls::ClientConfig::with_platform_verifier()
                            .map_err(ClientBuildError::TlsConfig)?,
                    ));
                }
                let transport =
                    ProtoBalancedHttp2Transport::new(rpc_uris.into_iter().cloned(), config);
                (
                    ProtoErasedClientTransport::new(transport).with_metadata(resolved.header),
                    rpc_timeout,
                )
            }
        };
        Ok(StoreClient {
            health_url,
            ingest_uri,
            query_uri,
            prune_uri,
            retention_uri,
            stream_uri,
            health_http: new_health_client(),
            connect_http,
            rpc_timeout,
            retry_config: self.retry_config,
            connect_request_compression: self.connect_request_compression,
            credential,
        })
    }
}

/// Typed Rust client for Store.
#[derive(Clone, Debug)]
pub struct StoreClient {
    /// Base URL for `health()` / `ready()` (typically the query worker).
    pub(crate) health_url: String,
    ingest_uri: http::Uri,
    query_uri: http::Uri,
    prune_uri: http::Uri,
    retention_uri: http::Uri,
    stream_uri: http::Uri,
    health_http: reqwest::Client,
    connect_http: ProtoErasedClientTransport,
    rpc_timeout: Duration,
    retry_config: RetryConfig,
    connect_request_compression: ConnectRequestCompression,
    credential: Credential,
}

/// A read session with a fixed or monotonic minimum Store sequence.
///
/// A fixed session keeps its configured floor. A monotonic session raises the
/// floor for reads started after each observation. Neither policy pins reads to
/// an exact snapshot. Clones share observations, including stream frames.
/// An initial floor does not count as an observed sequence.
///
/// A session created with floor 5 sends these minimum sequences as its reads
/// observe 9, 12, and then 15:
///
/// ```text
///                      read 1   read 2   read 3
/// monotonic sends         5        9       12
/// fixed sends             5        5        5
/// response sequence       9       12       15
/// ```
///
/// Streamed reads record response sequences as frames arrive, including the
/// first frame fetched before the stream is returned to the caller. Log reads
/// record successfully returned batches. A write is observed only when its
/// commit sequence is recorded with [`Self::observe_write`].
#[derive(Clone, Debug)]
pub struct ReadSession {
    client: PrefixedStoreClient,
    policy: ReadPolicy,
    configured_floor: Option<u64>,
    observed_sequence: Arc<ObservedSequence>,
}

#[derive(Clone, Copy, Debug)]
enum ReadPolicy {
    Fixed,
    Monotonic,
}

/// The highest sequence observed so far. `seen` tells an observed zero apart
/// from no observation and is set only after `max` includes that observation.
#[derive(Debug, Default)]
struct ObservedSequence {
    max: AtomicU64,
    seen: AtomicBool,
}

impl ObservedSequence {
    fn get(&self) -> Option<u64> {
        self.seen
            .load(Ordering::Acquire)
            .then(|| self.max.load(Ordering::Relaxed))
    }

    fn observe(&self, sequence: u64) {
        self.max.fetch_max(sequence, Ordering::Relaxed);
        self.seen.store(true, Ordering::Release);
    }
}

#[derive(Default)]
struct QueryStreamReadOptions {
    min_sequence_number: Option<u64>,
    observed_sequence: Option<Arc<ObservedSequence>>,
}

impl StoreClient {
    /// Start building a client with per-service base URLs.
    pub fn builder() -> StoreClientBuilder {
        StoreClientBuilder::default()
    }

    pub fn new(url: &str) -> Self {
        Self::with_retry_config(url, RetryConfig::standard())
    }

    /// Build a client for `url` with the given retry configuration.
    ///
    /// Panics if `url` is not a valid endpoint. A malformed [`API_KEY_ENV`] is ignored rather
    /// than panicking, so use [`Self::builder`] to have it rejected.
    pub fn with_retry_config(url: &str, retry_config: RetryConfig) -> Self {
        Self::builder()
            .url(url)
            .retry_config(retry_config)
            .build_with(std::env::var(API_KEY_ENV).ok(), UnusableEnvKey::Tolerate)
            .expect("failed to configure Store client")
    }

    /// Pair this physical client with `prefix`, yielding the logical
    /// [`PrefixedStoreClient`] that namespaces every operation.
    pub fn prefixed(&self, prefix: StoreKeyPrefix) -> PrefixedStoreClient {
        PrefixedStoreClient::new(self.clone(), prefix)
    }

    /// The logical client with no key prefix, so keys pass through untranslated.
    pub fn unprefixed(&self) -> PrefixedStoreClient {
        PrefixedStoreClient::new(self.clone(), StoreKeyPrefix::identity())
    }

    /// Outgoing Connect request body compression (see [`ConnectRequestCompression`]).
    pub const fn connect_request_compression(&self) -> ConnectRequestCompression {
        self.connect_request_compression
    }

    fn unary_client_config(&self, base_uri: http::Uri) -> ClientConfig {
        store_connect_client_config(
            base_uri,
            self.connect_request_compression,
            Some(self.rpc_timeout),
        )
    }

    // A connectrpc timeout is a deadline for the whole call, which would end a healthy stream
    // that outlives it. Streams carry none and the client bounds each wait instead.
    fn streaming_client_config(&self, base_uri: http::Uri) -> ClientConfig {
        store_connect_client_config(base_uri, self.connect_request_compression, None)
    }

    async fn put_prepared_physical(&self, kvs: &[(Key, Bytes)]) -> Result<u64, ClientError> {
        let mut proto_kvs = Vec::with_capacity(kvs.len());
        for (key, value) in kvs {
            if !is_valid_key_size(key.len()) {
                return Err(ClientError::WireFormat(format!(
                    "key length {} is outside valid store key range ({}..={})",
                    key.len(),
                    keys::MIN_KEY_LEN,
                    MAX_KEY_LEN
                )));
            }
            proto_kvs.push(exoware_proto::common::Entry {
                key: key.clone(),
                value: value.clone(),
                ..Default::default()
            });
        }
        self.send_put(proto_kvs).await
    }

    async fn send_put(&self, kvs: Vec<exoware_proto::common::Entry>) -> Result<u64, ClientError> {
        let started = tokio::time::Instant::now();
        let mut request = ProtoPutRequest {
            kvs,
            ..Default::default()
        };
        let operation = async {
            for attempt in 1..=self.retry_config.max_attempts.get() {
                let remaining = self.rpc_timeout.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    return Err(ConnectError::deadline_exceeded(
                        "client-side deadline exceeded",
                    ));
                }

                let config = store_connect_client_config(
                    self.ingest_uri.clone(),
                    self.connect_request_compression,
                    Some(remaining),
                );
                let client = IngestServiceClient::new(self.connect_http.clone(), config);

                // The final attempt cannot retry, so move the request instead of cloning it.
                let attempt_request = if attempt == self.retry_config.max_attempts.get() {
                    std::mem::take(&mut request)
                } else {
                    request.clone()
                };
                match client.put(attempt_request).await {
                    Ok(response) => return Ok(response.into_owned().sequence_number),
                    Err(err) => {
                        if attempt == self.retry_config.max_attempts.get() {
                            return Err(err);
                        }
                        let Some(delay) =
                            put_retry_delay_for_error(&err, attempt, self.retry_config)
                        else {
                            return Err(err);
                        };

                        tokio::time::sleep(delay).await;
                    }
                }
            }
            unreachable!("retry configuration always permits one attempt")
        };
        // A relative timeout saturates, where adding a very large one to an instant would panic.
        tokio::time::timeout(self.rpc_timeout, operation)
            .await
            .unwrap_or_else(|_| {
                Err(ConnectError::deadline_exceeded(
                    "client-side deadline exceeded",
                ))
            })
            .map_err(|err| client_error_from_connect(err, self.credential))
    }

    pub(crate) async fn get(&self, key: &Key) -> Result<Option<Bytes>, ClientError> {
        self.get_internal(key, None).await
    }

    pub(crate) async fn get_with_min_sequence_number(
        &self,
        key: &Key,
        min_sequence_number: u64,
    ) -> Result<Option<Bytes>, ClientError> {
        self.get_internal(key, Some(min_sequence_number)).await
    }

    async fn get_internal(
        &self,
        key: &Key,
        min_sequence_number: Option<u64>,
    ) -> Result<Option<Bytes>, ClientError> {
        let (value, _) = self.send_get(key, min_sequence_number).await?;
        Ok(value)
    }

    /// Physical `get_many` over already-encoded wire keys. The
    /// [`PrefixedStoreClient`] wrapper encodes + validates and attaches the
    /// prefix to the returned stream for decoding.
    pub(crate) async fn get_many_internal(
        &self,
        proto_keys: Vec<Key>,
        batch_size: NonZeroUsize,
        min_sequence_number: Option<u64>,
        observed_sequence: Option<Arc<ObservedSequence>>,
    ) -> Result<GetManyStream, ClientError> {
        let config = self.streaming_client_config(self.query_uri.clone());
        let client = QueryServiceClient::new(self.connect_http.clone(), config);
        let max_attempts = self.retry_config.max_attempts.get();
        let mut request = ProtoGetManyRequest {
            keys: proto_keys,
            min_sequence_number,
            batch_size: u32::try_from(batch_size.get()).unwrap_or(u32::MAX),
            ..Default::default()
        };
        let mut attempt = 1usize;
        loop {
            let result = within_timeout(self.rpc_timeout, async {
                let request = if attempt == max_attempts {
                    std::mem::take(&mut request)
                } else {
                    request.clone()
                };
                let response = client.get_many(request).await?;
                let mut stream = GetManyStream::from_connect_stream(
                    response,
                    observed_sequence.clone(),
                    None,
                    self.credential,
                    self.rpc_timeout,
                );
                stream.prefetch_first_frame().await?;
                Ok(stream)
            })
            .await;
            match result {
                Ok(stream) => return Ok(stream),
                Err(err) => {
                    if attempt < max_attempts && is_retryable_error(&err) {
                        let delay = retry_delay_for_error(&err, attempt, self.retry_config);
                        tokio::time::sleep(delay).await;
                        attempt += 1;
                        continue;
                    }
                    return Err(client_error_from_connect(err, self.credential));
                }
            }
        }
    }

    pub(crate) async fn prune(
        &self,
        policies: &[crate::prune_policy::PrunePolicy],
    ) -> Result<(), ClientError> {
        let config = self.unary_client_config(self.prune_uri.clone());
        let client = PruneServiceClient::new(self.connect_http.clone(), config);
        client
            .prune(ProtoPruneRequest {
                policies: exoware_proto::to_proto_prune_policies(policies),
                ..Default::default()
            })
            .await
            .map_err(|err| client_error_from_connect(err, self.credential))?;
        Ok(())
    }

    /// Open a physical subscription over an already-encoded `filter`. The
    /// returned [`StreamSubscription`] carries no prefix; the logical
    /// [`PrefixedStoreClient`] wrapper attaches one for decoding.
    async fn subscribe_physical(
        &self,
        filter: crate::stream_filter::StreamFilter,
        since_sequence_number: Option<u64>,
    ) -> Result<StreamSubscription, ClientError> {
        crate::stream_filter::validate_filter(&filter)
            .map_err(|e| ClientError::WireFormat(e.to_string()))?;
        let selectors = filter
            .selectors
            .into_iter()
            .map(|mk| exoware_proto::common::kv::v1::Selector {
                prefix: mk.prefix,
                payload_regex: mk.payload_regex.0,
                ..Default::default()
            })
            .collect();
        let value_filters = filter
            .value_filters
            .into_iter()
            .map(|vf| {
                use crate::stream_filter::Filter;
                use exoware_proto::common::kv::v1::filter::Kind as ProtoKind;
                let kind = match vf {
                    Filter::Exact(bytes) => ProtoKind::Exact(bytes),
                    Filter::Prefix(bytes) => ProtoKind::Prefix(bytes),
                    Filter::Regex(pattern) => ProtoKind::Regex(pattern),
                };
                exoware_proto::common::kv::v1::Filter {
                    kind: Some(kind),
                    ..Default::default()
                }
            })
            .collect();
        let request = exoware_proto::log::stream::v1::SubscribeRequest {
            selectors,
            value_filters,
            since_sequence_number,
            ..Default::default()
        };
        let config = self.streaming_client_config(self.stream_uri.clone());
        let client =
            exoware_proto::log::stream::v1::ServiceClient::new(self.connect_http.clone(), config);
        let stream = within_timeout(self.rpc_timeout, client.subscribe(request))
            .await
            .map_err(|err| client_error_from_connect(err, self.credential))?;
        Ok(StreamSubscription {
            stream,
            key_prefix: None,
            credential: self.credential,
            observed_sequence: None,
        })
    }

    /// Fetch a batch by sequence number, returning the raw owned response
    /// (physical keys, no decode). `None` collapses the server's
    /// `BATCH_EVICTED` / `BATCH_NOT_FOUND` errors. The [`PrefixedStoreClient`]
    /// wrapper consumes the entries in one pass to filter + decode.
    async fn stream_get_physical(
        &self,
        sequence_number: u64,
    ) -> Result<Option<exoware_proto::log::stream::v1::GetResponse>, ClientError> {
        let config = self.unary_client_config(self.stream_uri.clone());
        let client =
            exoware_proto::log::stream::v1::ServiceClient::new(self.connect_http.clone(), config);
        match client
            .get(exoware_proto::log::stream::v1::GetRequest {
                sequence_number,
                ..Default::default()
            })
            .await
        {
            Ok(resp) => Ok(Some(resp.into_owned())),
            Err(err) => {
                if is_batch_missing_error(&err) {
                    Ok(None)
                } else {
                    Err(client_error_from_connect(err, self.credential))
                }
            }
        }
    }

    /// Install (`Some`) or clear (`None`) the sequence-log retention rule via
    /// `log.retention.v1.SetRetention`. Returns the lowest sequence retained
    /// under the rule (`None` when the log is empty / no floor exists yet).
    async fn set_retention(
        &self,
        policy: Option<crate::retention::RetentionPolicy>,
    ) -> Result<Option<u64>, ClientError> {
        let request = exoware_proto::log::retention::v1::SetRetentionRequest {
            policy: policy
                .as_ref()
                .map(exoware_proto::to_proto_retention_policy)
                .into(),
            ..Default::default()
        };
        let config = self.unary_client_config(self.retention_uri.clone());
        let client = exoware_proto::log::retention::v1::ServiceClient::new(
            self.connect_http.clone(),
            config,
        );
        let response = client
            .set_retention(request)
            .await
            .map_err(|err| client_error_from_connect(err, self.credential))?;
        Ok(response.into_owned().oldest_retained_sequence)
    }

    pub async fn health(&self) -> Result<bool, ClientError> {
        let resp = self
            .health_http
            .get(format!("{}/health", self.health_url))
            .send()
            .await?;
        Ok(resp.status().is_success())
    }

    pub async fn ready(&self) -> Result<bool, ClientError> {
        let resp = self
            .health_http
            .get(format!("{}/ready", self.health_url))
            .send()
            .await?;
        Ok(resp.status().is_success())
    }

    /// Sends a Get and returns the value and the response's sequence number, which is
    /// `None` when the response has no `Detail`.
    ///
    /// Both are read from the decoded wire view. Converting the response to an owned
    /// message would also build `Detail.extra`, a map with one `String` per entry, and no
    /// caller reads it.
    async fn send_get(
        &self,
        key: &Key,
        min_sequence_number: Option<u64>,
    ) -> Result<(Option<Bytes>, Option<u64>), ClientError> {
        if !is_valid_key_size(key.len()) {
            return Err(ClientError::WireFormat(format!(
                "key length {} is outside valid store key range ({}..={})",
                key.len(),
                keys::MIN_KEY_LEN,
                MAX_KEY_LEN
            )));
        }

        let config = self.unary_client_config(self.query_uri.clone());
        let client = QueryServiceClient::new(self.connect_http.clone(), config);
        let response = self
            .send_with_retry(|| async {
                client
                    .get(ProtoGetRequest {
                        key: key.clone(),
                        min_sequence_number,
                        ..Default::default()
                    })
                    .await
            })
            .await?;
        // Every borrowed field of an `OwnedView` points into its `bytes()`, so
        // `slice_ref` shares the value with the response buffer and can't panic.
        let body = response.into_view();
        let view = body.reborrow();
        let value = view.value.map(|value| body.bytes().slice_ref(value));
        let sequence_number = view.detail.as_option().map(|detail| detail.sequence_number);
        Ok((value, sequence_number))
    }

    async fn range_stream_internal(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        batch_size: NonZeroUsize,
        mode: RangeMode,
        options: QueryStreamReadOptions,
    ) -> Result<RangeStream, ClientError> {
        if !is_valid_key_size(start.len()) || !is_valid_key_size(end.len()) {
            return Err(ClientError::WireFormat(
                "range start/end key length is outside valid store key range".to_string(),
            ));
        }
        let config = self.streaming_client_config(self.query_uri.clone());
        let client = QueryServiceClient::new(self.connect_http.clone(), config);
        let min_sequence_number = options.min_sequence_number;
        let max_attempts = self.retry_config.max_attempts.get();
        let mut attempt = 1usize;
        loop {
            // Server-streaming RPCs cannot transparently recover mid-stream failures,
            // but retrying a transient error while opening the stream or before the
            // first frame arrives is still safe. Treat both phases as a single
            // attempt budget so range opens do not multiply retries quadratically.
            let result = within_timeout(self.rpc_timeout, async {
                let response = client
                    .range(ProtoRangeRequest {
                        start: start.clone(),
                        end: end.clone(),
                        limit: (limit != usize::MAX)
                            .then(|| u32::try_from(limit).unwrap_or(u32::MAX)),
                        batch_size: u32::try_from(batch_size.get()).unwrap_or(u32::MAX),
                        mode: mode.to_proto().into(),
                        min_sequence_number,
                        ..Default::default()
                    })
                    .await?;
                let mut stream = RangeStream::from_connect_stream(
                    response,
                    options.observed_sequence.clone(),
                    None,
                    self.credential,
                    self.rpc_timeout,
                );
                stream.prefetch_first_frame().await?;
                Ok(stream)
            })
            .await;
            match result {
                Ok(stream) => return Ok(stream),
                Err(err) => {
                    if attempt < max_attempts && is_retryable_error(&err) {
                        let delay = retry_delay_for_error(&err, attempt, self.retry_config);
                        tracing::debug!(
                            attempt,
                            max_attempts,
                            code = err.code.as_str(),
                            delay_ms = delay.as_millis() as u64,
                            "store client retrying transient stream-open error",
                        );
                        tokio::time::sleep(delay).await;
                        attempt += 1;
                        continue;
                    }
                    return Err(client_error_from_connect(err, self.credential));
                }
            }
        }
    }

    async fn range_reduce_stream_internal(
        &self,
        start: &Key,
        end: &Key,
        params: DomainRangeReduceParams,
        options: QueryStreamReadOptions,
    ) -> Result<ReduceStream, ClientError> {
        let config = self.streaming_client_config(self.query_uri.clone());
        let client = QueryServiceClient::new(self.connect_http.clone(), config);
        let proto_params = proto_to_proto_reduce_params(params);
        let min_sequence_number = options.min_sequence_number;
        let (stream, first) = self
            .send_with_retry(|| {
                within_timeout(self.rpc_timeout, async {
                    let mut stream = client
                        .reduce(ProtoWireReduceRequest {
                            start: start.clone(),
                            end: end.clone(),
                            params: Some(proto_params.clone()).into(),
                            min_sequence_number,
                            ..Default::default()
                        })
                        .await?;
                    let first = stream
                        .message::<proto_query::ReduceResponse>()
                        .await?
                        .ok_or_else(|| {
                            ConnectError::new(
                                ErrorCode::Internal,
                                "reduction stream returned no frames",
                            )
                        })?;
                    Ok((stream, first))
                })
            })
            .await?;
        let observed_sequence = options.observed_sequence;
        observe_frame_detail(
            observed_sequence.as_deref(),
            first.view().detail.as_option(),
        );
        let credential = self.credential;
        let frame_timeout = self.rpc_timeout;
        Ok(
            futures::stream::try_unfold((stream, Some(first)), move |(mut stream, first)| {
                let observed_sequence = observed_sequence.clone();
                async move {
                    let frame = if let Some(frame) = first {
                        frame
                    } else {
                        match within_timeout(frame_timeout, stream.message())
                            .await
                            .map_err(|err| client_error_from_connect(err, credential))?
                        {
                            Some(frame) => {
                                observe_frame_detail(
                                    observed_sequence.as_deref(),
                                    frame.view().detail.as_option(),
                                );
                                frame
                            }
                            None => return Ok(None),
                        }
                    };
                    Ok(Some((frame, (stream, None))))
                }
            })
            .boxed(),
        )
    }

    /// Physical `ReduceMany`, with `request`'s params prefixed and ranges encoded.
    async fn range_reduce_many_stream_internal(
        &self,
        request: ProtoReduceManyRequest,
        shapes: Arc<[ReduceManyShape]>,
        options: QueryStreamReadOptions,
    ) -> Result<ReduceManyStream, ClientError> {
        let config = self.streaming_client_config(self.query_uri.clone());
        let client = QueryServiceClient::new(self.connect_http.clone(), config);
        let min_sequence_number = options.min_sequence_number;
        // As for Reduce: retry opening the stream and its first frame only.
        let (stream, first) = self
            .send_with_retry(|| {
                within_timeout(self.rpc_timeout, async {
                    let mut stream = client
                        .reduce_many(ProtoReduceManyRequest {
                            min_sequence_number,
                            ..request.clone()
                        })
                        .await?;
                    let first = stream
                        .message::<proto_query::ReduceManyFrame>()
                        .await?
                        .ok_or_else(|| {
                            ConnectError::new(
                                ErrorCode::Internal,
                                "range_reduce_many stream returned no frames",
                            )
                        })?;
                    Ok((stream, first))
                })
            })
            .await?;
        let mut order = ReduceManyOrder {
            shapes,
            last: None,
            last_empty: false,
            sequence: None,
            min_sequence_number,
        };
        // Check a frame before its sequence moves a session's floor.
        order.check(first.view())?;
        let observed_sequence = options.observed_sequence;
        observe_frame_detail(
            observed_sequence.as_deref(),
            first.view().detail.as_option(),
        );
        let credential = self.credential;
        let frame_timeout = self.rpc_timeout;
        Ok(futures::stream::try_unfold(
            (stream, Some(first), order),
            move |(mut stream, first, mut order)| {
                let observed_sequence = observed_sequence.clone();
                async move {
                    if let Some(frame) = first {
                        return Ok(Some((frame, (stream, None, order))));
                    }
                    let Some(frame) = within_timeout(frame_timeout, stream.message())
                        .await
                        .map_err(|err| client_error_from_connect(err, credential))?
                    else {
                        order.finish()?;
                        return Ok(None);
                    };
                    order.check(frame.view())?;
                    observe_frame_detail(
                        observed_sequence.as_deref(),
                        frame.view().detail.as_option(),
                    );
                    Ok(Some((frame, (stream, None, order))))
                }
            },
        )
        .boxed())
    }

    async fn send_with_retry<F, Fut, T>(&self, mut make_request: F) -> Result<T, ClientError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, ConnectError>>,
    {
        let max_attempts = self.retry_config.max_attempts.get();
        let mut attempt = 1usize;
        loop {
            match make_request().await {
                Ok(response) => return Ok(response),
                Err(err) => {
                    if attempt < max_attempts && is_retryable_error(&err) {
                        let delay = retry_delay_for_error(&err, attempt, self.retry_config);
                        tracing::debug!(
                            attempt,
                            max_attempts,
                            code = err.code.as_str(),
                            delay_ms = delay.as_millis() as u64,
                            "store client retrying transient RPC error",
                        );
                        tokio::time::sleep(delay).await;
                        attempt += 1;
                        continue;
                    }
                    return Err(client_error_from_connect(err, self.credential));
                }
            }
        }
    }
}

fn shift_reduce_params_key_offsets(
    prefix_len: usize,
    params: &mut DomainRangeReduceParams,
) -> Result<(), StoreKeyPrefixError> {
    // A byte-aligned store prefix shifts every key field past its bytes.
    // `KeyField` offsets are byte-granular, so they shift by the whole prefix
    // length in bytes; `ZOrderKey` offsets remain bit-granular, so they shift
    // by `prefix_len * 8` bits. `prefix_len` comes from a validated
    // `StoreKeyPrefix`, so both shifts fit u16 (`MAX_KEY_LEN * 8` = 2032).
    debug_assert!(prefix_len <= MAX_KEY_LEN);
    let shift_bytes = prefix_len as u16;
    let shift_bits = shift_bytes * 8;
    for reducer in &mut params.reducers {
        if let Some(expr) = &mut reducer.expr {
            shift_expr_key_offsets(shift_bytes, shift_bits, expr)?;
        }
    }
    for expr in &mut params.group_by {
        shift_expr_key_offsets(shift_bytes, shift_bits, expr)?;
    }
    for filter in params.filter.iter_mut().chain(
        params
            .reducers
            .iter_mut()
            .filter_map(|reducer| reducer.filter.as_mut()),
    ) {
        for check in &mut filter.checks {
            shift_field_ref_key_offset(shift_bytes, shift_bits, &mut check.field)?;
        }
    }
    Ok(())
}

fn shift_expr_key_offsets(
    shift_bytes: u16,
    shift_bits: u16,
    expr: &mut KvExpr,
) -> Result<(), StoreKeyPrefixError> {
    match expr {
        KvExpr::Field(field) => shift_field_ref_key_offset(shift_bytes, shift_bits, field),
        KvExpr::Literal(_) => Ok(()),
        KvExpr::Add(left, right)
        | KvExpr::Sub(left, right)
        | KvExpr::Mul(left, right)
        | KvExpr::Div(left, right) => {
            shift_expr_key_offsets(shift_bytes, shift_bits, left)?;
            shift_expr_key_offsets(shift_bytes, shift_bits, right)
        }
        KvExpr::Lower(inner) | KvExpr::DateTruncDay(inner) | KvExpr::CastFloat64(inner) => {
            shift_expr_key_offsets(shift_bytes, shift_bits, inner)
        }
    }
}

fn shift_field_ref_key_offset(
    shift_bytes: u16,
    shift_bits: u16,
    field: &mut KvFieldRef,
) -> Result<(), StoreKeyPrefixError> {
    match field {
        KvFieldRef::Key { byte_offset, .. } => {
            *byte_offset = byte_offset.checked_add(shift_bytes).ok_or(
                StoreKeyPrefixError::KeyOffsetOverflow {
                    offset: *byte_offset,
                    shift: shift_bytes,
                },
            )?;
            Ok(())
        }
        KvFieldRef::ZOrderKey { bit_offset, .. } => {
            *bit_offset = bit_offset.checked_add(shift_bits).ok_or(
                StoreKeyPrefixError::KeyOffsetOverflow {
                    offset: *bit_offset,
                    shift: shift_bits,
                },
            )?;
            Ok(())
        }
        KvFieldRef::Value { .. } => Ok(()),
    }
}

// --- Service-grouped accessors ---------------------------------------------

#[derive(Clone, Copy, Debug)]
pub struct Ingest<'a> {
    c: &'a PrefixedStoreClient,
}

#[derive(Clone, Copy, Debug)]
pub struct Query<'a> {
    c: &'a PrefixedStoreClient,
}

#[derive(Clone, Copy, Debug)]
pub struct Prune<'a> {
    c: &'a PrefixedStoreClient,
}

#[derive(Clone, Copy, Debug)]
pub struct Retention<'a> {
    c: &'a PrefixedStoreClient,
}

#[derive(Clone, Copy, Debug)]
pub struct Stream<'a> {
    c: &'a PrefixedStoreClient,
}

impl<'a> Ingest<'a> {
    /// Write one entry in one atomic `Put`.
    pub async fn put(&self, key: &Key, value: &[u8]) -> Result<u64, ClientError> {
        self.c.put(&[(key, value)]).await
    }

    /// Write `kvs` in one atomic `Put`.
    pub async fn put_many(&self, kvs: &[(&Key, &[u8])]) -> Result<u64, ClientError> {
        self.c.put(kvs).await
    }

    /// Submit a [`StoreWriteBatch`] that has already been encoded into the
    /// physical Store keyspace.
    pub async fn put_prepared(&self, batch: &StoreWriteBatch) -> Result<u64, ClientError> {
        batch.commit(self.c.client()).await
    }
}

impl<'a> Query<'a> {
    pub async fn get(&self, key: &Key) -> Result<Option<Bytes>, ClientError> {
        self.c.get(key).await
    }

    pub async fn get_with_min_sequence_number(
        &self,
        key: &Key,
        min_sequence_number: u64,
    ) -> Result<Option<Bytes>, ClientError> {
        self.c
            .get_with_min_sequence_number(key, min_sequence_number)
            .await
    }

    pub async fn get_many(
        &self,
        keys: &[&Key],
        batch_size: NonZeroUsize,
    ) -> Result<GetManyStream, ClientError> {
        self.c.get_many(keys, batch_size).await
    }

    pub async fn get_many_with_min_sequence_number(
        &self,
        keys: &[&Key],
        batch_size: NonZeroUsize,
        min_sequence_number: u64,
    ) -> Result<GetManyStream, ClientError> {
        self.c
            .get_many_with_min_sequence_number(keys, batch_size, min_sequence_number)
            .await
    }

    /// Read several ranges at one sequence number in one `RangeMany` request.
    /// `batch_size` caps the rows per frame across all ranges.
    pub async fn range_many(
        &self,
        ranges: &[RangeManyRange],
        batch_size: NonZeroUsize,
    ) -> Result<RangeManyStream, ClientError> {
        self.c
            .range_many_internal(ranges, batch_size, QueryStreamReadOptions::default())
            .await
    }

    /// Like [`Self::range_many`], reading a store state at or after `min_sequence_number`.
    pub async fn range_many_with_min_sequence_number(
        &self,
        ranges: &[RangeManyRange],
        batch_size: NonZeroUsize,
        min_sequence_number: u64,
    ) -> Result<RangeManyStream, ClientError> {
        self.c
            .range_many_internal(
                ranges,
                batch_size,
                QueryStreamReadOptions {
                    min_sequence_number: Some(min_sequence_number),
                    observed_sequence: None,
                },
            )
            .await
    }

    /// Collect a `Range` into a `Vec`. Use `range_stream` for large scans.
    pub async fn range(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
    ) -> Result<Vec<(Key, Bytes)>, ClientError> {
        self.c.range(start, end, limit).await
    }

    pub async fn range_with_mode(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        mode: RangeMode,
    ) -> Result<Vec<(Key, Bytes)>, ClientError> {
        self.c.range_with_mode(start, end, limit, mode).await
    }

    pub async fn range_with_min_sequence_number(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        min_sequence_number: u64,
    ) -> Result<Vec<(Key, Bytes)>, ClientError> {
        self.c
            .range_with_min_sequence_number(start, end, limit, min_sequence_number)
            .await
    }

    pub async fn range_with_mode_and_min_sequence_number(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        mode: RangeMode,
        min_sequence_number: u64,
    ) -> Result<Vec<(Key, Bytes)>, ClientError> {
        self.c
            .range_with_mode_and_min_sequence_number(start, end, limit, mode, min_sequence_number)
            .await
    }

    pub async fn range_stream(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        batch_size: NonZeroUsize,
    ) -> Result<RangeStream, ClientError> {
        self.c.range_stream(start, end, limit, batch_size).await
    }

    pub async fn range_stream_with_mode(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        batch_size: NonZeroUsize,
        mode: RangeMode,
    ) -> Result<RangeStream, ClientError> {
        self.c
            .range_stream_with_mode(start, end, limit, batch_size, mode)
            .await
    }

    pub async fn range_stream_with_min_sequence_number(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        batch_size: NonZeroUsize,
        min_sequence_number: u64,
    ) -> Result<RangeStream, ClientError> {
        self.c
            .range_stream_with_min_sequence_number(
                start,
                end,
                limit,
                batch_size,
                min_sequence_number,
            )
            .await
    }

    pub async fn range_stream_with_mode_and_min_sequence_number(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        batch_size: NonZeroUsize,
        mode: RangeMode,
        min_sequence_number: u64,
    ) -> Result<RangeStream, ClientError> {
        self.c
            .range_stream_with_mode_and_min_sequence_number(
                start,
                end,
                limit,
                batch_size,
                mode,
                min_sequence_number,
            )
            .await
    }

    pub async fn range_reduce(
        &self,
        start: &Key,
        end: &Key,
        params: &DomainRangeReduceParams,
    ) -> Result<Vec<Option<KvReducedValue>>, ClientError> {
        scalar_reduce_results(self.range_reduce_stream(start, end, params).await?, params).await
    }

    pub async fn range_reduce_with_min_sequence_number(
        &self,
        start: &Key,
        end: &Key,
        params: &DomainRangeReduceParams,
        min_sequence_number: u64,
    ) -> Result<Vec<Option<KvReducedValue>>, ClientError> {
        scalar_reduce_results(
            self.range_reduce_stream_with_min_sequence_number(
                start,
                end,
                params,
                min_sequence_number,
            )
            .await?,
            params,
        )
        .await
    }

    pub async fn range_reduce_stream(
        &self,
        start: &Key,
        end: &Key,
        params: &DomainRangeReduceParams,
    ) -> Result<ReduceStream, ClientError> {
        self.c
            .range_reduce_stream_internal(start, end, params, QueryStreamReadOptions::default())
            .await
    }

    pub async fn range_reduce_stream_with_min_sequence_number(
        &self,
        start: &Key,
        end: &Key,
        params: &DomainRangeReduceParams,
        min_sequence_number: u64,
    ) -> Result<ReduceStream, ClientError> {
        self.c
            .range_reduce_stream_internal(
                start,
                end,
                params,
                QueryStreamReadOptions {
                    min_sequence_number: Some(min_sequence_number),
                    observed_sequence: None,
                },
            )
            .await
    }

    /// Run one reduction per range, all at one sequence number, in one `ReduceMany`
    /// request. Each range names its entry of `params`, and the server rejects a request
    /// with an entry no range names. Results arrive in request order.
    pub async fn range_reduce_many_stream(
        &self,
        params: &[DomainRangeReduceParams],
        ranges: &[ReduceManyRange],
    ) -> Result<ReduceManyStream, ClientError> {
        self.c
            .range_reduce_many_stream_internal(params, ranges, QueryStreamReadOptions::default())
            .await
    }

    /// Like [`Self::range_reduce_many_stream`], reading a store state at or after
    /// `min_sequence_number`.
    pub async fn range_reduce_many_stream_with_min_sequence_number(
        &self,
        params: &[DomainRangeReduceParams],
        ranges: &[ReduceManyRange],
        min_sequence_number: u64,
    ) -> Result<ReduceManyStream, ClientError> {
        self.c
            .range_reduce_many_stream_internal(
                params,
                ranges,
                QueryStreamReadOptions {
                    min_sequence_number: Some(min_sequence_number),
                    observed_sequence: None,
                },
            )
            .await
    }

    /// Scalar results of one reduction per range, indexed like `ranges`, from one
    /// `ReduceMany` request. Every params entry must be scalar.
    pub async fn range_reduce_many(
        &self,
        params: &[DomainRangeReduceParams],
        ranges: &[ReduceManyRange],
    ) -> Result<Vec<Vec<Option<KvReducedValue>>>, ClientError> {
        ensure_scalar_params(params)?;
        scalar_reduce_many_results(self.range_reduce_many_stream(params, ranges).await?).await
    }

    /// Like [`Self::range_reduce_many`], reading a store state at or after
    /// `min_sequence_number`.
    pub async fn range_reduce_many_with_min_sequence_number(
        &self,
        params: &[DomainRangeReduceParams],
        ranges: &[ReduceManyRange],
        min_sequence_number: u64,
    ) -> Result<Vec<Vec<Option<KvReducedValue>>>, ClientError> {
        ensure_scalar_params(params)?;
        scalar_reduce_many_results(
            self.range_reduce_many_stream_with_min_sequence_number(
                params,
                ranges,
                min_sequence_number,
            )
            .await?,
        )
        .await
    }
}

impl<'a> Prune<'a> {
    /// Calls `store.prune.v1.Service.Prune` with `policies` under this client's key prefix. The
    /// request replaces every policy the store holds, including policies sent under other key
    /// prefixes, so send every policy that should hold in one request. A stored policy also
    /// applies to keys written after the request. Pruning is best effort. Keys a policy selects
    /// can stay readable for a while, and keys can still be removed for a while after a request
    /// replaces the policy that selected them.
    pub async fn prune(
        &self,
        policies: &[crate::prune_policy::PrunePolicy],
    ) -> Result<(), ClientError> {
        self.c.apply_prune_policies(policies).await
    }
}

impl<'a> Stream<'a> {
    /// Calls `log.stream.v1.Service.Subscribe`. See `StreamSubscription::next`
    /// for consuming delivered frames. `since_sequence_number = None` starts
    /// live from the next Put. `Some(N)` replays retained batches before
    /// transitioning to live, and never delivers a batch below `N`, even when
    /// `N` is past the latest published batch. An evicted `since` returns a
    /// `ConnectError::out_of_range` carrying `ErrorInfo.reason = "BATCH_EVICTED"`.
    pub async fn subscribe(
        &self,
        filter: crate::stream_filter::StreamFilter,
        since_sequence_number: Option<u64>,
    ) -> Result<StreamSubscription, ClientError> {
        self.c.subscribe(filter, since_sequence_number).await
    }

    /// Calls `log.stream.v1.Service.Get`. `Ok(None)` collapses the server's
    /// `BATCH_EVICTED` / `BATCH_NOT_FOUND` error details.
    pub async fn get_batch(&self, sequence_number: u64) -> Result<Option<StoreBatch>, ClientError> {
        self.c.get_batch(sequence_number).await
    }
}

impl<'a> Retention<'a> {
    /// Install the sequence-log retention rule through
    /// `log.retention.v1.Service.SetRetention`. The rule is stored. Batches
    /// below its floor are evicted, and they can stay readable for a while
    /// after the call. Eviction surfaces to `log.stream.v1` subscribers as
    /// `BATCH_EVICTED`. Returns the lowest sequence retained under the rule
    /// (`None` when the log is empty / no floor exists yet).
    pub async fn set_retention(
        &self,
        policy: crate::retention::RetentionPolicy,
    ) -> Result<Option<u64>, ClientError> {
        self.c.set_retention(Some(policy)).await
    }

    /// Remove the sequence-log retention rule by sending
    /// `log.retention.v1.Service.SetRetention` with no policy. Clearing a rule
    /// does not bring evicted batches back. Returns the lowest retained
    /// sequence (`None` when the log is empty).
    pub async fn clear_retention(&self) -> Result<Option<u64>, ClientError> {
        self.c.set_retention(None).await
    }
}

impl ReadSession {
    /// Create a session whose floor advances to the highest observed sequence.
    /// `None` starts without a floor, and `Some(0)` requires sequence zero.
    pub fn monotonic(store: PrefixedStoreClient, initial_floor: Option<u64>) -> Self {
        Self::new(store, initial_floor, ReadPolicy::Monotonic)
    }

    /// Create a session whose read floor stays fixed as sequences are observed.
    /// `None` sends no floor, and `Some(0)` requires sequence zero.
    pub fn fixed(store: PrefixedStoreClient, floor: Option<u64>) -> Self {
        Self::new(store, floor, ReadPolicy::Fixed)
    }

    fn new(client: PrefixedStoreClient, configured_floor: Option<u64>, policy: ReadPolicy) -> Self {
        Self {
            client,
            policy,
            configured_floor,
            observed_sequence: Arc::new(ObservedSequence::default()),
        }
    }

    /// Minimum Store sequence requested by subsequent reads.
    ///
    /// Returns `None` when no sequence is required.
    pub fn min_sequence_number(&self) -> Option<u64> {
        match self.policy {
            ReadPolicy::Fixed => self.configured_floor,
            ReadPolicy::Monotonic => self.configured_floor.max(self.observed_sequence.get()),
        }
    }

    /// Derive a reader with at least the requested minimum sequence.
    ///
    /// Raises the derived handle's floor if needed, leaving the original handle's
    /// configured floor unchanged. Both handles share observations, but the
    /// supplied requirement is not itself an observation.
    pub fn with_min_sequence_number(&self, min_sequence_number: u64) -> Self {
        let mut session = self.clone();
        if Some(min_sequence_number) > self.min_sequence_number() {
            session.configured_floor = Some(min_sequence_number);
        }
        session
    }

    /// Highest Store sequence this session has observed, from a read response or a
    /// recorded write.
    ///
    /// Returns `None` until the first observation.
    pub fn evaluated_sequence(&self) -> Option<u64> {
        self.observed_sequence.get()
    }

    /// Record the sequence a write committed at, with the same effect as a read
    /// observation.
    pub fn observe_write(&self, sequence_number: u64) {
        self.observed_sequence.observe(sequence_number);
    }

    /// Share this session's freshness state with another store handle for the same Store.
    pub fn with_store(&self, store: PrefixedStoreClient) -> Self {
        Self {
            client: store,
            ..self.clone()
        }
    }

    /// Fetch a historical log batch and record its sequence before returning it.
    pub async fn get_batch(&self, sequence_number: u64) -> Result<Option<StoreBatch>, ClientError> {
        let batch = self.client.get_batch(sequence_number).await?;
        if let Some(batch) = &batch {
            self.observed_sequence.observe(batch.sequence_number);
        }
        Ok(batch)
    }

    /// Subscribe to log batches, recording each sequence before delivery.
    pub async fn subscribe(
        &self,
        filter: crate::stream_filter::StreamFilter,
        since_sequence_number: Option<u64>,
    ) -> Result<StreamSubscription, ClientError> {
        let mut subscription = self.client.subscribe(filter, since_sequence_number).await?;
        subscription.observed_sequence = Some(self.observed_sequence.clone());
        Ok(subscription)
    }

    pub async fn get(&self, key: &Key) -> Result<Option<Bytes>, ClientError> {
        let (value, sequence_number) = self
            .client
            .send_get(key, self.min_sequence_number())
            .await?;
        if let Some(sequence_number) = sequence_number {
            self.observed_sequence.observe(sequence_number);
        }
        Ok(value)
    }

    pub async fn get_many(
        &self,
        keys: &[&Key],
        batch_size: NonZeroUsize,
    ) -> Result<GetManyStream, ClientError> {
        self.client
            .get_many_internal(
                keys,
                batch_size,
                self.min_sequence_number(),
                Some(self.observed_sequence.clone()),
            )
            .await
    }

    /// Read several ranges at one sequence number, at or after the session's floor.
    pub async fn range_many(
        &self,
        ranges: &[RangeManyRange],
        batch_size: NonZeroUsize,
    ) -> Result<RangeManyStream, ClientError> {
        self.client
            .range_many_internal(ranges, batch_size, self.read_options())
            .await
    }

    pub async fn range(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
    ) -> Result<Vec<(Key, Bytes)>, ClientError> {
        self.range_with_mode(start, end, limit, RangeMode::Forward)
            .await
    }

    pub async fn range_with_mode(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        mode: RangeMode,
    ) -> Result<Vec<(Key, Bytes)>, ClientError> {
        self.range_stream_with_mode(
            start,
            end,
            limit,
            NonZeroUsize::new(limit).unwrap_or(NonZeroUsize::MIN),
            mode,
        )
        .await?
        .collect()
        .await
    }

    pub async fn range_stream(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        batch_size: NonZeroUsize,
    ) -> Result<RangeStream, ClientError> {
        self.range_stream_with_mode(start, end, limit, batch_size, RangeMode::Forward)
            .await
    }

    pub async fn range_stream_with_mode(
        &self,
        start: &Key,
        end: &Key,
        limit: usize,
        batch_size: NonZeroUsize,
        mode: RangeMode,
    ) -> Result<RangeStream, ClientError> {
        self.client
            .range_stream_internal(start, end, limit, batch_size, mode, self.read_options())
            .await
    }

    pub async fn range_reduce(
        &self,
        start: &Key,
        end: &Key,
        params: &DomainRangeReduceParams,
    ) -> Result<Vec<Option<KvReducedValue>>, ClientError> {
        scalar_reduce_results(self.range_reduce_stream(start, end, params).await?, params).await
    }

    pub async fn range_reduce_stream(
        &self,
        start: &Key,
        end: &Key,
        params: &DomainRangeReduceParams,
    ) -> Result<ReduceStream, ClientError> {
        self.client
            .range_reduce_stream_internal(start, end, params, self.read_options())
            .await
    }

    /// Run one reduction per range, all at one sequence number, in one `ReduceMany`
    /// request. Each range names its entry of `params`, and the server rejects a request
    /// with an entry no range names. Results arrive in request order.
    pub async fn range_reduce_many_stream(
        &self,
        params: &[DomainRangeReduceParams],
        ranges: &[ReduceManyRange],
    ) -> Result<ReduceManyStream, ClientError> {
        self.client
            .range_reduce_many_stream_internal(params, ranges, self.read_options())
            .await
    }

    /// Scalar results of one reduction per range, indexed like `ranges`, from one
    /// `ReduceMany` request. Every params entry must be scalar.
    pub async fn range_reduce_many(
        &self,
        params: &[DomainRangeReduceParams],
        ranges: &[ReduceManyRange],
    ) -> Result<Vec<Vec<Option<KvReducedValue>>>, ClientError> {
        ensure_scalar_params(params)?;
        scalar_reduce_many_results(self.range_reduce_many_stream(params, ranges).await?).await
    }

    /// Options for a read in this session: its floor, and where to record sequence numbers.
    fn read_options(&self) -> QueryStreamReadOptions {
        QueryStreamReadOptions {
            min_sequence_number: self.min_sequence_number(),
            observed_sequence: Some(self.observed_sequence.clone()),
        }
    }
}

/// Bounds one wait on the server by the request timeout.
///
/// A stream calls this once per frame, so the timeout ends a stalled stream without limiting how
/// long a delivering stream may run.
async fn within_timeout<T>(
    timeout: Duration,
    future: impl std::future::Future<Output = Result<T, ConnectError>>,
) -> Result<T, ConnectError> {
    tokio::time::timeout(timeout, future)
        .await
        .map_err(|_| ConnectError::deadline_exceeded("client-side deadline exceeded"))?
}

fn put_retry_delay_for_error(
    err: &ConnectError,
    attempt: usize,
    retry_config: RetryConfig,
) -> Option<Duration> {
    if err.code != ErrorCode::ResourceExhausted {
        return None;
    }

    // Duplicate details can hide a conflicting rejection in the shared decoder.
    for (type_name, type_url) in [
        (
            "google.rpc.ErrorInfo",
            proto::google::rpc::ErrorInfo::TYPE_URL,
        ),
        (
            "google.rpc.RetryInfo",
            proto::google::rpc::RetryInfo::TYPE_URL,
        ),
    ] {
        if err
            .details
            .iter()
            .filter(|detail| detail.type_url == type_name || detail.type_url == type_url)
            .count()
            != 1
        {
            return None;
        }
    }

    // Only this rejection guarantees that the backend has not received the batch.
    let decoded = proto_decode_connect_error(err).ok()?;
    let info = decoded.error_info?;
    if info.domain != INGEST_ERROR_DOMAIN || info.reason != INGEST_ADMISSION_EXHAUSTED_REASON {
        return None;
    }
    let retry_info = decoded.retry_info?;
    let delay = retry_info.retry_delay.as_option()?;
    if !(0..=315_576_000_000).contains(&delay.seconds) || !(0..1_000_000_000).contains(&delay.nanos)
    {
        return None;
    }
    let hint = Duration::new(delay.seconds as u64, delay.nanos as u32);
    if hint.is_zero() || hint > retry_config.max_backoff {
        return None;
    }

    // Jitter spreads repeated admission attempts without undercutting the server's floor.
    let backoff = retry_backoff_delay(attempt, retry_config);
    let minimum = hint.max(backoff);
    let maximum = minimum
        .saturating_add(backoff)
        .min(retry_config.max_backoff);
    let nanos = rand::rng().random_range(minimum.as_nanos()..=maximum.as_nanos());
    Some(Duration::new(
        (nanos / 1_000_000_000) as u64,
        (nanos % 1_000_000_000) as u32,
    ))
}

const fn is_retryable_error(err: &ConnectError) -> bool {
    matches!(
        err.code,
        ErrorCode::Aborted
            | ErrorCode::ResourceExhausted
            | ErrorCode::Unavailable
            | ErrorCode::Unknown
            // Retrying `internal` is a trade-off: proxies and load balancers sometimes surface
            // transient faults this way; idempotent reads use a small attempt budget so we do not
            // spin forever. Prefer interpreting `google.rpc.RetryInfo` when present (see
            // `retry_delay_for_error`).
            | ErrorCode::Internal
    )
}

fn retry_delay_for_error(
    err: &ConnectError,
    attempt: usize,
    retry_config: RetryConfig,
) -> Duration {
    if let Ok(decoded) = proto_decode_connect_error(err) {
        if let Some(retry_info) = decoded.retry_info {
            if let Some(delay) = retry_info.retry_delay.as_option() {
                let secs = u64::try_from(delay.seconds).unwrap_or(0);
                let nanos = u32::try_from(delay.nanos.max(0)).unwrap_or(0);
                let hinted = Duration::new(secs, nanos);
                if !hinted.is_zero() {
                    return hinted.min(retry_config.max_backoff);
                }
            }
        }
    }
    retry_backoff_delay(attempt, retry_config)
}

fn retry_backoff_delay(attempt: usize, retry_config: RetryConfig) -> Duration {
    let exponent = (attempt.saturating_sub(1)).min(20) as u32;
    let factor = 1u128 << exponent;
    let base_ms = retry_config.initial_backoff.as_millis();
    let capped_ms = base_ms
        .saturating_mul(factor)
        .min(retry_config.max_backoff.as_millis());
    Duration::from_millis(capped_ms.min(u64::MAX as u128) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kv_codec::{KvFieldKind, KvPredicate, KvPredicateCheck, KvPredicateConstraint};
    use buffa::Message as _;
    use buffa_types::google::protobuf::Duration as ProtoDuration;
    use commonware_macros::boxed;
    use connectrpc::{
        compression::{CompressionProvider, GzipProvider, ZstdProvider},
        error::ErrorDetail,
    };
    use exoware_proto::{common::Entry as ProtoEntry, query::TraversalMode as ProtoTraversalMode};
    use http::header::{ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING};
    use http_body_util::BodyExt;

    #[derive(Clone, Debug, Default)]
    struct RecordingTransport {
        requests: Arc<std::sync::Mutex<Vec<(http::Uri, http::HeaderMap)>>>,
        bodies: Arc<std::sync::Mutex<Vec<Bytes>>>,
    }

    impl RecordingTransport {
        fn requests(&self) -> Vec<(http::Uri, http::HeaderMap)> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl connectrpc::client::ClientTransport for RecordingTransport {
        type ResponseBody =
            http_body_util::combinators::UnsyncBoxBody<Bytes, std::convert::Infallible>;
        type Error = ConnectError;

        fn send(
            &self,
            request: http::Request<connectrpc::client::ClientBody>,
        ) -> connectrpc::client::BoxFuture<
            'static,
            Result<http::Response<Self::ResponseBody>, Self::Error>,
        > {
            self.requests
                .lock()
                .unwrap()
                .push((request.uri().clone(), request.headers().clone()));
            let bodies = self.bodies.clone();
            Box::pin(async move {
                let body = request.into_body().collect().await.unwrap().to_bytes();
                bodies.lock().unwrap().push(body);
                Err(ConnectError::unavailable("recorded test request"))
            })
        }
    }

    #[derive(Clone, Debug)]
    struct GzipResponseTransport {
        body: Bytes,
    }

    impl connectrpc::client::ClientTransport for GzipResponseTransport {
        type ResponseBody =
            http_body_util::combinators::UnsyncBoxBody<Bytes, std::convert::Infallible>;
        type Error = ConnectError;

        fn send(
            &self,
            _request: http::Request<connectrpc::client::ClientBody>,
        ) -> connectrpc::client::BoxFuture<
            'static,
            Result<http::Response<Self::ResponseBody>, Self::Error>,
        > {
            let body = self.body.clone();
            Box::pin(async move {
                Ok(http::Response::builder()
                    .header(http::header::CONTENT_TYPE, "application/proto")
                    .header(CONTENT_ENCODING, "gzip")
                    .body(http_body_util::Full::new(body).boxed_unsync())
                    .unwrap())
            })
        }
    }

    /// Answers each request to `path` with the next scripted body and records the
    /// decoded requests.
    struct ReduceTransport<R = proto_query::ReduceRequest> {
        /// The RPC path every request must have.
        path: &'static str,
        bodies: Arc<std::sync::Mutex<std::collections::VecDeque<Bytes>>>,
        requests: Arc<std::sync::Mutex<Vec<R>>>,
    }

    impl<R> Clone for ReduceTransport<R> {
        fn clone(&self) -> Self {
            Self {
                path: self.path,
                bodies: self.bodies.clone(),
                requests: self.requests.clone(),
            }
        }
    }

    impl ReduceTransport {
        fn new(bodies: impl IntoIterator<Item = Bytes>) -> Self {
            Self::for_path("/store.query.v1.Service/Reduce", bodies)
        }
    }

    impl ReduceTransport<proto_query::ReduceManyRequest> {
        fn reduce_many(bodies: impl IntoIterator<Item = Bytes>) -> Self {
            Self::for_path("/store.query.v1.Service/ReduceMany", bodies)
        }
    }

    impl<R> ReduceTransport<R> {
        fn for_path(path: &'static str, bodies: impl IntoIterator<Item = Bytes>) -> Self {
            Self {
                path,
                bodies: Arc::new(std::sync::Mutex::new(bodies.into_iter().collect())),
                requests: Arc::default(),
            }
        }
    }

    impl<R: buffa::Message + Send + 'static> connectrpc::client::ClientTransport
        for ReduceTransport<R>
    {
        type ResponseBody = http_body_util::Full<Bytes>;
        type Error = ConnectError;

        fn send(
            &self,
            request: http::Request<connectrpc::client::ClientBody>,
        ) -> connectrpc::client::BoxFuture<
            'static,
            Result<http::Response<Self::ResponseBody>, Self::Error>,
        > {
            use http_body_util::BodyExt;

            let transport = self.clone();
            Box::pin(async move {
                assert_eq!(request.uri().path(), transport.path);
                let body = request.into_body().collect().await.unwrap().to_bytes();
                let mut body = bytes::BytesMut::from(body.as_ref());
                let envelope = connectrpc::envelope::Envelope::decode(&mut body)
                    .unwrap()
                    .unwrap();
                assert!(!envelope.is_compressed());
                assert!(body.is_empty());
                let request = R::decode_from_slice(&envelope.data).unwrap();
                transport.requests.lock().unwrap().push(request);
                let body = transport
                    .bodies
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("unexpected retry");
                Ok(http::Response::builder()
                    .header("content-type", "application/connect+proto")
                    .body(http_body_util::Full::new(body))
                    .unwrap())
            })
        }
    }

    type PendingBodyReceiver = futures::channel::mpsc::UnboundedReceiver<
        Result<http_body::Frame<Bytes>, std::convert::Infallible>,
    >;

    #[derive(Clone)]
    struct PendingBodyTransport {
        receiver: Arc<std::sync::Mutex<Option<PendingBodyReceiver>>>,
        encoding: Option<&'static str>,
    }

    impl connectrpc::client::ClientTransport for PendingBodyTransport {
        type ResponseBody =
            http_body_util::combinators::UnsyncBoxBody<Bytes, std::convert::Infallible>;
        type Error = ConnectError;

        fn send(
            &self,
            _request: http::Request<connectrpc::client::ClientBody>,
        ) -> connectrpc::client::BoxFuture<
            'static,
            Result<http::Response<Self::ResponseBody>, Self::Error>,
        > {
            use http_body_util::BodyExt;

            let receiver = self.receiver.lock().unwrap().take().unwrap();
            let encoding = self.encoding;
            Box::pin(async move {
                let mut builder =
                    http::Response::builder().header("content-type", "application/connect+proto");
                if let Some(encoding) = encoding {
                    builder = builder.header("connect-content-encoding", encoding);
                }
                Ok(builder
                    .body(http_body_util::StreamBody::new(receiver).boxed_unsync())
                    .unwrap())
            })
        }
    }

    #[tokio::test]
    async fn reduce_delivers_a_frame_before_eof_and_drop_cancels_the_body() {
        let (sender, receiver) = futures::channel::mpsc::unbounded();
        let transport = PendingBodyTransport {
            receiver: Arc::new(std::sync::Mutex::new(Some(receiver))),
            encoding: None,
        };
        let client = StoreClient::builder()
            .url("http://query.internal")
            .retry_config(RetryConfig::disabled())
            .client_transport(transport)
            .build()
            .unwrap()
            .prefixed(StoreKeyPrefix::new("tenant/").unwrap());
        use buffa::Message;
        let first =
            connectrpc::envelope::Envelope::data(count_frame(None).encode_to_bytes()).encode();
        sender
            .unbounded_send(Ok(http_body::Frame::data(first)))
            .unwrap();
        let mut stream = client
            .query()
            .range_reduce_stream(
                &Bytes::from_static(b"a"),
                &Bytes::from_static(b"z"),
                &count_request(),
            )
            .await
            .unwrap();
        assert_eq!(
            stream.next().await.unwrap().unwrap().view().results.len(),
            1
        );
        assert!(!sender.is_closed());
        drop(stream);
        assert!(sender.is_closed());
    }

    fn stream_body<M: buffa::Message>(frames: &[M], final_status: &[u8]) -> Bytes {
        let mut body = Vec::new();
        for frame in frames {
            body.extend_from_slice(
                &connectrpc::envelope::Envelope::data(frame.encode_to_bytes()).encode(),
            );
        }
        body.extend_from_slice(
            &connectrpc::envelope::Envelope::end_stream(Bytes::copy_from_slice(final_status))
                .encode(),
        );
        body.into()
    }

    fn count_request() -> DomainRangeReduceParams {
        DomainRangeReduceParams {
            reducers: vec![RangeReducerSpec {
                filter: None,
                op: RangeReduceOp::CountAll,
                expr: None,
            }],
            group_by: Vec::new(),
            filter: None,
        }
    }

    fn count_frame(sequence: Option<u64>) -> proto_query::ReduceResponse {
        proto_query::ReduceResponse {
            results: vec![proto_query::RangeReduceResult {
                value: Some(to_proto_reduced_value(KvReducedValue::UInt64(3))).into(),
                ..Default::default()
            }],
            detail: sequence
                .map(|sequence_number| proto_query::Detail {
                    sequence_number,
                    ..Default::default()
                })
                .into(),
            ..Default::default()
        }
    }

    fn reduce_test_client<R: buffa::Message + Send + 'static>(
        transport: ReduceTransport<R>,
    ) -> PrefixedStoreClient {
        StoreClient::builder()
            .url("http://query.internal")
            .retry_config(RetryConfig {
                max_attempts: NonZeroUsize::new(2).unwrap(),
                initial_backoff: Duration::ZERO,
                max_backoff: Duration::ZERO,
            })
            .client_transport(transport)
            .build()
            .unwrap()
            .prefixed(StoreKeyPrefix::new("tenant/").unwrap())
    }

    #[tokio::test]
    async fn reduce_retries_before_first_frame_and_observes_response_details() {
        let transport = ReduceTransport::new([
            stream_body::<proto_query::ReduceResponse>(
                &[],
                br#"{"error":{"code":"unavailable","message":"retry open"}}"#,
            ),
            stream_body(&[count_frame(None), count_frame(Some(47))], b"{}"),
            stream_body(&[count_frame(Some(50))], b"{}"),
        ]);
        let session = reduce_test_client(transport.clone()).create_session();
        let start = Bytes::from_static(b"a");
        let end = Bytes::from_static(b"z");
        let request = count_request();
        let mut stream = session
            .range_reduce_stream(&start, &end, &request)
            .await
            .unwrap();
        assert_eq!(transport.requests.lock().unwrap().len(), 2);
        assert_eq!(session.min_sequence_number(), None);
        assert!(stream
            .next()
            .await
            .unwrap()
            .unwrap()
            .view()
            .detail
            .as_option()
            .is_none());
        assert_eq!(session.min_sequence_number(), None);
        assert_eq!(
            stream
                .next()
                .await
                .unwrap()
                .unwrap()
                .view()
                .detail
                .sequence_number,
            47
        );
        assert_eq!(session.min_sequence_number(), Some(47));
        assert!(stream.next().await.is_none());
        assert_eq!(
            session.range_reduce(&start, &end, &request).await.unwrap(),
            vec![Some(KvReducedValue::UInt64(3))]
        );
        assert_eq!(session.min_sequence_number(), Some(50));
        let requests = transport.requests.lock().unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0].min_sequence_number, None);
        assert_eq!(requests[1].min_sequence_number, None);
        assert_eq!(requests[2].min_sequence_number, Some(47));
        assert_eq!(requests[2].start.as_ref(), b"tenant/a");
        assert_eq!(requests[2].end.as_ref(), b"tenant/z");
    }

    #[tokio::test]
    async fn reduce_never_retries_after_a_result_frame() {
        let transport = ReduceTransport::new([stream_body(
            &[count_frame(None)],
            br#"{"error":{"code":"unavailable","message":"failed after results"}}"#,
        )]);
        let client = reduce_test_client(transport.clone());
        let mut stream = client
            .query()
            .range_reduce_stream(
                &Bytes::from_static(b"a"),
                &Bytes::from_static(b"z"),
                &count_request(),
            )
            .await
            .unwrap();
        assert_eq!(
            stream.next().await.unwrap().unwrap().view().results.len(),
            1
        );
        assert_eq!(
            stream.next().await.unwrap().unwrap_err().rpc_code(),
            Some(ErrorCode::Unavailable)
        );
        assert!(stream.next().await.is_none());
        assert_eq!(transport.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn scalar_reduce_validates_frame_count_shape_and_final_status() {
        let request = count_request();
        for frames in [
            vec![],
            vec![proto_query::ReduceResponse::default()],
            vec![count_frame(Some(1)), count_frame(Some(1))],
            vec![proto_query::ReduceResponse {
                groups: vec![proto_query::RangeReduceGroup::default()],
                ..count_frame(Some(1))
            }],
        ] {
            let stream = futures::stream::iter(
                frames
                    .into_iter()
                    .map(|frame| Ok(connectrpc::StreamMessage::from_message(&frame))),
            )
            .boxed();
            assert!(matches!(
                scalar_reduce_results(stream, &request).await,
                Err(ClientError::WireFormat(_))
            ));
        }
        let stream = futures::stream::iter([
            Ok(connectrpc::StreamMessage::from_message(&count_frame(Some(
                1,
            )))),
            Err(ClientError::Rpc(Box::new(ConnectError::unavailable(
                "final status",
            )))),
        ])
        .boxed();
        assert_eq!(
            scalar_reduce_results(stream, &request)
                .await
                .unwrap_err()
                .rpc_code(),
            Some(ErrorCode::Unavailable)
        );
    }

    /// One ReduceMany frame holding a count of 3 for each of `ranges`.
    fn count_many_frame(ranges: &[u32], sequence: u64) -> proto_query::ReduceManyFrame {
        proto_query::ReduceManyFrame {
            results: ranges
                .iter()
                .map(|&range| proto_query::ReduceManyResult {
                    range_index: range,
                    results: count_frame(None).results,
                    ..Default::default()
                })
                .collect(),
            detail: Some(proto_query::Detail {
                sequence_number: sequence,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        }
    }

    /// One range from `a` to `z` for each params index given.
    fn reduce_ranges(params: &[usize]) -> Vec<ReduceManyRange> {
        params
            .iter()
            .map(|&params| ReduceManyRange {
                start: Bytes::from_static(b"a"),
                end: Bytes::from_static(b"z"),
                params_index: params,
            })
            .collect()
    }

    #[tokio::test]
    async fn reduce_many_prefixes_once_and_retries_before_the_first_frame() {
        let unavailable = br#"{"error":{"code":"unavailable","message":"retry open"}}"#;
        let transport = ReduceTransport::reduce_many([
            stream_body::<proto_query::ReduceManyFrame>(&[], unavailable),
            stream_body(
                &[count_many_frame(&[0, 1], 48), count_many_frame(&[2], 48)],
                b"{}",
            ),
        ]);
        let session = reduce_test_client(transport.clone()).create_session();
        // A key expression shows the prefix shift is applied exactly once.
        let sum_key = DomainRangeReduceParams {
            reducers: vec![RangeReducerSpec {
                filter: None,
                op: RangeReduceOp::SumField,
                expr: Some(KvExpr::Field(KvFieldRef::Key {
                    byte_offset: 1,
                    kind: kv_codec::KvFieldKind::UInt64,
                })),
            }],
            ..count_request()
        };
        let params = [count_request(), sum_key.clone()];
        let results = session
            .range_reduce_many(&params, &reduce_ranges(&[0, 1, 1]))
            .await
            .unwrap();
        let three = vec![Some(KvReducedValue::UInt64(3))];
        assert_eq!(results, [three.clone(), three.clone(), three]);
        assert_eq!(session.min_sequence_number(), Some(48));
        let requests = transport.requests.lock().unwrap();
        assert_eq!(requests.len(), 2, "a failed open is retried");
        let mut shifted = sum_key;
        shift_reduce_params_key_offsets(b"tenant/".len(), &mut shifted).unwrap();
        assert_ne!(shifted, params[1]);
        assert_eq!(
            requests[1].params,
            [
                proto_to_proto_reduce_params(params[0].clone()),
                proto_to_proto_reduce_params(shifted)
            ]
        );
        assert_eq!(
            requests[1]
                .ranges
                .iter()
                .map(|range| (&range.start[..], &range.end[..], range.params_index))
                .collect::<Vec<_>>(),
            [
                (&b"tenant/a"[..], &b"tenant/z"[..], 0),
                (b"tenant/a", b"tenant/z", 1),
                (b"tenant/a", b"tenant/z", 1)
            ]
        );
    }

    #[tokio::test]
    async fn reduce_many_rejects_frames_out_of_order_or_out_of_shape() {
        let grouped = DomainRangeReduceParams {
            group_by: vec![KvExpr::Field(KvFieldRef::Key {
                byte_offset: 0,
                kind: kv_codec::KvFieldKind::UInt64,
            })],
            ..count_request()
        };
        // One group with a null key and one value, as `grouped` asks for.
        let group = proto_query::ReduceManyResult {
            range_index: 1,
            groups: vec![proto_query::RangeReduceGroup {
                group_values_present: vec![false],
                results: vec![proto_query::RangeReduceResult::default()],
                ..Default::default()
            }],
            ..Default::default()
        };
        // Range 1 reporting that it has no groups.
        let empty_group = proto_query::ReduceManyResult {
            range_index: 1,
            ..Default::default()
        };
        let frame = |results: Vec<proto_query::ReduceManyResult>| proto_query::ReduceManyFrame {
            results,
            ..count_many_frame(&[], 1)
        };
        let bad = [
            (
                vec![frame(count_many_frame(&[1, 0], 1).results)],
                "arrived out of order",
            ),
            (
                vec![frame(count_many_frame(&[0, 0, 1], 1).results)],
                "reported more than once",
            ),
            (
                vec![frame(count_many_frame(&[0, 2], 1).results)],
                "the request has 2 ranges",
            ),
            (
                vec![frame(vec![proto_query::ReduceManyResult {
                    range_index: 0,
                    ..group.clone()
                }])],
                "invalid result shape",
            ),
            // The right number of results, but groups as well.
            (
                vec![frame(vec![proto_query::ReduceManyResult {
                    range_index: 0,
                    results: count_many_frame(&[0], 1).results[0].results.clone(),
                    ..group.clone()
                }])],
                "invalid result shape",
            ),
            // The second frame names another sequence number.
            (
                vec![
                    count_many_frame(&[0], 1),
                    proto_query::ReduceManyFrame {
                        results: vec![group.clone()],
                        ..count_many_frame(&[], 2)
                    },
                ],
                "is at sequence number 2, but an earlier frame was at 1",
            ),
            (
                vec![proto_query::ReduceManyFrame {
                    results: count_many_frame(&[0], 1).results,
                    ..Default::default()
                }],
                "carries no sequence number",
            ),
            // A group without the key slot and value the params call for.
            (
                vec![frame(vec![
                    count_many_frame(&[0], 1).results[0].clone(),
                    proto_query::ReduceManyResult {
                        range_index: 1,
                        groups: vec![proto_query::RangeReduceGroup::default()],
                        ..Default::default()
                    },
                ])],
                "a group of an invalid shape",
            ),
            (
                vec![frame(count_many_frame(&[0, 1], 1).results)],
                "returned scalar results",
            ),
            // A frame without results passes, then the stream ends early.
            (
                vec![frame(count_many_frame(&[0], 1).results), frame(Vec::new())],
                "ended after 1 of 2 ranges",
            ),
            // A present key slot without its value, and a value without a present slot.
            (
                vec![frame(vec![
                    count_many_frame(&[0], 1).results[0].clone(),
                    proto_query::ReduceManyResult {
                        groups: vec![proto_query::RangeReduceGroup {
                            group_values_present: vec![true],
                            results: vec![proto_query::RangeReduceResult::default()],
                            ..Default::default()
                        }],
                        ..group.clone()
                    },
                ])],
                "a group of an invalid shape",
            ),
            (
                vec![frame(vec![
                    count_many_frame(&[0], 1).results[0].clone(),
                    proto_query::ReduceManyResult {
                        groups: vec![proto_query::RangeReduceGroup {
                            group_values: vec![Default::default()],
                            ..group.groups[0].clone()
                        }],
                        ..group.clone()
                    },
                ])],
                "a group of an invalid shape",
            ),
            // A grouped range reports no groups only once, and never beside groups.
            (
                vec![frame(vec![
                    count_many_frame(&[0], 1).results[0].clone(),
                    empty_group.clone(),
                    empty_group.clone(),
                ])],
                "reported no groups",
            ),
            (
                vec![frame(vec![
                    count_many_frame(&[0], 1).results[0].clone(),
                    empty_group.clone(),
                    group.clone(),
                ])],
                "reported no groups",
            ),
            (
                vec![
                    frame(vec![
                        count_many_frame(&[0], 1).results[0].clone(),
                        group.clone(),
                    ]),
                    frame(vec![empty_group.clone()]),
                ],
                "reported no groups",
            ),
        ];
        for (frames, expected) in bad {
            let transport = ReduceTransport::reduce_many([stream_body(&frames, b"{}")]);
            let client = reduce_test_client(transport);
            // A bad first frame fails the call, a later one fails the stream.
            let error = match client
                .query()
                .range_reduce_many_stream(
                    &[count_request(), grouped.clone()],
                    &reduce_ranges(&[0, 1]),
                )
                .await
            {
                Err(error) => error,
                Ok(stream) => stream
                    .collect::<Vec<_>>()
                    .await
                    .pop()
                    .unwrap()
                    .expect_err("the stream must fail"),
            };
            assert!(
                matches!(&error, ClientError::WireFormat(message) if message.contains(expected)),
                "{expected}: {error:?}"
            );
        }

        // A grouped range may spread its groups over several results and frames.
        let frames = [
            frame(vec![
                count_many_frame(&[0], 1).results[0].clone(),
                group.clone(),
            ]),
            frame(vec![group.clone()]),
        ];
        let transport = ReduceTransport::reduce_many([stream_body(&frames, b"{}")]);
        let stream = reduce_test_client(transport)
            .query()
            .range_reduce_many_stream(&[count_request(), grouped], &reduce_ranges(&[0, 1]))
            .await
            .unwrap();
        assert!(stream.collect::<Vec<_>>().await.iter().all(Result::is_ok));
    }

    #[tokio::test]
    async fn reduce_many_errors_after_the_first_frame_reach_the_caller() {
        let unavailable = br#"{"error":{"code":"unavailable","message":"after results"}}"#;
        // A stream hands its error to the caller and sends no second request.
        let transport =
            ReduceTransport::reduce_many([stream_body(&[count_many_frame(&[0], 1)], unavailable)]);
        let items = reduce_test_client(transport.clone())
            .query()
            .range_reduce_many_stream(&[count_request()], &reduce_ranges(&[0, 0]))
            .await
            .unwrap()
            .collect::<Vec<_>>()
            .await;
        assert!(items[0].is_ok());
        assert_eq!(
            items[1].as_ref().unwrap_err().rpc_code(),
            Some(ErrorCode::Unavailable)
        );
        assert_eq!(transport.requests.lock().unwrap().len(), 1);

        // So does a scalar read, which collects the same stream.
        let transport =
            ReduceTransport::reduce_many([stream_body(&[count_many_frame(&[0], 1)], unavailable)]);
        let error = reduce_test_client(transport.clone())
            .query()
            .range_reduce_many(&[count_request()], &reduce_ranges(&[0, 0]))
            .await
            .unwrap_err();
        assert_eq!(error.rpc_code(), Some(ErrorCode::Unavailable));
        assert_eq!(transport.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn reduce_many_rejects_a_frame_before_it_moves_the_session_floor() {
        // Range 1 before range 0, at sequence 50.
        let transport =
            ReduceTransport::reduce_many([stream_body(&[count_many_frame(&[1, 0], 50)], b"{}")]);
        let session = reduce_test_client(transport).create_session();
        let error = session
            .range_reduce_many(&[count_request()], &reduce_ranges(&[0, 0]))
            .await
            .unwrap_err();
        assert!(
            matches!(&error, ClientError::WireFormat(message) if message.contains("out of order"))
        );
        assert_eq!(session.min_sequence_number(), None);
    }

    #[tokio::test]
    async fn reduce_many_rejects_a_frame_below_the_requested_minimum() {
        let transport =
            ReduceTransport::reduce_many([stream_body(&[count_many_frame(&[0], 4)], b"{}")]);
        let error = reduce_test_client(transport)
            .query()
            .range_reduce_many_with_min_sequence_number(&[count_request()], &reduce_ranges(&[0]), 5)
            .await
            .unwrap_err();
        assert!(
            matches!(&error, ClientError::WireFormat(message) if message.contains("below the requested minimum 5")),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn scalar_reduce_many_rejects_grouped_params_before_sending() {
        let grouped = DomainRangeReduceParams {
            group_by: vec![KvExpr::Field(KvFieldRef::Key {
                byte_offset: 0,
                kind: kv_codec::KvFieldKind::UInt64,
            })],
            ..count_request()
        };
        // No scripted response: a request would panic in the transport.
        let transport = ReduceTransport::reduce_many([]);
        let session = reduce_test_client(transport.clone()).create_session();
        let error = session
            .range_reduce_many(&[grouped], &reduce_ranges(&[0]))
            .await
            .unwrap_err();
        assert!(
            matches!(&error, ClientError::WireFormat(message) if message.contains("grouped reductions")),
            "{error:?}"
        );
        assert!(transport.requests.lock().unwrap().is_empty());
        assert_eq!(session.min_sequence_number(), None);
    }

    #[tokio::test]
    async fn reduce_many_sends_a_given_minimum_sequence_number() {
        let body = || stream_body(&[count_many_frame(&[0], 9)], b"{}");
        let transport = ReduceTransport::reduce_many([body(), body()]);
        let client = reduce_test_client(transport.clone());
        let results = client
            .query()
            .range_reduce_many_with_min_sequence_number(&[count_request()], &reduce_ranges(&[0]), 5)
            .await
            .unwrap();
        assert_eq!(results, [vec![Some(KvReducedValue::UInt64(3))]]);
        let frames = client
            .query()
            .range_reduce_many_stream_with_min_sequence_number(
                &[count_request()],
                &reduce_ranges(&[0]),
                7,
            )
            .await
            .unwrap()
            .collect::<Vec<_>>()
            .await;
        assert!(frames.iter().all(Result::is_ok));
        let floors = transport
            .requests
            .lock()
            .unwrap()
            .iter()
            .map(|request| request.min_sequence_number)
            .collect::<Vec<_>>();
        assert_eq!(floors, [Some(5), Some(7)]);
    }

    #[test]
    fn reduce_many_checks_the_range_count_and_params_indexes() {
        let range = |params| ReduceManyRange {
            start: Bytes::new(),
            end: Bytes::new(),
            params_index: params,
        };
        let message = |result: Result<Arc<[ReduceManyShape]>, ClientError>| match result {
            Err(ClientError::WireFormat(message)) => message,
            other => panic!("{other:?}"),
        };
        assert!(message(reduce_many_shapes(&[], &[range(0)])).contains("params"));
        assert!(message(reduce_many_shapes(&[count_request()], &[])).contains("ranges"));
        let ranges = vec![range(0); limits::MAX_REDUCE_MANY_RANGES + 1];
        assert!(message(reduce_many_shapes(&[count_request()], &ranges)).contains("ranges"));
        assert!(message(reduce_many_shapes(&[count_request()], &[range(1)])).contains("params 1"));
        let ranges = vec![range(0); limits::MAX_REDUCE_MANY_RANGES];
        assert_eq!(
            reduce_many_shapes(&[count_request()], &ranges)
                .unwrap()
                .len(),
            limits::MAX_REDUCE_MANY_RANGES
        );
    }

    #[derive(Clone, Debug, Default)]
    struct SessionSequenceTransport {
        requested_floors: Arc<std::sync::Mutex<Vec<Option<u64>>>>,
        response_sequences: Arc<std::sync::Mutex<std::collections::VecDeque<Option<u64>>>>,
        response_gates:
            Arc<std::sync::Mutex<std::collections::VecDeque<tokio::sync::oneshot::Receiver<()>>>>,
    }

    impl SessionSequenceTransport {
        fn with_response_sequences(sequences: impl IntoIterator<Item = Option<u64>>) -> Self {
            Self {
                response_sequences: Arc::new(std::sync::Mutex::new(
                    sequences.into_iter().collect(),
                )),
                ..Self::default()
            }
        }
    }

    impl connectrpc::client::ClientTransport for SessionSequenceTransport {
        type ResponseBody =
            http_body_util::combinators::UnsyncBoxBody<Bytes, std::convert::Infallible>;
        type Error = ConnectError;

        fn send(
            &self,
            request: http::Request<connectrpc::client::ClientBody>,
        ) -> connectrpc::client::BoxFuture<
            'static,
            Result<http::Response<Self::ResponseBody>, Self::Error>,
        > {
            let requested_floors = self.requested_floors.clone();
            let response_sequences = self.response_sequences.clone();
            let response_gates = self.response_gates.clone();
            Box::pin(async move {
                let (parts, body) = request.into_parts();
                let body = http_body_util::BodyExt::collect(body)
                    .await
                    .unwrap()
                    .to_bytes();
                let path = parts.uri.path();
                let streaming = path.ends_with("/GetMany")
                    || path.ends_with("/Range")
                    || path.ends_with("/RangeMany")
                    || path.ends_with("/Reduce");
                let payload = if streaming { &body[5..] } else { &body[..] };
                let mut range_count = 0;
                let requested_floor = match path {
                    "/store.query.v1.Service/RangeMany" => {
                        let request =
                            proto_query::RangeManyRequest::decode_from_slice(payload).unwrap();
                        range_count = request.ranges.len();
                        request.min_sequence_number
                    }
                    "/store.query.v1.Service/Get" => {
                        proto_query::GetRequest::decode_from_slice(payload)
                            .unwrap()
                            .min_sequence_number
                    }
                    "/store.query.v1.Service/GetMany" => {
                        proto_query::GetManyRequest::decode_from_slice(payload)
                            .unwrap()
                            .min_sequence_number
                    }
                    "/store.query.v1.Service/Range" => {
                        proto_query::RangeRequest::decode_from_slice(payload)
                            .unwrap()
                            .min_sequence_number
                    }
                    "/store.query.v1.Service/Reduce" => {
                        proto_query::ReduceRequest::decode_from_slice(payload)
                            .unwrap()
                            .min_sequence_number
                    }
                    path => {
                        return Err(ConnectError::unimplemented(format!(
                            "unexpected test request path {path}"
                        )));
                    }
                };
                let request_number = {
                    let mut floors = requested_floors.lock().unwrap();
                    floors.push(requested_floor);
                    u64::try_from(floors.len()).unwrap()
                };
                let response_sequence = response_sequences
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(Some(40 + request_number));
                let gate = response_gates.lock().unwrap().pop_front();
                if let Some(gate) = gate {
                    gate.await.unwrap();
                }
                let detail = response_sequence.map(|sequence_number| proto_query::Detail {
                    sequence_number,
                    ..Default::default()
                });
                let payload = match path {
                    "/store.query.v1.Service/Get" => proto_query::GetResponse {
                        detail: detail.into(),
                        ..Default::default()
                    }
                    .encode_to_bytes(),
                    "/store.query.v1.Service/GetMany" => proto_query::GetManyFrame {
                        detail: detail.into(),
                        ..Default::default()
                    }
                    .encode_to_bytes(),
                    "/store.query.v1.Service/Range" => proto_query::RangeFrame {
                        detail: detail.into(),
                        ..Default::default()
                    }
                    .encode_to_bytes(),
                    // Every range is empty and reported once.
                    "/store.query.v1.Service/RangeMany" => proto_query::RangeManyFrame {
                        results: (0..range_count)
                            .map(|range| proto_query::RangeManyResult {
                                range_index: u32::try_from(range).unwrap(),
                                ..Default::default()
                            })
                            .collect(),
                        detail: detail.into(),
                        ..Default::default()
                    }
                    .encode_to_bytes(),
                    "/store.query.v1.Service/Reduce" => {
                        count_frame(response_sequence).encode_to_bytes()
                    }
                    _ => unreachable!(),
                };
                let (body, content_type) = if streaming {
                    let mut envelope = Vec::with_capacity(payload.len() + 12);
                    envelope.push(0);
                    envelope
                        .extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
                    envelope.extend_from_slice(&payload);
                    envelope.extend_from_slice(&[2, 0, 0, 0, 2, b'{', b'}']);
                    (Bytes::from(envelope), "application/connect+proto")
                } else {
                    (payload, "application/proto")
                };
                let body = http_body_util::BodyExt::boxed_unsync(http_body_util::Full::new(body));
                Ok(http::Response::builder()
                    .header(http::header::CONTENT_TYPE, content_type)
                    .body(body)
                    .unwrap())
            })
        }
    }

    /// Answers Get, Range and GetMany with fixed messages. Each stream sends one frame.
    #[derive(Clone, Default)]
    struct FixedQueryTransport {
        get: proto_query::GetResponse,
        range: proto_query::RangeFrame,
        get_many: proto_query::GetManyFrame,
    }

    impl connectrpc::client::ClientTransport for FixedQueryTransport {
        type ResponseBody =
            http_body_util::combinators::UnsyncBoxBody<Bytes, std::convert::Infallible>;
        type Error = ConnectError;

        fn send(
            &self,
            request: http::Request<connectrpc::client::ClientBody>,
        ) -> connectrpc::client::BoxFuture<
            'static,
            Result<http::Response<Self::ResponseBody>, Self::Error>,
        > {
            let response = match request.uri().path() {
                "/store.query.v1.Service/Get" => {
                    Ok((self.get.encode_to_bytes(), "application/proto"))
                }
                "/store.query.v1.Service/Range" => Ok((
                    stream_body(std::slice::from_ref(&self.range), b"{}"),
                    "application/connect+proto",
                )),
                "/store.query.v1.Service/GetMany" => Ok((
                    stream_body(std::slice::from_ref(&self.get_many), b"{}"),
                    "application/connect+proto",
                )),
                path => Err(ConnectError::unimplemented(format!(
                    "unexpected test request path {path}"
                ))),
            };
            Box::pin(async move {
                let (body, content_type) = response?;
                let body = http_body_util::BodyExt::boxed_unsync(http_body_util::Full::new(body));
                Ok(http::Response::builder()
                    .header(http::header::CONTENT_TYPE, content_type)
                    .body(body)
                    .unwrap())
            })
        }
    }

    fn fixed_query_client(
        transport: FixedQueryTransport,
        prefix: StoreKeyPrefix,
    ) -> PrefixedStoreClient {
        StoreClient::builder()
            .url("http://query.internal")
            .retry_config(RetryConfig::disabled())
            .client_transport(transport)
            .build()
            .unwrap()
            .prefixed(prefix)
    }

    #[boxed]
    async fn assert_streaming_deadline<T>(
        future: impl std::future::Future<Output = Result<T, ClientError>>,
    ) {
        let result = tokio::time::timeout(Duration::from_secs(1), future)
            .await
            .expect("stream did not honor the request timeout");
        assert_eq!(
            result.err().and_then(|err| err.rpc_code()),
            Some(ErrorCode::DeadlineExceeded)
        );
    }

    /// Answers each RangeMany request with the same response.
    #[derive(Clone)]
    struct RangeManyFrameTransport {
        /// The encoded frames and end-of-stream message.
        body: Bytes,
        /// Requests sent so far.
        requests: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl connectrpc::client::ClientTransport for RangeManyFrameTransport {
        type ResponseBody =
            http_body_util::combinators::UnsyncBoxBody<Bytes, std::convert::Infallible>;
        type Error = ConnectError;

        fn send(
            &self,
            request: http::Request<connectrpc::client::ClientBody>,
        ) -> connectrpc::client::BoxFuture<
            'static,
            Result<http::Response<Self::ResponseBody>, Self::Error>,
        > {
            assert_eq!(request.uri().path(), "/store.query.v1.Service/RangeMany");
            self.requests
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let body = self.body.clone();
            Box::pin(async move {
                let body = http_body_util::BodyExt::boxed_unsync(http_body_util::Full::new(body));
                Ok(http::Response::builder()
                    .header(http::header::CONTENT_TYPE, "application/connect+proto")
                    .body(body)
                    .unwrap())
            })
        }
    }

    /// A client under prefix `p/` whose every RangeMany response is `frames`, then `end` as the
    /// JSON of the end-of-stream message. `{}` is a clean end.
    fn range_many_client(frames: &[proto_query::RangeManyFrame], end: &str) -> PrefixedStoreClient {
        range_many_client_with_retry(frames, end, RetryConfig::disabled()).0
    }

    /// Like [`range_many_client`] with `retry_config`, and a count of the requests sent.
    fn range_many_client_with_retry(
        frames: &[proto_query::RangeManyFrame],
        end: &str,
        retry_config: RetryConfig,
    ) -> (PrefixedStoreClient, Arc<std::sync::atomic::AtomicUsize>) {
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let client = StoreClient::builder()
            .url("http://query.internal")
            .retry_config(retry_config)
            .client_transport(RangeManyFrameTransport {
                body: stream_body(frames, end.as_bytes()),
                requests: requests.clone(),
            })
            .build()
            .unwrap()
            .prefixed(StoreKeyPrefix::new("p/").unwrap());
        (client, requests)
    }

    /// `count` copies of the range `a..z`.
    fn many_ranges(count: usize) -> Vec<RangeManyRange> {
        let range = RangeManyRange {
            start: Key::from_static(b"a"),
            end: Key::from_static(b"z"),
            limit: usize::MAX,
            mode: RangeMode::Forward,
        };
        vec![range; count]
    }

    /// Opens a `range_many` of `range_count` ranges whose response is `frames`.
    async fn range_many_with_frames(
        frames: Vec<proto_query::RangeManyFrame>,
        range_count: usize,
    ) -> Result<RangeManyStream, ClientError> {
        range_many_client(&frames, "{}")
            .query()
            .range_many(&many_ranges(range_count), NonZeroUsize::new(10).unwrap())
            .await
    }

    /// A frame at sequence number 7 holding `results`.
    fn range_many_frame(results: Vec<proto_query::RangeManyResult>) -> proto_query::RangeManyFrame {
        proto_query::RangeManyFrame {
            results,
            ..range_many_frame_at(7)
        }
    }

    /// A frame at `sequence_number` with one row for range 0.
    fn range_many_frame_at(sequence_number: u64) -> proto_query::RangeManyFrame {
        proto_query::RangeManyFrame {
            results: vec![range_many_result(0, &[b"p/a"])],
            detail: Some(proto_query::Detail {
                sequence_number,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        }
    }

    /// A result for `range` with one entry per key.
    fn range_many_result(range: u32, keys: &[&[u8]]) -> proto_query::RangeManyResult {
        proto_query::RangeManyResult {
            range_index: range,
            entries: keys
                .iter()
                .map(|key| exoware_proto::common::Entry {
                    key: Bytes::copy_from_slice(key),
                    value: Bytes::from_static(b"v"),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn range_many_collects_rows_by_range_and_strips_the_prefix() {
        let frame = range_many_frame(vec![
            range_many_result(1, &[b"p/c"]),
            range_many_result(0, &[]),
            range_many_result(1, &[b"p/d"]),
        ]);
        let ranges = range_many_with_frames(vec![frame], 2)
            .await
            .unwrap()
            .collect()
            .await
            .unwrap();
        assert!(ranges[0].is_empty());
        let keys = ranges[1]
            .iter()
            .map(|(key, _)| key.as_ref())
            .collect::<Vec<_>>();
        assert_eq!(keys, [b"c".as_slice(), b"d"]);
    }

    #[tokio::test]
    async fn range_many_rejects_a_frame_with_no_sequence_number_or_one_below_the_minimum() {
        let unnumbered = proto_query::RangeManyFrame {
            results: vec![range_many_result(0, &[])],
            ..Default::default()
        };
        let error = range_many_with_frames(vec![unnumbered], 1)
            .await
            .err()
            .expect("a frame must carry a sequence number");
        assert!(
            matches!(error, ClientError::WireFormat(message) if message.contains("no sequence number"))
        );

        let error = range_many_client(&[range_many_frame_at(4)], "{}")
            .query()
            .range_many_with_min_sequence_number(
                &many_ranges(1),
                NonZeroUsize::new(10).unwrap(),
                10,
            )
            .await
            .err()
            .expect("a frame must meet the requested minimum");
        assert!(
            matches!(error, ClientError::WireFormat(message) if message.contains("below the requested minimum 10"))
        );
    }

    /// Releases the reply frame buffer once the caller drops its chunk on an open stream.
    #[tokio::test]
    async fn range_many_keeps_no_part_of_a_frame() {
        let frame = range_many_frame(vec![
            range_many_result(0, &[b"p/a"]),
            range_many_result(1, &[b"p/b"]),
        ]);
        let compressed = ZstdProvider::default()
            .compress(&frame.encode_to_bytes())
            .unwrap();
        let (sender, receiver) = futures::channel::mpsc::unbounded();
        sender
            .unbounded_send(Ok(http_body::Frame::data(
                connectrpc::envelope::Envelope::compressed(compressed).encode(),
            )))
            .unwrap();
        let client = StoreClient::builder()
            .url("http://query.internal")
            .retry_config(RetryConfig::disabled())
            .client_transport(PendingBodyTransport {
                receiver: Arc::new(std::sync::Mutex::new(Some(receiver))),
                encoding: Some("zstd"),
            })
            .build()
            .unwrap()
            .prefixed(StoreKeyPrefix::new("p/").unwrap());

        let mut stream = client
            .query()
            .range_many(&many_ranges(2), NonZeroUsize::new(10).unwrap())
            .await
            .unwrap();
        let mut chunk = stream.next_chunk().await.unwrap().unwrap();
        let (_, sentinel) = chunk.results[0].1.pop().unwrap();
        assert!(!sentinel.is_unique());
        drop(chunk);
        assert!(sentinel.is_unique());

        drop(stream);
        drop(sender);
    }

    #[tokio::test]
    async fn range_many_rejects_frames_at_different_sequence_numbers() {
        let frames = vec![range_many_frame_at(7), range_many_frame_at(8)];
        let mut stream = range_many_with_frames(frames, 1).await.unwrap();
        assert!(stream.next_chunk().await.unwrap().is_some());
        let error = stream.next_chunk().await.unwrap_err();
        assert!(
            matches!(error, ClientError::WireFormat(message) if message.contains("sequence number 8"))
        );
        let error = stream.next_chunk().await.unwrap_err();
        assert!(
            matches!(error, ClientError::WireFormat(message) if message.contains("already failed"))
        );
    }

    #[tokio::test]
    async fn range_many_checks_a_frame_before_a_session_records_its_sequence() {
        // The frame names range 1 of a one-range request.
        let mut bad = range_many_frame_at(9);
        bad.results = vec![range_many_result(1, &[])];
        let session = range_many_client(&[bad], "{}").create_session();
        // The first frame is checked while the stream opens.
        let error = session
            .range_many(&many_ranges(1), NonZeroUsize::new(10).unwrap())
            .await
            .err()
            .expect("a bad first frame fails the open");
        assert!(matches!(error, ClientError::WireFormat(message) if message.contains("range 1")));
        assert_eq!(session.evaluated_sequence(), None);

        let session = range_many_client(&[range_many_frame_at(9)], "{}").create_session();
        session
            .range_many(&many_ranges(1), NonZeroUsize::new(10).unwrap())
            .await
            .unwrap();
        assert_eq!(session.evaluated_sequence(), Some(9));
    }

    #[tokio::test]
    async fn range_many_rejects_a_stream_that_skips_a_range() {
        let frame = range_many_frame(vec![range_many_result(0, &[b"p/a"])]);
        let mut stream = range_many_with_frames(vec![frame], 2).await.unwrap();
        assert!(stream.next_chunk().await.unwrap().is_some());
        let error = stream.next_chunk().await.unwrap_err();
        assert!(
            matches!(error, ClientError::WireFormat(message) if message.contains("without reporting range 1"))
        );
    }

    #[tokio::test]
    async fn range_many_collect_counts_ranges_next_chunk_already_reported() {
        let frame = range_many_frame(vec![range_many_result(0, &[])]);
        let mut stream = range_many_with_frames(vec![frame], 1).await.unwrap();
        assert!(stream.next_chunk().await.unwrap().is_some());
        assert_eq!(stream.collect().await.unwrap(), [Vec::new()]);
    }

    #[tokio::test]
    async fn range_many_retries_a_stream_with_no_frames() {
        let retry = RetryConfig::standard()
            .with_max_attempts(NonZeroUsize::new(3).unwrap())
            .with_initial_backoff(Duration::from_millis(1))
            .with_max_backoff(Duration::from_millis(1));
        let (client, requests) = range_many_client_with_retry(&[], "{}", retry);
        let error = client
            .query()
            .range_many(&many_ranges(1), NonZeroUsize::new(10).unwrap())
            .await
            .err()
            .expect("a stream with no frames fails the open");
        assert_eq!(error.rpc_code(), Some(ErrorCode::Internal));
        assert_eq!(requests.load(std::sync::atomic::Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn range_many_collect_fails_after_next_chunk_failed() {
        let frames = vec![range_many_frame_at(7), range_many_frame_at(8)];
        let mut stream = range_many_with_frames(frames, 1).await.unwrap();
        assert!(stream.next_chunk().await.unwrap().is_some());
        assert!(stream.next_chunk().await.is_err());
        assert!(stream.collect().await.is_err());
    }

    /// Opens a `range_many` over `specs` whose response is one frame holding `results`.
    async fn range_many_specs_with_results(
        specs: &[RangeManyRange],
        results: Vec<proto_query::RangeManyResult>,
    ) -> Result<Vec<Vec<(Key, Bytes)>>, ClientError> {
        range_many_client(&[range_many_frame(results)], "{}")
            .query()
            .range_many(specs, NonZeroUsize::new(10).unwrap())
            .await?
            .collect()
            .await
    }

    /// A range from `start` to `end` of at most `limit` rows.
    fn many_range(
        start: &'static [u8],
        end: &'static [u8],
        limit: usize,
        mode: RangeMode,
    ) -> RangeManyRange {
        RangeManyRange {
            start: Key::from_static(start),
            end: Key::from_static(end),
            limit,
            mode,
        }
    }

    fn assert_wire_error(result: Result<Vec<Vec<(Key, Bytes)>>, ClientError>, needle: &str) {
        match result {
            Err(ClientError::WireFormat(message)) => {
                assert!(message.contains(needle), "{message:?} lacks {needle:?}")
            }
            other => panic!("expected a wire format error with {needle:?}, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn range_many_rejects_more_rows_than_a_range_limit() {
        let specs = [many_range(b"a", b"z", 1, RangeMode::Forward)];
        // Split across two results, so no single result exceeds the limit.
        let results = vec![
            range_many_result(0, &[b"p/a"]),
            range_many_result(0, &[b"p/b"]),
        ];
        assert_wire_error(
            range_many_specs_with_results(&specs, results).await,
            "limit 1",
        );
        let specs = [many_range(b"a", b"z", 0, RangeMode::Forward)];
        let results = vec![range_many_result(0, &[b"p/a"])];
        assert_wire_error(
            range_many_specs_with_results(&specs, results).await,
            "limit 0",
        );
    }

    #[tokio::test]
    async fn range_many_rejects_a_result_after_an_empty_report() {
        let specs = many_ranges(1);
        for results in [
            vec![range_many_result(0, &[]), range_many_result(0, &[])],
            vec![range_many_result(0, &[]), range_many_result(0, &[b"p/a"])],
            vec![range_many_result(0, &[b"p/a"]), range_many_result(0, &[])],
        ] {
            assert_wire_error(
                range_many_specs_with_results(&specs, results).await,
                "range 0",
            );
        }
    }

    #[tokio::test]
    async fn range_many_rejects_keys_outside_a_range() {
        let specs = [many_range(b"c", b"m", usize::MAX, RangeMode::Forward)];
        for key in [b"p/b".as_slice(), b"p/n", b"p/mm"] {
            assert_wire_error(
                range_many_specs_with_results(&specs, vec![range_many_result(0, &[key])]).await,
                "outside range 0",
            );
        }
        // Bounds are inclusive and compared with logical keys, after the prefix is removed.
        let rows =
            range_many_specs_with_results(&specs, vec![range_many_result(0, &[b"p/c", b"p/m"])])
                .await
                .unwrap();
        assert_eq!(rows[0].len(), 2);
        // An empty end is unbounded above.
        let specs = [many_range(b"c", b"", usize::MAX, RangeMode::Reverse)];
        let rows = range_many_specs_with_results(
            &specs,
            vec![range_many_result(0, &[b"p/\xff\xff", b"p/c"])],
        )
        .await
        .unwrap();
        assert_eq!(rows[0].len(), 2);
    }

    #[tokio::test]
    async fn range_many_checks_bounds_against_an_end_longer_than_the_prefix_allows() {
        // The request clamps this end to the longest logical key under `p/`, which sorts
        // before it, so the longest key the server can return is still inside the range.
        let prefix = StoreKeyPrefix::new("p/").unwrap();
        let longest = vec![0xff; prefix.max_logical_key_len()];
        let specs = [RangeManyRange {
            start: Key::from_static(b"a"),
            end: Key::from(vec![0xff; limits::MAX_KEY_LEN + 1]),
            limit: usize::MAX,
            mode: RangeMode::Forward,
        }];
        let physical = [b"p/".as_slice(), &longest].concat();
        let rows = range_many_specs_with_results(&specs, vec![range_many_result(0, &[&physical])])
            .await
            .unwrap();
        assert_eq!(rows[0][0].0.as_ref(), longest.as_slice());
    }

    #[tokio::test]
    async fn range_many_rejects_keys_out_of_a_range_order() {
        let forward = [many_range(b"a", b"z", usize::MAX, RangeMode::Forward)];
        let reverse = [many_range(b"a", b"z", usize::MAX, RangeMode::Reverse)];
        for (specs, keys) in [
            (&forward, [b"p/b".as_slice(), b"p/a"]),
            (&forward, [b"p/a", b"p/a"]),
            (&reverse, [b"p/a", b"p/b"]),
            (&reverse, [b"p/b", b"p/b"]),
        ] {
            // Each key in its own result, so order is checked across results.
            let results = keys
                .iter()
                .map(|key| range_many_result(0, &[*key]))
                .collect();
            assert_wire_error(
                range_many_specs_with_results(specs, results).await,
                "out of order",
            );
        }
        let rows =
            range_many_specs_with_results(&reverse, vec![range_many_result(0, &[b"p/b", b"p/a"])])
                .await
                .unwrap();
        assert_eq!(rows[0].len(), 2);
    }

    #[tokio::test]
    async fn range_many_checks_order_across_frames() {
        let frames = vec![
            range_many_frame(vec![range_many_result(0, &[b"p/b"])]),
            range_many_frame(vec![range_many_result(0, &[b"p/a"])]),
        ];
        let mut stream = range_many_with_frames(frames, 1).await.unwrap();
        assert!(stream.next_chunk().await.unwrap().is_some());
        assert!(
            matches!(stream.next_chunk().await, Err(ClientError::WireFormat(message)) if message.contains("out of order"))
        );
    }

    #[tokio::test]
    async fn range_many_rejects_bad_requests_before_opening_stream() {
        for range_count in [0, limits::MAX_RANGE_MANY_RANGES + 1] {
            assert!(matches!(
                range_many_with_frames(Vec::new(), range_count).await,
                Err(ClientError::WireFormat(message)) if message.contains("between 1 and 4096")
            ));
        }
    }

    #[tokio::test]
    async fn range_many_collect_returns_an_error_that_follows_a_frame() {
        let end = r#"{"error":{"code":"internal","message":"cursor failed"}}"#;
        let stream = range_many_client(&[range_many_frame_at(7)], end)
            .query()
            .range_many(&many_ranges(1), NonZeroUsize::new(10).unwrap())
            .await
            .unwrap();
        // The first frame held every range's rows, and the error still wins.
        let error = stream.collect().await.unwrap_err();
        assert_eq!(error.rpc_code(), Some(ErrorCode::Internal));
    }

    #[test]
    fn hex_round_trip() {
        let data = vec![0x00, 0x42, 0xFF, 0xAB];
        let encoded = hex_encode(&data);
        assert_eq!(encoded, "0042ffab");
        let decoded = hex_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn client_creation() {
        let client = StoreClient::new("http://localhost:8080");
        assert_eq!(client.health_url, "http://localhost:8080");
        assert_eq!(client.ingest_uri.to_string(), "http://localhost:8080/");
        assert_eq!(client.query_uri.to_string(), "http://localhost:8080/");
        assert_eq!(client.stream_uri.to_string(), "http://localhost:8080/");
    }

    #[test]
    fn an_explicit_key_records_that_one_will_be_sent() {
        assert_eq!(built_with_api_key("token").credential, Credential::Sent);
    }

    #[test]
    fn client_creation_enables_tls_for_https() {
        let client = StoreClient::new("https://store.example.com");
        assert_eq!(client.health_url, "https://store.example.com");
        assert_eq!(client.ingest_uri.to_string(), "https://store.example.com/");
        assert_eq!(client.query_uri.to_string(), "https://store.example.com/");
        assert_eq!(client.stream_uri.to_string(), "https://store.example.com/");
    }

    #[test]
    fn builder_supports_mixed_http_and_https_services() {
        let client = StoreClient::builder()
            .health_url("https://health.example.com")
            .ingest_url("http://ingest.internal")
            .query_url("https://query.example.com")
            .prune_url("http://prune.internal")
            .retention_url("http://retention.internal")
            .stream_url("https://stream.example.com")
            .build()
            .unwrap();

        assert_eq!(client.ingest_uri.scheme_str(), Some("http"));
        assert_eq!(client.query_uri.scheme_str(), Some("https"));
        assert_eq!(client.prune_uri.scheme_str(), Some("http"));
        assert_eq!(client.retention_uri.scheme_str(), Some("http"));
        assert_eq!(client.stream_uri.scheme_str(), Some("https"));
    }

    #[test]
    fn builder_rejects_non_http_connect_urls() {
        for url in ["store.example.com", "ftp://store.example.com", "/relative"] {
            assert!(matches!(
                StoreClient::builder().url(url).build(),
                Err(ClientBuildError::InvalidEndpointUrl { .. })
            ));
        }
    }

    fn assert_single_zstd_put_frame(body: &[u8], protobuf: &[u8]) {
        assert!(body.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]));
        assert_eq!(
            zstd::zstd_safe::get_frame_content_size(body).unwrap(),
            Some(protobuf.len() as u64)
        );
        assert_eq!(
            zstd::zstd_safe::find_frame_compressed_size(body).unwrap(),
            body.len()
        );
        let decoded = proto_connect_compression_registry()
            .get("zstd")
            .unwrap()
            .decompress_with_limit(body, protobuf.len())
            .unwrap();
        assert_eq!(decoded.as_ref(), protobuf);
    }

    #[tokio::test]
    async fn request_compression_controls_put_body() {
        let key = Bytes::from_static(b"key");
        let value = (0..4096u32)
            .flat_map(|index| (index % 256).to_le_bytes())
            .collect::<Vec<_>>();
        let encoded = ProtoPutRequest {
            kvs: vec![exoware_proto::common::Entry {
                key: Bytes::from_static(b"ns/key"),
                value: Bytes::copy_from_slice(&value),
                ..Default::default()
            }],
            ..Default::default()
        }
        .encode_to_vec();
        let fast = ZstdProvider::with_level(-1).compress(&encoded).unwrap();
        let default = ZstdProvider::default().compress(&encoded).unwrap();
        assert_ne!(fast, default);

        for compression in [
            ConnectRequestCompression::None,
            ConnectRequestCompression::Zstd { level: 0 },
            ConnectRequestCompression::Zstd { level: 3 },
            ConnectRequestCompression::Zstd { level: -1 },
        ] {
            let transport = RecordingTransport::default();
            let client = StoreClient::builder()
                .url("http://ingest.internal")
                .connect_request_compression(compression)
                .retry_config(RetryConfig::disabled())
                .client_transport(transport.clone())
                .build()
                .unwrap();
            assert_eq!(client.clone().connect_request_compression(), compression);

            let expected = match compression {
                ConnectRequestCompression::None => Bytes::copy_from_slice(&encoded),
                ConnectRequestCompression::Zstd { level: -1 } => fast.clone(),
                ConnectRequestCompression::Zstd { .. } => default.clone(),
            };
            client
                .prefixed(StoreKeyPrefix::new("ns/").unwrap())
                .ingest()
                .put(&key, &value)
                .await
                .unwrap_err();
            let requests = transport.requests();
            assert_eq!(requests.len(), 1);
            let headers = &requests[0].1;
            assert_eq!(
                headers
                    .get(CONTENT_ENCODING)
                    .map(|value| value.to_str().unwrap()),
                compression.wire_name(),
            );
            let body = transport.bodies.lock().unwrap()[0].clone();
            assert_eq!(body, expected);
            if matches!(compression, ConnectRequestCompression::Zstd { .. }) {
                assert_single_zstd_put_frame(&body, &encoded);
            }
            let decoded = match compression.wire_name() {
                Some(name) => proto_connect_compression_registry()
                    .get(name)
                    .unwrap()
                    .decompress_with_limit(&body, encoded.len())
                    .unwrap(),
                None => body,
            };
            assert_eq!(decoded.as_ref(), encoded);

            let stream_config = client.streaming_client_config(client.stream_uri.clone());
            assert!(stream_config.compression().supports("zstd"));
            assert!(stream_config.compression().supports("gzip"));
            // Registering a request level must keep the SDK's zstd decompression, which returns
            // responses with no spare capacity.
            let response = stream_config
                .compression()
                .decompress_with_limit("zstd", fast.clone(), MAX_RESPONSE_MESSAGE_BYTES)
                .unwrap();
            assert_eq!(response, encoded);
            assert_eq!(response.try_into_mut().unwrap().capacity(), encoded.len());
            if let Some(name) = compression.wire_name() {
                assert_eq!(
                    stream_config
                        .compression()
                        .get(name)
                        .unwrap()
                        .compress(&encoded)
                        .unwrap(),
                    expected,
                );
            }

            client
                .unprefixed()
                .ingest()
                .put_many(&[])
                .await
                .unwrap_err();
            assert!(!transport.requests()[1].1.contains_key(CONTENT_ENCODING));
            assert!(transport.bodies.lock().unwrap()[1].is_empty());
        }
    }

    #[tokio::test]
    async fn small_put_uses_uncompressed_protobuf_at_zstd_threshold() {
        let key = Bytes::from_static(b"key");

        for (value_len, protobuf_len, compressed) in [(1012, 1023, false), (1013, 1024, true)] {
            let value = vec![b'a'; value_len];
            let encoded = ProtoPutRequest {
                kvs: vec![exoware_proto::common::Entry {
                    key: key.clone(),
                    value: Bytes::copy_from_slice(&value),
                    ..Default::default()
                }],
                ..Default::default()
            }
            .encode_to_vec();
            assert_eq!(encoded.len(), protobuf_len);

            let transport = RecordingTransport::default();
            let client = StoreClient::builder()
                .url("http://ingest.internal")
                .connect_request_compression(ConnectRequestCompression::Zstd { level: 3 })
                .retry_config(RetryConfig::disabled())
                .client_transport(transport.clone())
                .build()
                .unwrap();
            client
                .unprefixed()
                .ingest()
                .put(&key, &value)
                .await
                .unwrap_err();

            let requests = transport.requests();
            assert_eq!(requests.len(), 1);
            let body = transport.bodies.lock().unwrap()[0].clone();
            if compressed {
                assert_eq!(requests[0].1.get(CONTENT_ENCODING).unwrap(), "zstd");
                assert_single_zstd_put_frame(&body, &encoded);
            } else {
                assert!(!requests[0].1.contains_key(CONTENT_ENCODING));
                assert_eq!(body.as_ref(), encoded.as_slice());
            }
        }
    }

    #[tokio::test]
    async fn zstd_put_accepts_gzip_response() {
        let response = exoware_proto::log::ingest::v1::PutResponse {
            sequence_number: 42,
            ..Default::default()
        }
        .encode_to_vec();
        let transport = GzipResponseTransport {
            body: GzipProvider::default().compress(&response).unwrap(),
        };
        let client = StoreClient::builder()
            .url("http://ingest.internal")
            .connect_request_compression(ConnectRequestCompression::Zstd { level: 3 })
            .retry_config(RetryConfig::disabled())
            .client_transport(transport)
            .build()
            .unwrap();
        let key = Bytes::from_static(b"key");
        let value = vec![b'a'; 1024];

        assert_eq!(
            client
                .unprefixed()
                .ingest()
                .put(&key, &value)
                .await
                .unwrap(),
            42
        );
    }

    #[tokio::test]
    async fn custom_transport_keeps_high_level_features_and_split_origins() {
        let transport = RecordingTransport::default();
        let client = StoreClient::builder()
            .health_url("http://health.internal")
            .ingest_url("http://ingest.internal/base")
            .query_url("http://query.internal/base")
            .prune_url("http://prune.internal/base")
            .retention_url("http://retention.internal/base")
            .stream_url("http://stream.internal/base")
            .api_key("token-abc")
            .retry_config(RetryConfig::disabled())
            .client_transport(transport.clone())
            .build()
            .unwrap();
        let prefixed = client.prefixed(StoreKeyPrefix::new("tenant/").unwrap());

        let _ = prefixed.put(&[]).await;
        let _ = prefixed
            .create_session()
            .get(&Bytes::from_static(b"key"))
            .await;
        let _ = prefixed.client().prune(&[]).await;
        let _ = prefixed.client().set_retention(None).await;
        let _ = prefixed.client().stream_get_physical(1).await;

        let requests = transport.requests();
        let origins = requests
            .iter()
            .map(|(uri, _)| uri.authority().unwrap().as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            origins,
            [
                "ingest.internal",
                "query.internal",
                "prune.internal",
                "retention.internal",
                "stream.internal",
            ]
        );
        for (_, headers) in requests {
            assert_eq!(headers.get(AUTHORIZATION).unwrap(), "Bearer token-abc");
            assert_eq!(headers.get(ACCEPT_ENCODING).unwrap(), "zstd, gzip");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn custom_transport_request_timeout_controls_unary_header() {
        for (timeout, header) in [(None, "30000"), (Some(Duration::from_millis(1234)), "1234")] {
            let transport = RecordingTransport::default();
            let builder = StoreClient::builder()
                .url("http://ingest.internal")
                .retry_config(RetryConfig::disabled())
                .client_transport(transport.clone());
            let builder = match timeout {
                Some(timeout) => builder.request_timeout(timeout),
                None => builder,
            };
            let client = builder.build().unwrap();

            client
                .unprefixed()
                .ingest()
                .put_many(&[])
                .await
                .unwrap_err();

            let requests = transport.requests();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].1.get("connect-timeout-ms").unwrap(), header);
        }
    }

    #[tokio::test]
    async fn largest_request_timeout_does_not_overflow_the_put_deadline() {
        let transport = RecordingTransport::default();
        let client = StoreClient::builder()
            .url("http://ingest.internal")
            .retry_config(RetryConfig::disabled())
            .request_timeout(Duration::MAX)
            .client_transport(transport.clone())
            .build()
            .unwrap();

        let err = client.put_prepared_physical(&[]).await.unwrap_err();

        assert_eq!(err.rpc_code(), Some(ErrorCode::Unavailable));
        assert_eq!(transport.requests().len(), 1);
    }

    #[tokio::test]
    async fn generated_reduce_stream_prefers_zstd() {
        let transport = RecordingTransport::default();
        let client = StoreClient::builder()
            .url("http://query.internal")
            .retry_config(RetryConfig::disabled())
            .client_transport(transport.clone())
            .build()
            .unwrap()
            .unprefixed();

        let _ = client
            .query()
            .range_reduce_stream(
                &Bytes::from_static(b"a"),
                &Bytes::from_static(b"z"),
                &count_request(),
            )
            .await;

        let requests = transport.requests();
        assert_eq!(requests.len(), 1);
        let (uri, headers) = &requests[0];
        assert_eq!(uri.path(), "/store.query.v1.Service/Reduce");
        assert_eq!(
            headers.get("content-type").unwrap(),
            "application/connect+proto"
        );
        // Streams negotiate only through Connect-Accept-Encoding, and the transport adds no
        // encodings the client didn't list.
        assert!(headers.get(ACCEPT_ENCODING).is_none());
        let stream_encoding = connectrpc::Protocol::Connect.accept_encoding_header();
        assert_eq!(headers.get(stream_encoding).unwrap(), "zstd, gzip");
        assert_eq!(headers.get_all(stream_encoding).iter().count(), 1);
    }

    #[tokio::test]
    async fn get_many_rejects_invalid_key_count_before_sending() {
        let transport = RecordingTransport::default();
        let client = StoreClient::builder()
            .url("http://query.internal")
            .retry_config(RetryConfig::disabled())
            .client_transport(transport.clone())
            .build()
            .unwrap()
            .unprefixed();
        let key = Key::from_static(b"k");
        let empty = client.query().get_many(&[], NonZeroUsize::MIN).await;
        assert!(matches!(
            empty,
            Err(ClientError::WireFormat(message)) if message.contains("between 1 and 65536")
        ));
        let too_many_keys = vec![&key; limits::MAX_GET_MANY_KEYS + 1];
        let too_many = client
            .query()
            .get_many(&too_many_keys, NonZeroUsize::MIN)
            .await;
        assert!(matches!(
            too_many,
            Err(ClientError::WireFormat(message)) if message.contains("between 1 and 65536")
        ));
        assert!(transport.requests().is_empty());
    }

    /// `get_many` sends `u32::MAX` for a batch size above it.
    #[cfg(target_pointer_width = "64")]
    #[tokio::test]
    async fn get_many_saturates_batch_size() {
        // Record the request for a batch size one past the wire field's maximum.
        let transport = RecordingTransport::default();
        let client = StoreClient::builder()
            .url("http://query.internal")
            .retry_config(RetryConfig::disabled())
            .client_transport(transport.clone())
            .build()
            .unwrap()
            .unprefixed();
        let key = Key::from(b"key".to_vec());
        let _ = client
            .query()
            .get_many(&[&key], NonZeroUsize::new(u32::MAX as usize + 1).unwrap())
            .await;

        // The streamed request follows a five-byte envelope prefix.
        let requests = transport.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].0.path(), "/store.query.v1.Service/GetMany");
        let body = transport.bodies.lock().unwrap()[0].clone();
        let request = proto_query::GetManyRequest::decode_from_slice(&body[5..]).unwrap();
        assert_eq!(request.batch_size, u32::MAX);
    }

    #[tokio::test]
    async fn get_many_preserves_keys_on_the_last_attempt() {
        let transport = RecordingTransport::default();
        let client = StoreClient::builder()
            .url("http://query.internal")
            .retry_config(
                RetryConfig::standard()
                    .with_max_attempts(NonZeroUsize::new(2).unwrap())
                    .with_initial_backoff(Duration::ZERO),
            )
            .client_transport(transport.clone())
            .build()
            .unwrap()
            .unprefixed();

        let a = Key::from_static(b"a");
        let b = Key::from_static(b"b");
        assert!(client
            .query()
            .get_many(&[&b, &a, &b], NonZeroUsize::MIN)
            .await
            .is_err());

        let bodies = transport.bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        for body in bodies.iter() {
            let request = proto_query::GetManyRequest::decode_from_slice(&body[5..]).unwrap();
            assert_eq!(request.keys, [&b, &a, &b]);
        }
    }

    #[tokio::test]
    async fn streaming_timeout_includes_first_frame_prefetch() {
        let timeout = Duration::from_millis(25);
        let key = Key::from(b"key".to_vec());
        let start = Key::from(b"a".to_vec());
        let end = Key::from(b"z".to_vec());

        let (client, _body) = client_stalled_after(None, timeout);
        assert_streaming_deadline(client.get_many(&[&key], NonZeroUsize::MIN)).await;

        let (client, _body) = client_stalled_after(None, timeout);
        assert_streaming_deadline(client.range_stream(&start, &end, 1, NonZeroUsize::MIN)).await;

        let (client, _body) = client_stalled_after(None, timeout);
        assert_streaming_deadline(client.query().range_reduce_stream(
            &start,
            &end,
            &count_request(),
        ))
        .await;

        let (client, _body) = client_stalled_after(None, timeout);
        assert_streaming_deadline(
            client
                .query()
                .range_many(&many_ranges(1), NonZeroUsize::MIN),
        )
        .await;

        let (client, _body) = client_stalled_after(None, timeout);
        assert_streaming_deadline(
            client
                .query()
                .range_reduce_many_stream(&[count_request()], &reduce_ranges(&[0])),
        )
        .await;
    }

    type PendingBodySender = futures::channel::mpsc::UnboundedSender<
        Result<http_body::Frame<Bytes>, std::convert::Infallible>,
    >;

    fn stream_frame(message: &impl buffa::Message) -> http_body::Frame<Bytes> {
        http_body::Frame::data(
            connectrpc::envelope::Envelope::data(message.encode_to_bytes()).encode(),
        )
    }

    // A frame with a detail and no rows still reaches the caller as a chunk.
    fn range_frame() -> proto_query::RangeFrame {
        proto_query::RangeFrame {
            detail: Some(proto_query::Detail {
                sequence_number: 1,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        }
    }

    // The response body delivers `first` and then stays open and silent, as a connection does
    // when it dies without a reset. Dropping the sender ends the body.
    fn client_stalled_after(
        first: Option<http_body::Frame<Bytes>>,
        timeout: Duration,
    ) -> (PrefixedStoreClient, PendingBodySender) {
        let (sender, receiver) = futures::channel::mpsc::unbounded();
        if let Some(first) = first {
            sender.unbounded_send(Ok(first)).unwrap();
        }
        let client = StoreClient::builder()
            .url("http://query.internal")
            .retry_config(RetryConfig::disabled())
            .request_timeout(timeout)
            .client_transport(PendingBodyTransport {
                receiver: Arc::new(std::sync::Mutex::new(Some(receiver))),
                encoding: None,
            })
            .build()
            .unwrap()
            .prefixed(StoreKeyPrefix::identity());
        (client, sender)
    }

    #[tokio::test(start_paused = true)]
    async fn prefixed_query_streams_drop_body_and_stay_failed_on_prefix_mismatch() {
        let timeout = Duration::from_secs(5);
        let prefix = StoreKeyPrefix::new("tenant/").unwrap();
        let key = Key::from(b"k".to_vec());
        let start = Key::from(b"a".to_vec());
        let end = Key::from(b"z".to_vec());

        let foreign_range = proto_query::RangeFrame {
            results: vec![ProtoEntry {
                key: Bytes::from_static(b"other/k"),
                value: Bytes::from_static(b"v"),
                ..Default::default()
            }],
            detail: range_frame().detail,
            ..Default::default()
        };
        let (client, body) = client_stalled_after(Some(stream_frame(&foreign_range)), timeout);
        let client = client.client().prefixed(prefix.clone());
        let mut stream = client
            .query()
            .range_stream(&start, &end, 10, NonZeroUsize::MIN)
            .await
            .unwrap();
        assert!(matches!(
            stream.next_chunk().await,
            Err(ClientError::Prefix(StoreKeyPrefixError::PrefixMismatch))
        ));
        assert!(body.is_closed());
        assert!(matches!(
            stream.next_chunk().await,
            Err(ClientError::Prefix(StoreKeyPrefixError::PrefixMismatch))
        ));

        let foreign_get = proto_query::GetManyFrame {
            results: vec![proto_query::GetManyEntry {
                key: Bytes::from_static(b"other/k"),
                value: Some(Bytes::from_static(b"v")),
                ..Default::default()
            }],
            detail: range_frame().detail,
            ..Default::default()
        };
        let (client, body) = client_stalled_after(Some(stream_frame(&foreign_get)), timeout);
        let client = client.client().prefixed(prefix);
        let mut stream = client
            .query()
            .get_many(&[&key], NonZeroUsize::MIN)
            .await
            .unwrap();
        assert!(matches!(
            stream.next_chunk().await,
            Err(ClientError::Prefix(StoreKeyPrefixError::PrefixMismatch))
        ));
        assert!(body.is_closed());
        assert!(matches!(
            stream.next_chunk().await,
            Err(ClientError::Prefix(StoreKeyPrefixError::PrefixMismatch))
        ));
    }

    // A failed stream read through `next_chunk` keeps failing instead of reading as ended. A
    // reduction stream ends after its error.
    #[tokio::test(start_paused = true)]
    async fn query_streams_fail_when_a_later_frame_stalls() {
        let timeout = Duration::from_millis(25);
        let key = Key::from(b"key".to_vec());
        let start = Key::from(b"a".to_vec());
        let end = Key::from(b"z".to_vec());

        let (client, body) = client_stalled_after(Some(stream_frame(&range_frame())), timeout);
        let mut stream = client
            .query()
            .range_stream(&start, &end, 10, NonZeroUsize::MIN)
            .await
            .unwrap();
        assert!(stream.next_chunk().await.unwrap().is_some());
        assert_streaming_deadline(stream.next_chunk()).await;
        assert!(body.is_closed());
        assert_streaming_deadline(stream.next_chunk()).await;

        let frame = proto_query::GetManyFrame {
            detail: range_frame().detail,
            ..Default::default()
        };
        let (client, body) = client_stalled_after(Some(stream_frame(&frame)), timeout);
        let mut stream = client
            .query()
            .get_many(&[&key], NonZeroUsize::MIN)
            .await
            .unwrap();
        assert!(stream.next_chunk().await.unwrap().is_some());
        assert_streaming_deadline(stream.next_chunk()).await;
        assert!(body.is_closed());
        assert_streaming_deadline(stream.next_chunk()).await;

        let (client, _body) = client_stalled_after(Some(stream_frame(&count_frame(None))), timeout);
        let mut stream = client
            .query()
            .range_reduce_stream(&start, &end, &count_request())
            .await
            .unwrap();
        assert!(stream.next().await.unwrap().is_ok());
        assert_streaming_deadline(async { stream.next().await.transpose() }).await;
        assert!(stream.next().await.is_none());

        let frame = range_many_frame_at(1);
        let (client, body) = client_stalled_after(Some(stream_frame(&frame)), timeout);
        let mut stream = client
            .query()
            .range_many(&many_ranges(1), NonZeroUsize::MIN)
            .await
            .unwrap();
        assert!(stream.next_chunk().await.unwrap().is_some());
        assert_streaming_deadline(stream.next_chunk()).await;
        assert!(body.is_closed());
        assert!(stream.next_chunk().await.is_err());

        let frame = count_many_frame(&[0], 1);
        let (client, _body) = client_stalled_after(Some(stream_frame(&frame)), timeout);
        let mut stream = client
            .query()
            .range_reduce_many_stream(&[count_request()], &reduce_ranges(&[0]))
            .await
            .unwrap();
        assert!(stream.next().await.unwrap().is_ok());
        assert_streaming_deadline(async { stream.next().await.transpose() }).await;
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn query_streams_keep_failing_after_a_server_error() {
        let timeout = Duration::from_secs(1);
        let end = br#"{"error":{"code":"internal","message":"cursor failed"}}"#;
        let key = Key::from(b"key".to_vec());

        let body = http_body::Frame::data(stream_body(&[range_frame()], end));
        let (client, _body) = client_stalled_after(Some(body), timeout);
        let mut stream = client
            .query()
            .range_stream(&key, &key, 10, NonZeroUsize::MIN)
            .await
            .unwrap();
        assert!(stream.next_chunk().await.unwrap().is_some());
        for _ in 0..2 {
            let error = stream.next_chunk().await.unwrap_err();
            assert_eq!(error.rpc_code(), Some(ErrorCode::Internal));
        }

        let frame = proto_query::GetManyFrame {
            detail: range_frame().detail,
            ..Default::default()
        };
        let body = http_body::Frame::data(stream_body(&[frame], end));
        let (client, _body) = client_stalled_after(Some(body), timeout);
        let mut stream = client
            .query()
            .get_many(&[&key], NonZeroUsize::MIN)
            .await
            .unwrap();
        assert!(stream.next_chunk().await.unwrap().is_some());
        for _ in 0..2 {
            let error = stream.next_chunk().await.unwrap_err();
            assert_eq!(error.rpc_code(), Some(ErrorCode::Internal));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn query_stream_outlives_the_timeout_while_frames_keep_arriving() {
        let timeout = Duration::from_millis(25);
        let gap = Duration::from_millis(20);
        let frames = 8u32;
        let (client, body) = client_stalled_after(Some(stream_frame(&range_frame())), timeout);
        tokio::spawn(async move {
            for _ in 1..frames {
                tokio::time::sleep(gap).await;
                body.unbounded_send(Ok(stream_frame(&range_frame())))
                    .unwrap();
            }
            tokio::time::sleep(gap).await;
            let end = connectrpc::envelope::Envelope::end_stream(Bytes::from_static(b"{}"));
            body.unbounded_send(Ok(http_body::Frame::data(end.encode())))
                .unwrap();
        });

        let started = tokio::time::Instant::now();
        let mut stream = client
            .query()
            .range_stream(
                &Key::from(b"a".to_vec()),
                &Key::from(b"z".to_vec()),
                10,
                NonZeroUsize::MIN,
            )
            .await
            .unwrap();
        let mut chunks = 0;
        while stream.next_chunk().await.unwrap().is_some() {
            chunks += 1;
        }

        assert_eq!(chunks, frames);
        assert_eq!(started.elapsed(), gap * frames);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_subscription_outlives_the_request_timeout() {
        let timeout = Duration::from_millis(25);
        let (client, body) = client_stalled_after(None, timeout);
        let filter = crate::stream_filter::StreamFilter {
            selectors: vec![crate::selector::Selector {
                prefix: Bytes::new(),
                payload_regex: ".*".into(),
            }],
            value_filters: Vec::new(),
        };
        let mut subscription = client.stream().subscribe(filter, None).await.unwrap();

        let idle = tokio::time::timeout(timeout * 1_000, subscription.next()).await;
        assert!(idle.is_err(), "an idle subscription must stay open");

        let batch = exoware_proto::log::stream::v1::SubscribeResponse {
            sequence_number: 7,
            entries: vec![exoware_proto::common::Entry {
                key: Bytes::from_static(b"key"),
                value: Bytes::from_static(b"value"),
                ..Default::default()
            }],
            ..Default::default()
        };
        body.unbounded_send(Ok(stream_frame(&batch))).unwrap();
        let delivered = subscription.next().await.unwrap().unwrap();
        assert_eq!(delivered.sequence_number, 7);
    }

    #[tokio::test]
    async fn session_stream_prefetch_records_sequence_before_returning() {
        let client = StoreClient::builder()
            .url("http://query.internal")
            .retry_config(RetryConfig::disabled())
            .client_transport(SessionSequenceTransport::default())
            .build()
            .unwrap()
            .prefixed(StoreKeyPrefix::new("prefetch/").unwrap());
        let key = Key::from(b"key".to_vec());
        let start = Key::from(b"a".to_vec());
        let end = Key::from(b"z".to_vec());

        let get_many_session = client.create_session();
        let _stream = get_many_session
            .get_many(&[&key], NonZeroUsize::MIN)
            .await
            .unwrap();
        assert_eq!(get_many_session.min_sequence_number(), Some(41));
        assert_eq!(get_many_session.evaluated_sequence(), Some(41));

        let range_session = client.create_session();
        let _stream = range_session
            .range_stream(&start, &end, 1, NonZeroUsize::MIN)
            .await
            .unwrap();
        assert_eq!(range_session.min_sequence_number(), Some(42));
        assert_eq!(range_session.evaluated_sequence(), Some(42));

        let reduce_session = client.create_session();
        let _stream = reduce_session
            .range_reduce_stream(&start, &end, &count_request())
            .await
            .unwrap();
        assert_eq!(reduce_session.min_sequence_number(), Some(43));
        assert_eq!(reduce_session.evaluated_sequence(), Some(43));

        let range_many_session = client.create_session();
        let _stream = range_many_session
            .range_many(
                &[RangeManyRange {
                    start,
                    end,
                    limit: 1,
                    mode: RangeMode::Reverse,
                }],
                NonZeroUsize::MIN,
            )
            .await
            .unwrap();
        assert_eq!(range_many_session.min_sequence_number(), Some(44));
        assert_eq!(range_many_session.evaluated_sequence(), Some(44));
    }

    #[tokio::test]
    async fn ordinary_read_methods_preserve_explicit_zero_floors() {
        let transport = SessionSequenceTransport::default();
        let client = StoreClient::builder()
            .url("http://query.internal")
            .retry_config(RetryConfig::disabled())
            .client_transport(transport.clone())
            .build()
            .unwrap()
            .unprefixed();
        let key = Key::from(b"key".to_vec());
        let start = Key::from(b"a".to_vec());
        let end = Key::from(b"z".to_vec());
        let reduction = count_request();

        client.query().get(&key).await.unwrap();
        client
            .query()
            .get_with_min_sequence_number(&key, 0)
            .await
            .unwrap();
        client
            .query()
            .get_many(&[&key], NonZeroUsize::MIN)
            .await
            .unwrap();
        client
            .query()
            .get_many_with_min_sequence_number(&[&key], NonZeroUsize::MIN, 0)
            .await
            .unwrap();
        client.query().range(&start, &end, 1).await.unwrap();
        client
            .query()
            .range_with_min_sequence_number(&start, &end, 1, 0)
            .await
            .unwrap();
        client
            .query()
            .range_stream(&start, &end, 1, NonZeroUsize::MIN)
            .await
            .unwrap();
        client
            .query()
            .range_stream_with_min_sequence_number(&start, &end, 1, NonZeroUsize::MIN, 0)
            .await
            .unwrap();
        client
            .query()
            .range_reduce(&start, &end, &reduction)
            .await
            .unwrap();
        client
            .query()
            .range_reduce_with_min_sequence_number(&start, &end, &reduction, 0)
            .await
            .unwrap();
        let _stream = client
            .query()
            .range_reduce_stream(&start, &end, &reduction)
            .await
            .unwrap();
        let _stream = client
            .query()
            .range_reduce_stream_with_min_sequence_number(&start, &end, &reduction, 0)
            .await
            .unwrap();
        let ranges = [RangeManyRange {
            start: start.clone(),
            end: end.clone(),
            limit: 1,
            mode: RangeMode::Forward,
        }];
        client
            .query()
            .range_many(&ranges, NonZeroUsize::MIN)
            .await
            .unwrap();
        client
            .query()
            .range_many_with_min_sequence_number(&ranges, NonZeroUsize::MIN, 0)
            .await
            .unwrap();

        assert_eq!(
            *transport.requested_floors.lock().unwrap(),
            vec![
                None,
                Some(0),
                None,
                Some(0),
                None,
                Some(0),
                None,
                Some(0),
                None,
                Some(0),
                None,
                Some(0),
                None,
                Some(0)
            ]
        );
    }

    #[tokio::test]
    async fn sessions_distinguish_missing_details_from_present_zero() {
        let transport = SessionSequenceTransport::with_response_sequences([
            None,
            Some(0),
            None,
            Some(0),
            None,
            Some(0),
            None,
            Some(0),
        ]);
        let client = StoreClient::builder()
            .url("http://query.internal")
            .retry_config(RetryConfig::disabled())
            .client_transport(transport)
            .build()
            .unwrap()
            .unprefixed();
        let key = Key::from(b"key".to_vec());
        let start = Key::from(b"a".to_vec());
        let end = Key::from(b"z".to_vec());
        let reduction = count_request();

        let point = client.create_session();
        point.get(&key).await.unwrap();
        assert_eq!(point.evaluated_sequence(), None);
        point.get(&key).await.unwrap();
        assert_eq!(point.evaluated_sequence(), Some(0));

        let get_many = client.create_session();
        get_many.get_many(&[&key], NonZeroUsize::MIN).await.unwrap();
        assert_eq!(get_many.evaluated_sequence(), None);
        get_many.get_many(&[&key], NonZeroUsize::MIN).await.unwrap();
        assert_eq!(get_many.evaluated_sequence(), Some(0));

        let range = client.create_session();
        range.range(&start, &end, 1).await.unwrap();
        assert_eq!(range.evaluated_sequence(), None);
        range.range(&start, &end, 1).await.unwrap();
        assert_eq!(range.evaluated_sequence(), Some(0));

        let reduce = client.create_session();
        reduce.range_reduce(&start, &end, &reduction).await.unwrap();
        assert_eq!(reduce.evaluated_sequence(), None);
        reduce.range_reduce(&start, &end, &reduction).await.unwrap();
        assert_eq!(reduce.evaluated_sequence(), Some(0));
    }

    #[tokio::test]
    async fn overlapping_reads_keep_their_floors_and_share_the_highest_observation() {
        for initial_floor in [None, Some(0), Some(7)] {
            let transport =
                SessionSequenceTransport::with_response_sequences([Some(10), Some(20), Some(20)]);
            let (release, pending) = tokio::sync::oneshot::channel();
            transport.response_gates.lock().unwrap().push_back(pending);
            let client = StoreClient::builder()
                .url("http://query.internal")
                .retry_config(RetryConfig::disabled())
                .client_transport(transport.clone())
                .build()
                .unwrap()
                .unprefixed();
            let session = ReadSession::monotonic(client, initial_floor);
            let clone = session.clone();
            let key = Bytes::from_static(b"key");
            let first = session.get(&key);
            tokio::pin!(first);
            assert!(futures::poll!(&mut first).is_pending());
            assert_eq!(
                *transport.requested_floors.lock().unwrap(),
                vec![initial_floor]
            );

            tokio::time::timeout(Duration::from_secs(1), clone.get(&key))
                .await
                .expect("overlapping read must proceed while the first is pending")
                .unwrap();
            assert_eq!(session.evaluated_sequence(), Some(20));
            release.send(()).unwrap();
            first.await.unwrap();
            assert_eq!(clone.evaluated_sequence(), Some(20));
            session.get(&key).await.unwrap();
            assert_eq!(
                *transport.requested_floors.lock().unwrap(),
                vec![initial_floor, initial_floor, Some(20)],
            );
        }
    }

    fn detail_with_extra(sequence_number: u64) -> proto_query::Detail {
        proto_query::Detail {
            sequence_number,
            extra: [(
                "example_stat".to_string(),
                buffa_types::google::protobuf::Value::from(3.0),
            )]
            .into_iter()
            .collect(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn stream_chunks_slice_rows_and_keep_their_frame_detail() {
        let prefix = StoreKeyPrefix::new("tenant/").unwrap();
        let physical = |key: &'static [u8]| prefix.encode_key(&Bytes::from_static(key)).unwrap();
        let entry = |key, value: &'static [u8]| exoware_proto::common::Entry {
            key: physical(key),
            value: Bytes::from_static(value),
            ..Default::default()
        };
        let get_many_entry = |key, value: Option<&'static [u8]>| proto_query::GetManyEntry {
            key: physical(key),
            value: value.map(Bytes::from_static),
            ..Default::default()
        };
        let client = fixed_query_client(
            FixedQueryTransport {
                range: proto_query::RangeFrame {
                    results: vec![entry(b"a", b"1"), entry(b"b", b"")],
                    detail: detail_with_extra(7).into(),
                    ..Default::default()
                },
                get_many: proto_query::GetManyFrame {
                    results: vec![
                        get_many_entry(b"a", Some(b"1")),
                        get_many_entry(b"b", None),
                        get_many_entry(b"c", Some(b"")),
                    ],
                    detail: detail_with_extra(9).into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            prefix.clone(),
        );
        let key = |key: &'static [u8]| Bytes::from_static(key);

        let mut range = client
            .query()
            .range_stream(&key(b"a"), &key(b"z"), 10, NonZeroUsize::new(10).unwrap())
            .await
            .unwrap();
        let chunk = range.next_chunk().await.unwrap().unwrap();
        assert_eq!(
            chunk.rows,
            vec![(key(b"a"), key(b"1")), (key(b"b"), key(b""))]
        );
        assert_eq!(chunk.detail, Some(detail_with_extra(7)));
        assert!(range.next_chunk().await.unwrap().is_none());
        assert_eq!(range.final_count(), Some(2));

        let mut get_many = client
            .query()
            .get_many(
                &[&key(b"a"), &key(b"b"), &key(b"c")],
                NonZeroUsize::new(10).unwrap(),
            )
            .await
            .unwrap();
        let chunk = get_many.next_chunk().await.unwrap().unwrap();
        assert_eq!(
            chunk.entries,
            vec![
                (key(b"a"), Some(key(b"1"))),
                (key(b"b"), None),
                (key(b"c"), Some(key(b""))),
            ]
        );
        assert_eq!(chunk.detail, Some(detail_with_extra(9)));
        assert!(get_many.next_chunk().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn stream_rows_outside_the_client_prefix_are_rejected() {
        let foreign = Bytes::from_static(b"other/key");
        let client = fixed_query_client(
            FixedQueryTransport {
                range: proto_query::RangeFrame {
                    results: vec![exoware_proto::common::Entry {
                        key: foreign.clone(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                get_many: proto_query::GetManyFrame {
                    results: vec![proto_query::GetManyEntry {
                        key: foreign,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                ..Default::default()
            },
            StoreKeyPrefix::new("tenant/").unwrap(),
        );
        let key = Bytes::from_static(b"key");

        let mut range = client
            .query()
            .range_stream(&key, &key, 1, NonZeroUsize::MIN)
            .await
            .unwrap();
        assert!(matches!(
            range.next_chunk().await,
            Err(ClientError::Prefix(StoreKeyPrefixError::PrefixMismatch))
        ));
        let mut get_many = client
            .query()
            .get_many(&[&key], NonZeroUsize::MIN)
            .await
            .unwrap();
        assert!(matches!(
            get_many.next_chunk().await,
            Err(ClientError::Prefix(StoreKeyPrefixError::PrefixMismatch))
        ));
    }

    #[tokio::test]
    async fn get_keeps_empty_values_apart_from_missing_ones() {
        let key = Bytes::from_static(b"key");
        for value in [None, Some(Bytes::new()), Some(Bytes::from_static(b"value"))] {
            let client = fixed_query_client(
                FixedQueryTransport {
                    get: proto_query::GetResponse {
                        value: value.clone(),
                        detail: detail_with_extra(5).into(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                StoreKeyPrefix::identity(),
            );
            assert_eq!(client.query().get(&key).await.unwrap(), value);
            let session = client.create_session();
            assert_eq!(session.get(&key).await.unwrap(), value);
            assert_eq!(session.evaluated_sequence(), Some(5));
        }
    }

    #[tokio::test]
    async fn zero_observation_is_shared_by_clones() {
        let transport = SessionSequenceTransport::with_response_sequences([Some(0), Some(5)]);
        let client = StoreClient::builder()
            .url("http://query.internal")
            .retry_config(RetryConfig::disabled())
            .client_transport(transport.clone())
            .build()
            .unwrap()
            .unprefixed();
        let session = client.create_session();
        let clone = session.clone();
        let key = Key::from(b"key".to_vec());

        clone.get(&key).await.unwrap();
        assert_eq!(session.evaluated_sequence(), Some(0));
        assert_eq!(session.min_sequence_number(), Some(0));
        session.get(&key).await.unwrap();

        assert_eq!(clone.evaluated_sequence(), Some(5));
        assert_eq!(
            *transport.requested_floors.lock().unwrap(),
            vec![None, Some(0)]
        );
    }

    #[tokio::test]
    async fn recorded_writes_are_observations_under_each_policy() {
        for (monotonic, initial_floor) in [(true, None), (false, Some(5))] {
            let transport = SessionSequenceTransport::with_response_sequences([Some(3)]);
            let client = StoreClient::builder()
                .url("http://query.internal")
                .retry_config(RetryConfig::disabled())
                .client_transport(transport.clone())
                .build()
                .unwrap()
                .unprefixed();
            let session = if monotonic {
                ReadSession::monotonic(client, initial_floor)
            } else {
                ReadSession::fixed(client, initial_floor)
            };
            let clone = session.clone();
            let floor_after = |sequence: u64| {
                if monotonic {
                    Some(sequence)
                } else {
                    initial_floor
                }
            };

            // Zero is a real commit sequence.
            clone.observe_write(0);
            assert_eq!(session.evaluated_sequence(), Some(0));
            assert_eq!(session.min_sequence_number(), floor_after(0));

            // The highest write is kept, and only a monotonic session requires it.
            clone.observe_write(30);
            session.observe_write(20);
            assert_eq!(session.evaluated_sequence(), Some(30));
            assert_eq!(session.min_sequence_number(), floor_after(30));

            // The next read sends that floor, and its older response lowers nothing.
            session.get(&Key::from(b"key".to_vec())).await.unwrap();
            assert_eq!(
                *transport.requested_floors.lock().unwrap(),
                vec![floor_after(30)]
            );
            assert_eq!(clone.evaluated_sequence(), Some(30));
        }
    }

    #[tokio::test]
    async fn session_policies_apply_to_all_read_methods() {
        for (monotonic, initial_floor) in [
            (true, None),
            (true, Some(0)),
            (true, Some(27)),
            (false, None),
            (false, Some(0)),
            (false, Some(27)),
        ] {
            let transport = SessionSequenceTransport::default();
            let client = StoreClient::builder()
                .url("http://query.internal")
                .retry_config(RetryConfig::disabled())
                .client_transport(transport.clone())
                .build()
                .unwrap()
                .prefixed(StoreKeyPrefix::new("session/").unwrap());
            let session = if monotonic {
                ReadSession::monotonic(client, initial_floor)
            } else {
                ReadSession::fixed(client, initial_floor)
            };
            let shared_session = session.clone();
            let key = Key::from(b"key".to_vec());
            let start = Key::from(b"a".to_vec());
            let end = Key::from(b"z".to_vec());
            let reduction = count_request();

            assert_eq!(session.evaluated_sequence(), None);
            assert_eq!(session.get(&key).await.unwrap(), None);
            assert_eq!(session.evaluated_sequence(), Some(41));
            shared_session
                .get_many(&[&key], NonZeroUsize::MIN)
                .await
                .unwrap();
            assert_eq!(session.evaluated_sequence(), Some(42));
            session
                .range_stream(&start, &end, 1, NonZeroUsize::MIN)
                .await
                .unwrap();
            assert_eq!(session.evaluated_sequence(), Some(43));
            session.range(&start, &end, 1).await.unwrap();
            assert_eq!(session.evaluated_sequence(), Some(44));
            session
                .range_reduce(&start, &end, &reduction)
                .await
                .unwrap();
            assert_eq!(session.evaluated_sequence(), Some(45));
            let _stream = session
                .range_reduce_stream(&start, &end, &reduction)
                .await
                .unwrap();

            assert_eq!(
                session.min_sequence_number(),
                if monotonic { Some(46) } else { initial_floor }
            );
            assert_eq!(shared_session.evaluated_sequence(), Some(46));
            assert_eq!(
                *transport.requested_floors.lock().unwrap(),
                if monotonic {
                    vec![
                        initial_floor,
                        Some(41),
                        Some(42),
                        Some(43),
                        Some(44),
                        Some(45),
                    ]
                } else {
                    vec![initial_floor; 6]
                }
            );
        }
    }

    #[tokio::test]
    async fn fixed_dependency_readers_share_observations_without_sharing_floors() {
        let transport = SessionSequenceTransport::default();
        let client = StoreClient::builder()
            .url("http://query.internal")
            .client_transport(transport.clone())
            .build()
            .unwrap()
            .prefixed(StoreKeyPrefix::new("parent/").unwrap());
        let session = ReadSession::fixed(client.clone(), Some(27));
        let key = Bytes::from_static(b"key");
        session.get(&key).await.unwrap();

        let dependent = session.with_min_sequence_number(41);
        assert_eq!(dependent.evaluated_sequence(), Some(41));
        let stronger = dependent.with_min_sequence_number(42);
        assert_eq!(stronger.evaluated_sequence(), Some(41));
        assert_eq!(stronger.min_sequence_number(), Some(42));
        let rebound = dependent.with_min_sequence_number(10).with_store(
            client
                .client()
                .prefixed(StoreKeyPrefix::new("other/").unwrap()),
        );
        rebound.get(&key).await.unwrap();
        assert_eq!(session.evaluated_sequence(), Some(42));
        assert_eq!(dependent.evaluated_sequence(), Some(42));
        assert_eq!(dependent.min_sequence_number(), Some(41));
        session.clone().get(&key).await.unwrap();
        stronger.get(&key).await.unwrap();

        assert_eq!(session.min_sequence_number(), Some(27));
        assert_eq!(rebound.evaluated_sequence(), Some(44));
        assert_eq!(
            *transport.requested_floors.lock().unwrap(),
            vec![Some(27), Some(41), Some(27), Some(42)]
        );
    }

    #[tokio::test]
    async fn monotonic_dependency_readers_strengthen_floors_and_share_observations() {
        let transport = SessionSequenceTransport::default();
        let store = StoreClient::builder()
            .url("http://query.internal")
            .client_transport(transport.clone())
            .build()
            .unwrap()
            .unprefixed();
        let session = ReadSession::monotonic(store.clone(), Some(27));
        let derived = session.with_min_sequence_number(40);
        assert_eq!(derived.min_sequence_number(), Some(40));
        assert_eq!(session.min_sequence_number(), Some(27));
        assert_eq!(derived.evaluated_sequence(), None);
        let rebound = derived.with_store(store);
        let key = Bytes::from_static(b"key");

        rebound.get(&key).await.unwrap();
        let stronger = session.with_min_sequence_number(42);
        assert_eq!(stronger.min_sequence_number(), Some(42));
        assert_eq!(stronger.evaluated_sequence(), Some(41));
        assert_eq!(session.min_sequence_number(), Some(41));
        stronger.get(&key).await.unwrap();
        derived.get(&key).await.unwrap();
        assert_eq!(session.min_sequence_number(), Some(43));
        assert_eq!(rebound.evaluated_sequence(), Some(43));
        assert_eq!(
            session.with_min_sequence_number(10).min_sequence_number(),
            Some(43)
        );
        assert_eq!(
            *transport.requested_floors.lock().unwrap(),
            vec![Some(40), Some(42), Some(42)]
        );
    }

    #[tokio::test]
    async fn session_policies_observe_stream_frames_without_changing_in_flight_floors() {
        for monotonic in [false, true] {
            let transport = ReduceTransport::new([
                stream_body(&[count_frame(Some(47)), count_frame(Some(50))], b"{}"),
                stream_body(&[count_frame(Some(48))], b"{}"),
                stream_body(&[count_frame(Some(51))], b"{}"),
            ]);
            let client = reduce_test_client(transport.clone());
            let session = if monotonic {
                ReadSession::monotonic(client, Some(27))
            } else {
                ReadSession::fixed(client, Some(27))
            };
            let clone = session.clone();
            let start = Bytes::from_static(b"a");
            let end = Bytes::from_static(b"z");
            let request = count_request();
            let mut first = session
                .range_reduce_stream(&start, &end, &request)
                .await
                .unwrap();
            assert_eq!(clone.evaluated_sequence(), Some(47));
            let mut second = clone
                .range_reduce_stream(&start, &end, &request)
                .await
                .unwrap();
            assert_eq!(session.evaluated_sequence(), Some(48));
            first.next().await.unwrap().unwrap();
            first.next().await.unwrap().unwrap();
            assert_eq!(clone.evaluated_sequence(), Some(50));
            second.next().await.unwrap().unwrap();
            assert_eq!(session.evaluated_sequence(), Some(50));
            session.range_reduce(&start, &end, &request).await.unwrap();
            assert_eq!(session.evaluated_sequence(), Some(51));
            assert_eq!(
                session.min_sequence_number(),
                Some(if monotonic { 51 } else { 27 })
            );
            assert_eq!(
                transport
                    .requests
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|r| r.min_sequence_number)
                    .collect::<Vec<_>>(),
                if monotonic {
                    vec![Some(27), Some(47), Some(50)]
                } else {
                    vec![Some(27); 3]
                }
            );
        }
    }

    #[test]
    fn public_streams_remain_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}

        assert_send_sync::<RangeStream>();
        assert_send_sync::<GetManyStream>();
        assert_send_sync::<RangeManyStream>();
        assert_send_sync::<StreamSubscription>();
    }

    #[test]
    fn balanced_http2_builder_supports_mixed_service_schemes() {
        let timeout = Duration::from_millis(123);
        let client = StoreClient::builder()
            .health_url("https://health.example.com")
            .ingest_url("http://ingest.internal")
            .query_url("https://query.example.com")
            .prune_url("http://prune.internal")
            .retention_url("http://retention.internal")
            .stream_url("https://stream.example.com")
            .balanced_http2_transport(
                ProtoBalancedHttp2Config::default().with_request_timeout(timeout),
            )
            .build()
            .unwrap();

        assert_eq!(client.ingest_uri.scheme_str(), Some("http"));
        assert_eq!(client.query_uri.scheme_str(), Some("https"));
        assert_eq!(client.rpc_timeout, timeout);
    }

    #[test]
    fn default_transport_request_timeout_defaults_to_thirty_seconds() {
        let builder = StoreClient::builder().url("http://ingest.internal");
        assert_eq!(
            builder.build().unwrap().rpc_timeout,
            Duration::from_secs(30)
        );

        let timeout = Duration::from_millis(456);
        let client = StoreClient::builder()
            .url("http://ingest.internal")
            .request_timeout(timeout)
            .build()
            .unwrap();
        assert_eq!(client.rpc_timeout, timeout);
    }

    #[test]
    fn balanced_http2_builder_request_timeout_overrides_config_in_either_order() {
        let config_timeout = Duration::from_millis(123);
        let builder_timeout = Duration::from_millis(456);

        for override_first in [false, true] {
            let builder = StoreClient::builder().url("http://ingest.internal");
            let config = ProtoBalancedHttp2Config::default().with_request_timeout(config_timeout);
            let builder = if override_first {
                builder
                    .request_timeout(builder_timeout)
                    .balanced_http2_transport(config)
            } else {
                builder
                    .balanced_http2_transport(config)
                    .request_timeout(builder_timeout)
            };

            assert_eq!(builder.build().unwrap().rpc_timeout, builder_timeout);
        }
    }

    #[test]
    fn builder_fails_until_all_urls_set() {
        assert!(matches!(
            StoreClient::builder().health_url("http://h").build(),
            Err(ClientBuildError::MissingIngestUrl)
        ));
        assert!(matches!(
            StoreClient::builder()
                .health_url("http://h")
                .ingest_url("http://i")
                .build(),
            Err(ClientBuildError::MissingQueryUrl)
        ));
        assert!(matches!(
            StoreClient::builder()
                .health_url("http://h")
                .ingest_url("http://i")
                .query_url("http://q")
                .build(),
            Err(ClientBuildError::MissingPruneUrl)
        ));
        assert!(matches!(
            StoreClient::builder()
                .health_url("http://h")
                .ingest_url("http://i")
                .query_url("http://q")
                .prune_url("http://p")
                .build(),
            Err(ClientBuildError::MissingRetentionUrl)
        ));
        assert!(matches!(
            StoreClient::builder()
                .health_url("http://h")
                .ingest_url("http://i")
                .query_url("http://q")
                .prune_url("http://p")
                .retention_url("http://r")
                .build(),
            Err(ClientBuildError::MissingStreamUrl)
        ));
    }

    fn built_with_api_key(key: &str) -> StoreClient {
        StoreClient::builder()
            .url("https://example.test")
            .api_key(key)
            .build()
            .expect("builder should accept this key")
    }

    #[test]
    fn api_key_becomes_a_bearer_header() {
        let client = built_with_api_key("token-abc");
        assert_eq!(client.credential, Credential::Sent);
    }

    #[test]
    fn api_key_is_redacted_in_debug_output() {
        let rendered = format!(
            "{:?}",
            StoreClient::builder()
                .url("https://example.test")
                .api_key("token-abc")
        );

        assert!(!rendered.contains("token-abc"), "builder leaked the key");
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn a_bearer_header_never_renders_the_key() {
        let rendered = format!("{client:?}", client = built_with_api_key("token-abc"));

        assert!(!rendered.contains("token-abc"));
    }

    /// Builds with `key` standing in for the environment lookup, so nothing here depends on a
    /// variable another test could be changing. `credential.rs` covers which key wins.
    fn built_with_env_key(key: Option<&str>, unusable_env_key: UnusableEnvKey) -> StoreClient {
        StoreClient::builder()
            .url("https://example.test")
            .build_with(key.map(str::to_string), unusable_env_key)
            .expect("builder should accept this environment key")
    }

    #[test]
    fn no_api_key_sends_no_header() {
        // A deployment with no load balancer in front of it authenticates nothing, so local and
        // in-VPC clients must keep working with no credential configured.
        let client = built_with_env_key(None, UnusableEnvKey::Reject);

        assert_eq!(client.credential, Credential::Absent);
    }

    #[test]
    fn an_environment_key_reaches_the_transport() {
        let client = built_with_env_key(Some("from-env"), UnusableEnvKey::Reject);

        assert_eq!(client.credential, Credential::Sent);
    }

    #[test]
    fn a_key_that_cannot_be_a_header_fails_the_build() {
        assert!(matches!(
            StoreClient::builder()
                .url("https://example.test")
                .api_key("has\nnewline")
                .build(),
            Err(ClientBuildError::InvalidApiKey)
        ));
    }

    /// The infallible constructors would have to panic, so they build a client that carries no
    /// credential and says why when a request is rejected.
    #[test]
    fn a_tolerated_unusable_key_yields_a_client_that_explains_itself() {
        let client = built_with_env_key(Some("has\nnewline"), UnusableEnvKey::Tolerate);
        assert_eq!(client.credential, Credential::Unusable);

        let rendered = client_error_from_connect(
            ConnectError::new(ErrorCode::Unauthenticated, "HTTP error 401"),
            client.credential,
        )
        .to_string();
        assert!(rendered.contains(API_KEY_ENV), "{rendered}");
        assert!(rendered.contains("cannot be an HTTP header"), "{rendered}");
    }

    #[test]
    fn client_trims_trailing_slash() {
        let client = StoreClient::new("http://localhost:8080/");
        assert_eq!(client.health_url, "http://localhost:8080");
    }

    #[test]
    fn create_session_starts_unseeded() {
        let client = StoreClient::new("http://localhost:8080/").unprefixed();
        let session = client.create_session();
        assert_eq!(session.min_sequence_number(), None);
        assert_eq!(session.evaluated_sequence(), None);
    }

    #[test]
    fn deriving_zero_strengthens_absence_without_lowering_or_mutating_the_parent() {
        let client = StoreClient::new("http://localhost:8080/").unprefixed();
        for parent in [
            ReadSession::monotonic(client.clone(), None),
            ReadSession::fixed(client, None),
        ] {
            let zero = parent.with_min_sequence_number(0);
            let stronger = zero.with_min_sequence_number(7);

            assert_eq!(parent.min_sequence_number(), None);
            assert_eq!(zero.min_sequence_number(), Some(0));
            assert_eq!(stronger.min_sequence_number(), Some(7));
            assert_eq!(
                stronger.with_min_sequence_number(0).min_sequence_number(),
                Some(7)
            );
        }
    }

    #[test]
    fn concurrent_observations_preserve_presence_and_maximum() {
        let observed = Arc::new(ObservedSequence::default());
        let sequences = [0, 1, 5, 3, u64::MAX, 89, 55, 2];
        let barrier = Arc::new(std::sync::Barrier::new(sequences.len() + 1));
        let threads = sequences.map(|sequence| {
            let observed = observed.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                observed.observe(sequence);
            })
        });

        assert_eq!(observed.get(), None);
        barrier.wait();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(observed.get(), Some(u64::MAX));
    }

    #[test]
    fn observed_sequence_keeps_zero_apart_from_none() {
        let observed = ObservedSequence::default();
        assert_eq!(observed.get(), None);
        observed.observe(0);
        assert_eq!(observed.get(), Some(0));
        observed.observe(u64::MAX);
        observed.observe(3);
        assert_eq!(observed.get(), Some(u64::MAX));
    }

    #[test]
    fn range_mode_maps_to_proto_traversal() {
        assert_eq!(
            RangeMode::Forward.to_proto(),
            ProtoTraversalMode::TRAVERSAL_MODE_FORWARD
        );
        assert_eq!(
            RangeMode::Reverse.to_proto(),
            ProtoTraversalMode::TRAVERSAL_MODE_REVERSE
        );
    }

    #[test]
    fn retry_config_standard_defaults_match_expected() {
        let config = RetryConfig::standard();
        assert_eq!(config.max_attempts.get(), 3);
        assert_eq!(config.initial_backoff, Duration::from_millis(100));
        assert_eq!(config.max_backoff, Duration::from_millis(2_000));
    }

    #[test]
    fn retry_config_clamps_backoff_bounds() {
        let config = RetryConfig::standard()
            .with_initial_backoff(Duration::from_millis(250))
            .with_max_backoff(Duration::from_millis(50))
            .sanitized();
        assert_eq!(config.initial_backoff, Duration::from_millis(250));
        assert_eq!(config.max_backoff, Duration::from_millis(250));
    }

    #[test]
    fn retryable_codes_include_connect_transients() {
        assert!(is_retryable_error(&ConnectError::aborted("retry")));
        assert!(is_retryable_error(&ConnectError::resource_exhausted(
            "retry"
        )));
        assert!(is_retryable_error(&ConnectError::unavailable("retry")));
        assert!(is_retryable_error(&ConnectError::internal("retry")));
        assert!(!is_retryable_error(&ConnectError::invalid_argument(
            "no retry"
        )));
    }

    #[test]
    fn retry_backoff_delay_is_exponential_and_capped() {
        let config = RetryConfig::standard()
            .with_initial_backoff(Duration::from_millis(100))
            .with_max_backoff(Duration::from_millis(250));
        assert_eq!(retry_backoff_delay(1, config), Duration::from_millis(100));
        assert_eq!(retry_backoff_delay(2, config), Duration::from_millis(200));
        assert_eq!(retry_backoff_delay(3, config), Duration::from_millis(250));
        assert_eq!(retry_backoff_delay(4, config), Duration::from_millis(250));
    }

    #[test]
    fn retry_delay_caps_retry_info_hint_at_configured_maximum() {
        let error = proto::with_retry_info_detail(
            ConnectError::unavailable("retry"),
            proto::google::rpc::RetryInfo {
                retry_delay: Some(ProtoDuration {
                    seconds: 1,
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            },
        );
        let config = RetryConfig::standard().with_max_backoff(Duration::from_millis(100));

        assert_eq!(
            retry_delay_for_error(&error, 1, config),
            Duration::from_millis(100)
        );
    }

    #[test]
    fn retry_delay_honors_retry_info_hint_below_configured_maximum() {
        let error = proto::with_retry_info_detail(
            ConnectError::unavailable("retry"),
            proto::google::rpc::RetryInfo {
                retry_delay: Some(ProtoDuration {
                    nanos: 50_000_000,
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            },
        );
        let config = RetryConfig::standard().with_max_backoff(Duration::from_millis(100));

        assert_eq!(
            retry_delay_for_error(&error, 1, config),
            Duration::from_millis(50)
        );
    }

    #[test]
    fn retry_delay_falls_back_to_exponential_backoff_without_retry_info() {
        let error = ConnectError::unavailable("retry");
        let config = RetryConfig::standard();

        assert_eq!(
            retry_delay_for_error(&error, 2, config),
            Duration::from_millis(200)
        );
    }

    #[test]
    fn create_session_with_min_sequence_number_preserves_the_full_u64_floor_domain() {
        let client = StoreClient::new("http://localhost:8080/").unprefixed();
        for sequence in [0, 27, u64::MAX] {
            let session = client.create_session_with_min_sequence_number(sequence);
            assert_eq!(session.min_sequence_number(), Some(sequence));
            assert_eq!(session.evaluated_sequence(), None);
        }
    }

    #[test]
    fn store_key_prefix_round_trips_logical_keys() {
        let prefix = StoreKeyPrefix::new(vec![0x0A]).unwrap();
        let logical = Bytes::from_static(b"hello");
        let physical = prefix.encode_key(&logical).unwrap();
        assert!(prefix.matches(&physical));
        assert_eq!(prefix.decode_key(&physical).unwrap(), logical);
    }

    #[test]
    fn store_key_prefix_next_key_respects_namespace_capacity() {
        for prefix in [
            StoreKeyPrefix::identity(),
            StoreKeyPrefix::new(Bytes::from_static(b"tenant/")).unwrap(),
        ] {
            assert_eq!(
                prefix.next_key(&Bytes::from_static(b"row")).unwrap(),
                Some(Bytes::from_static(b"row\0")),
            );
            let capacity = prefix.max_logical_key_len();
            let mut key = vec![0; capacity];
            key[capacity - 2] = 0x12;
            key[capacity - 1] = 0xFF;
            let next = prefix.next_key(&Bytes::from(key)).unwrap().unwrap();
            assert_eq!(next.len(), capacity - 1);
            assert_eq!(next[capacity - 2], 0x13);
            assert!(prefix.encode_key(&next).is_ok());
            assert_eq!(
                prefix.next_key(&Bytes::from(vec![0xFF; capacity])).unwrap(),
                None,
            );
            assert!(prefix
                .next_key(&Bytes::from(vec![0; capacity + 1]))
                .is_err());
        }
        let prefix = StoreKeyPrefix::new(vec![0; MAX_KEY_LEN]).unwrap();
        assert_eq!(prefix.next_key(&Bytes::new()).unwrap(), None);
    }

    #[test]
    fn store_key_prefix_previous_key_respects_namespace_capacity() {
        for prefix in [
            StoreKeyPrefix::identity(),
            StoreKeyPrefix::new(Bytes::from_static(b"tenant/")).unwrap(),
        ] {
            let capacity = prefix.max_logical_key_len();
            assert_eq!(prefix.previous_key(&Bytes::new()).unwrap(), None);
            assert_eq!(
                prefix.previous_key(&Bytes::from_static(b"row\0")).unwrap(),
                Some(Bytes::from_static(b"row")),
            );
            let prev = prefix
                .previous_key(&Bytes::from_static(b"row"))
                .unwrap()
                .unwrap();
            assert_eq!(prev.len(), capacity);
            assert_eq!(&prev[..3], b"rov");
            assert!(prev[3..].iter().all(|&b| b == 0xFF));
            assert!(prefix.encode_key(&prev).is_ok());

            let full = Bytes::from(vec![0x10; capacity]);
            let prev_full = prefix.previous_key(&full).unwrap().unwrap();
            assert_eq!(prev_full.len(), capacity);
            assert_eq!(prev_full[capacity - 1], 0x0F);
            assert!(prefix
                .previous_key(&Bytes::from(vec![0; capacity + 1]))
                .is_err());
        }
        let prefix = StoreKeyPrefix::new(vec![0; MAX_KEY_LEN]).unwrap();
        assert_eq!(prefix.previous_key(&Bytes::new()).unwrap(), None);
    }

    #[test]
    fn identity_prefix_encode_decode_are_zero_copy() {
        let prefix = StoreKeyPrefix::identity();
        let logical = Bytes::from_static(b"passthrough-key");
        let physical = prefix.encode_key(&logical).unwrap();
        // The identity prefix copies no key bytes: encode/decode share backing.
        assert_eq!(physical.as_ptr(), logical.as_ptr());
        let decoded = prefix.decode_key(&physical).unwrap();
        assert_eq!(decoded.as_ptr(), logical.as_ptr());
        assert_eq!(decoded, logical);
    }

    #[test]
    fn uniform_width_prefixes_are_pairwise_disjoint() {
        // Six leaf prefixes sharing one uniform (1-byte) width.
        let all = [
            StoreKeyPrefix::new(vec![0]).unwrap(),
            StoreKeyPrefix::new(vec![1]).unwrap(),
            StoreKeyPrefix::new(vec![2]).unwrap(),
            StoreKeyPrefix::new(vec![3]).unwrap(),
            StoreKeyPrefix::new(vec![4]).unwrap(),
            StoreKeyPrefix::new(vec![5]).unwrap(),
        ];
        // A key encoded under one prefix never matches another's prefix, so a
        // prefix-bounded range scan in one can't observe another's keys (this is
        // the bug being fixed). Same-length prefixes are pairwise disjoint.
        let logical = Bytes::from_static(b"\x00\x10whatever-block-meta-or-op-log-key");
        for (i, pa) in all.iter().enumerate() {
            let physical = pa.encode_key(&logical).unwrap();
            assert!(pa.matches(&physical));
            assert_eq!(pa.decode_key(&physical).unwrap(), logical);
            for (j, pb) in all.iter().enumerate() {
                if i == j {
                    continue;
                }
                assert!(
                    !pb.matches(&physical),
                    "prefix {j} matched a key encoded under prefix {i}",
                );
            }
        }
    }

    #[test]
    fn prefixed_store_client_always_carries_its_prefix() {
        let base = StoreClient::new("http://localhost:8090");
        let prefix = StoreKeyPrefix::new(vec![0]).unwrap();
        let client = base.prefixed(prefix.clone());
        assert_eq!(client.key_prefix(), &prefix);
        // The logical client encodes through its prefix.
        let logical = Bytes::from_static(b"row");
        assert_eq!(
            client.encode_store_key(&logical).unwrap(),
            prefix.encode_key(&logical).unwrap(),
        );
    }

    #[test]
    fn store_key_prefix_clamps_long_logical_range_upper_bound() {
        let prefix = StoreKeyPrefix::new(vec![0x02]).unwrap();
        // A full-width logical upper bound (MAX_KEY_LEN bytes of 0xFF), as an
        // un-prefixed scan's inclusive end would be.
        let logical_start = Bytes::new();
        let logical_end = Bytes::from(vec![0xFFu8; MAX_KEY_LEN]);
        assert_eq!(logical_end.len(), MAX_KEY_LEN);

        let (physical_start, physical_end) =
            prefix.encode_range(&logical_start, &logical_end).unwrap();
        assert!(prefix.matches(&physical_start));
        assert!(prefix.matches(&physical_end));
        // The logical end clamps to max_logical_key_len (253) before prefixing,
        // so the physical end is exactly MAX_KEY_LEN bytes.
        assert_eq!(prefix.max_logical_key_len(), MAX_KEY_LEN - 1);
        assert_eq!(physical_end.len(), MAX_KEY_LEN);
        assert_eq!(prefix.decode_key(&physical_start).unwrap(), logical_start);
    }

    #[test]
    fn store_key_prefix_rewrites_selector_family() {
        let prefix = StoreKeyPrefix::new(vec![0x05]).unwrap();
        let logical = crate::selector::Selector {
            prefix: Bytes::copy_from_slice(&[0x06]),
            payload_regex: crate::kv_codec::Utf8::from("(?s).*"),
        };
        let physical = prefix.prefix_selector(&logical).unwrap();
        assert_eq!(physical.prefix.as_ref(), &[0x05, 0x06]);
        assert_eq!(physical.payload_regex, logical.payload_regex);
    }

    #[test]
    fn store_key_prefix_composed_selector_reconstructs_and_strips_cleanly() {
        // Reproduces the selector-merge -> reconstruct-codec path that the old
        // bit-padding KeyCodec corrupted: a store namespace prefix is composed
        // onto a logical selector's prefix, and then a codec is rebuilt FROM the
        // merged selector prefix and used to strip keys. Under the old bit-packed
        // codec, composing two sub-byte prefixes and reconstructing a codec left a
        // spurious trailing 0x00 in the stripped payload; the byte-prefix design
        // must strip cleanly.

        // Multi-byte store namespace so the payload offset shift (= prefix length)
        // is genuinely exercised.
        let prefix = StoreKeyPrefix::new(vec![0x05, 0x06]).unwrap();
        let logical = crate::selector::Selector {
            prefix: Bytes::copy_from_slice(&[0x07]),
            payload_regex: crate::kv_codec::Utf8::from("(?s).*"),
        };

        // Compose via the real SDK merge path (byte-concatenates the store prefix
        // onto the selector prefix).
        let merged = prefix.prefix_selector(&logical).unwrap();
        assert_eq!(merged.prefix.as_ref(), &[0x05, 0x06, 0x07]);

        // Rebuild the codec from the merged prefix, as the simulator does when it compiles a
        // prune policy.
        let codec = Prefix::new(merged.prefix).unwrap();

        // Round-trip a real key through the reconstructed codec.
        let payload = [0xAA, 0xBB, 0xCC];
        let key = codec.encode(&payload).unwrap();
        assert_eq!(key.as_ref(), &[0x05, 0x06, 0x07, 0xAA, 0xBB, 0xCC]);
        assert!(codec.matches(&key));
        // The assertion the old codec would fail: the stripped payload is exactly
        // the original bytes, with no trailing spurious 0x00 from 8-bit padding.
        assert_eq!(
            codec.strip(&key).unwrap(),
            Bytes::copy_from_slice(&[0xAA, 0xBB, 0xCC])
        );

        // The scan bounds bracket the key. bounds() are inclusive on both ends:
        // start is the bare prefix, end is the prefix padded with 0xFF.
        let (start, end) = codec.bounds();
        assert!(start <= key && key <= end);

        // A key under a DIFFERENT merged prefix must not match this codec.
        let sibling = Prefix::new(vec![0x05, 0x06, 0x08])
            .unwrap()
            .encode(&[0x11])
            .unwrap();
        assert!(!codec.matches(&sibling));
    }

    #[test]
    fn store_key_prefix_stream_filter_passes_payload_regex_through() {
        // The stream path no longer broadens the payload regex: byte-aligned
        // payloads let the server apply the caller's real regex to the
        // post-prefix payload, so it must pass through unchanged.
        let client = StoreClient::builder()
            .url("http://localhost:8080")
            .build()
            .unwrap()
            .prefixed(StoreKeyPrefix::new(vec![0x05]).unwrap());
        let filter = crate::stream_filter::StreamFilter {
            selectors: vec![crate::selector::Selector {
                prefix: Bytes::copy_from_slice(&[0x06]),
                payload_regex: crate::kv_codec::Utf8::from("(?s)foo.*"),
            }],
            value_filters: vec![],
        };
        let physical = client.prefix_stream_filter(filter.clone()).unwrap();
        assert_eq!(physical.selectors[0].prefix.as_ref(), &[0x05, 0x06]);
        assert_eq!(
            physical.selectors[0].payload_regex,
            filter.selectors[0].payload_regex
        );
    }

    #[test]
    fn prefixed_reduce_params_shifts_nested_cast_fields() {
        let client = StoreClient::builder()
            .url("http://localhost:8080")
            .build()
            .unwrap()
            .prefixed(StoreKeyPrefix::new(vec![1, 2, 3]).unwrap());
        let request_at = |byte_offset, bit_offset| DomainRangeReduceParams {
            reducers: vec![crate::RangeReducerSpec {
                op: crate::RangeReduceOp::SumField,
                expr: Some(KvExpr::CastFloat64(Box::new(KvExpr::Add(
                    Box::new(KvExpr::Field(KvFieldRef::Key {
                        byte_offset,
                        kind: KvFieldKind::Int64,
                    })),
                    Box::new(KvExpr::CastFloat64(Box::new(KvExpr::Field(
                        KvFieldRef::Value {
                            index: 2,
                            kind: KvFieldKind::UInt64,
                            nullable: true,
                        },
                    )))),
                )))),
                filter: None,
            }],
            group_by: vec![KvExpr::CastFloat64(Box::new(KvExpr::Field(
                KvFieldRef::ZOrderKey {
                    bit_offset,
                    field_position: 0,
                    field_widths: vec![8],
                    kind: KvFieldKind::UInt64,
                },
            )))],
            filter: None,
        };
        let request = request_at(9, 12);
        assert_eq!(
            client.prefix_reduce_params(&request).unwrap(),
            request_at(12, 36)
        );
        assert_eq!(request, request_at(9, 12));
    }

    #[test]
    fn prefixed_reduce_params_shifts_key_field_offsets() {
        let client = StoreClient::builder()
            .url("http://localhost:8080")
            .build()
            .unwrap()
            .prefixed(StoreKeyPrefix::new(vec![0x01, 0x02, 0x03]).unwrap());
        let request = DomainRangeReduceParams {
            reducers: vec![crate::RangeReducerSpec {
                filter: Some(KvPredicate {
                    checks: vec![
                        KvPredicateCheck {
                            field: KvFieldRef::Key {
                                byte_offset: 9,
                                kind: KvFieldKind::UInt64,
                            },
                            constraint: KvPredicateConstraint::IsNotNull,
                        },
                        KvPredicateCheck {
                            field: KvFieldRef::ZOrderKey {
                                bit_offset: 12,
                                field_position: 0,
                                field_widths: vec![8],
                                kind: KvFieldKind::UInt64,
                            },
                            constraint: KvPredicateConstraint::IsNotNull,
                        },
                        KvPredicateCheck {
                            field: KvFieldRef::Value {
                                index: 2,
                                kind: KvFieldKind::UInt64,
                                nullable: true,
                            },
                            constraint: KvPredicateConstraint::IsNotNull,
                        },
                    ],
                    contradiction: false,
                }),
                op: crate::RangeReduceOp::SumField,
                expr: Some(KvExpr::Field(KvFieldRef::Key {
                    byte_offset: 9,
                    kind: KvFieldKind::UInt64,
                })),
            }],
            group_by: vec![KvExpr::Field(KvFieldRef::ZOrderKey {
                bit_offset: 12,
                field_position: 0,
                field_widths: vec![8],
                kind: KvFieldKind::UInt64,
            })],
            filter: Some(KvPredicate {
                checks: vec![KvPredicateCheck {
                    field: KvFieldRef::Value {
                        index: 0,
                        kind: KvFieldKind::UInt64,
                        nullable: false,
                    },
                    constraint: KvPredicateConstraint::UInt64Range {
                        min: Some(1),
                        max: Some(9),
                    },
                }],
                contradiction: false,
            }),
        };

        let shifted = client.prefix_reduce_params(&request).unwrap();
        let Some(KvExpr::Field(KvFieldRef::Key { byte_offset, .. })) =
            shifted.reducers[0].expr.as_ref()
        else {
            panic!("expected key field reducer");
        };
        // KeyField offsets are byte-granular: a 3-byte prefix shifts by 3 bytes,
        // so 9 -> 12.
        assert_eq!(*byte_offset, 12);
        let KvExpr::Field(KvFieldRef::ZOrderKey { bit_offset, .. }) = &shifted.group_by[0] else {
            panic!("expected z-order group field");
        };
        // Z-order offsets stay bit-granular: a 3-byte prefix shifts by 3*8 = 24
        // bits, so 12 -> 36.
        assert_eq!(*bit_offset, 36);
        let checks = &shifted.reducers[0].filter.as_ref().unwrap().checks;
        assert_eq!(
            checks[0].field,
            KvFieldRef::Key {
                byte_offset: 12,
                kind: KvFieldKind::UInt64,
            }
        );
        assert_eq!(
            checks[1].field,
            KvFieldRef::ZOrderKey {
                bit_offset: 36,
                field_position: 0,
                field_widths: vec![8],
                kind: KvFieldKind::UInt64,
            }
        );
        let original_checks = &request.reducers[0].filter.as_ref().unwrap().checks;
        assert_eq!(checks[2], original_checks[2]);
        assert_eq!(shifted.filter, request.filter);
        assert_eq!(
            original_checks[0].field,
            KvFieldRef::Key {
                byte_offset: 9,
                kind: KvFieldKind::UInt64,
            }
        );
    }

    #[test]
    fn store_write_batch_uses_each_clients_prefix() {
        let base = StoreClient::new("http://localhost:8080");
        let a = base.prefixed(StoreKeyPrefix::new(vec![1]).unwrap());
        let b = base.prefixed(StoreKeyPrefix::new(vec![2]).unwrap());
        let key_a = Bytes::from_static(b"a");
        let key_b = Bytes::from_static(b"b");

        let mut batch = StoreWriteBatch::new();
        batch.push(&a, &key_a, b"va").unwrap();
        batch.push(&b, &key_b, b"vb").unwrap();

        assert_eq!(
            batch.entries[0].0,
            a.key_prefix().encode_key(&key_a).unwrap()
        );
        assert_eq!(
            batch.entries[1].0,
            b.key_prefix().encode_key(&key_b).unwrap()
        );
    }

    fn generated_batch_len(batch: &StoreWriteBatch) -> usize {
        ProtoPutRequest {
            kvs: batch
                .entries()
                .iter()
                .map(|(key, value)| exoware_proto::common::Entry {
                    key: key.clone(),
                    value: value.clone(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
        .encode_to_vec()
        .len()
    }

    #[test]
    fn batch_encoded_len_matches_protobuf_at_varint_boundaries() {
        for prefix in [vec![], vec![1, 2, 3]] {
            let client = StoreClient::new("http://localhost:8080")
                .prefixed(StoreKeyPrefix::new(prefix).unwrap());
            for key_len in [0, 1, 123, 124, 127, 128, 251] {
                let key = Key::from(vec![7; key_len]);
                for value_len in [
                    0, 1, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 16_376, 16_377, 16_378,
                    16_379, 16_380, 16_381, 16_382, 16_383, 16_384,
                ] {
                    let mut batch = StoreWriteBatch::new();
                    batch.push(&client, &key, vec![9; value_len]).unwrap();
                    assert_eq!(batch.encoded_len(), generated_batch_len(&batch));
                }
            }
        }
    }

    #[test]
    fn batch_encoded_len_survives_mutations() {
        let client = StoreClient::new("http://localhost:8080")
            .prefixed(StoreKeyPrefix::new(vec![1]).unwrap());
        let mut batch = StoreWriteBatch::default();
        assert_eq!(batch.encoded_len(), 0);
        batch.reserve(5);
        assert_eq!(batch.encoded_len(), 0);
        batch.push(&client, &Key::from_static(b"k"), b"v").unwrap();
        let before = batch.clone();
        assert_eq!(before.encoded_len(), generated_batch_len(&before));

        assert!(batch
            .push(&client, &Key::from(vec![0; MAX_KEY_LEN]), b"v")
            .is_err());
        assert_eq!(batch.entries(), before.entries());
        assert_eq!(batch.encoded_len(), before.encoded_len());
        batch.clear();
        assert!(batch.is_empty());
        assert_eq!(batch.encoded_len(), 0);
        batch.push(&client, &Key::new(), b"").unwrap();
        assert_eq!(batch.encoded_len(), generated_batch_len(&batch));
    }

    #[test]
    fn batch_split_preserves_bounds_order_prefixes_and_shared_storage() {
        let base = StoreClient::new("http://localhost:8080");
        let clients = [
            base.prefixed(StoreKeyPrefix::new(vec![1]).unwrap()),
            base.prefixed(StoreKeyPrefix::new(vec![2]).unwrap()),
        ];
        let mut batch = StoreWriteBatch::new();
        for i in 0..9 {
            batch
                .push(
                    &clients[i % 2],
                    &Key::from(vec![(i % 3) as u8]),
                    vec![(i % 3) as u8; 128],
                )
                .unwrap();
        }
        let original = batch.clone();
        let row_bytes = put_entry_encoded_len(&batch.entries()[0].0, &batch.entries()[0].1);
        for (max_entries, max_bytes) in [(2, usize::MAX), (9, 2 * row_bytes), (2, 2 * row_bytes)] {
            let batches = batch
                .clone()
                .split(
                    NonZeroUsize::new(max_entries).unwrap(),
                    NonZeroUsize::new(max_bytes).unwrap(),
                )
                .unwrap();
            assert_eq!(batches.len(), 5);
            for part in &batches {
                assert!(!part.is_empty());
                assert!(part.len() <= max_entries);
                assert!(part.encoded_len() <= max_bytes);
                assert_eq!(part.encoded_len(), generated_batch_len(part));
            }
            let entries: Vec<_> = batches.iter().flat_map(|part| part.entries()).collect();
            for (actual, expected) in entries.iter().zip(original.entries()) {
                assert_eq!(*actual, expected);
                assert_eq!(actual.0.as_ptr(), expected.0.as_ptr());
                assert_eq!(actual.1.as_ptr(), expected.1.as_ptr());
            }
            assert_eq!(entries.len(), original.len());
        }

        let max_bytes = batch.encoded_len();
        let parts = batch
            .split(
                NonZeroUsize::new(9).unwrap(),
                NonZeroUsize::new(max_bytes).unwrap(),
            )
            .unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].entries(), original.entries());
        assert_eq!(parts[0].encoded_len(), max_bytes);
    }

    #[test]
    fn batch_split_handles_empty_and_oversized_entries() {
        assert!(StoreWriteBatch::new()
            .split(NonZeroUsize::MIN, NonZeroUsize::MIN)
            .unwrap()
            .is_empty());

        let client = StoreClient::new("http://localhost:8080").unprefixed();
        let mut batch = StoreWriteBatch::new();
        batch.push(&client, &Key::new(), b"").unwrap();
        batch
            .push(&client, &Key::from_static(b"k"), vec![0; 128])
            .unwrap();
        let encoded_bytes = put_entry_encoded_len(b"k", &[0; 128]);
        let parts = batch
            .clone()
            .split(NonZeroUsize::MIN, NonZeroUsize::new(encoded_bytes).unwrap())
            .unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].encoded_len(), 2);
        assert_eq!(parts[1].encoded_len(), encoded_bytes);
        assert_eq!(
            batch
                .split(
                    NonZeroUsize::MIN,
                    NonZeroUsize::new(encoded_bytes - 1).unwrap()
                )
                .unwrap_err(),
            SplitError::EntryTooLarge {
                index: 1,
                encoded_bytes,
                max_encoded_bytes: encoded_bytes - 1,
            }
        );
    }

    #[test]
    fn put_too_large_accessor_preserves_rpc_details() {
        let info = google::rpc::ErrorInfo {
            domain: INGEST_ERROR_DOMAIN.to_string(),
            reason: PUT_TOO_LARGE_REASON.to_string(),
            metadata: [("entries", "2000001"), ("max_entries", "2000000")]
                .into_iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
            ..Default::default()
        };
        let make_error = |info| {
            ClientError::Rpc(Box::new(with_error_info_detail(
                ConnectError::invalid_argument("too large"),
                info,
            )))
        };
        let error = make_error(info.clone());
        assert_eq!(
            error.put_too_large(),
            Some(PutTooLarge {
                entries: 2_000_001,
                max_entries: 2_000_000,
            })
        );
        assert_eq!(error.rpc_code(), Some(ErrorCode::InvalidArgument));
        assert_eq!(
            error.decoded_rpc_error().unwrap().unwrap().error_info,
            Some(info.clone())
        );

        for key in ["entries", "max_entries"] {
            for value in [None, Some("bad"), Some("-1"), Some("18446744073709551616")] {
                let mut malformed = info.clone();
                if let Some(value) = value {
                    malformed
                        .metadata
                        .insert(key.to_string(), value.to_string());
                } else {
                    malformed.metadata.remove(key);
                }
                let error = make_error(malformed);
                assert_eq!(error.put_too_large(), None);
                assert!(error.rpc_error().is_some());
                assert!(error.decoded_rpc_error().unwrap().is_some());
            }
        }
        for (domain, reason) in [
            ("other", PUT_TOO_LARGE_REASON),
            (INGEST_ERROR_DOMAIN, "other"),
        ] {
            let error = make_error(google::rpc::ErrorInfo {
                domain: domain.to_string(),
                reason: reason.to_string(),
                ..info.clone()
            });
            assert_eq!(error.put_too_large(), None);
        }
        let wrong_code = ClientError::Rpc(Box::new(with_error_info_detail(
            ConnectError::resource_exhausted("other"),
            info,
        )));
        assert_eq!(wrong_code.put_too_large(), None);
        assert_eq!(
            ClientError::WireFormat("other".to_string()).put_too_large(),
            None
        );

        let malformed_wire = ClientError::Rpc(Box::new(
            ConnectError::invalid_argument("too large").with_detail(ErrorDetail {
                type_url: google::rpc::ErrorInfo::TYPE_URL.to_string(),
                value: Some("!".to_string()),
                debug: None,
            }),
        ));
        assert_eq!(malformed_wire.put_too_large(), None);
        assert!(malformed_wire.decoded_rpc_error().is_err());
        assert_eq!(malformed_wire.rpc_error().unwrap().details.len(), 1);
    }

    #[test]
    fn client_response_decode_budgets_match_shared_limits() {
        let config = store_connect_client_config(
            "http://localhost:8080".parse().unwrap(),
            ConnectRequestCompression::None,
            None,
        );
        assert_eq!(
            config.default_max_message_size(),
            Some(MAX_RESPONSE_MESSAGE_BYTES)
        );
        assert_eq!(
            config.default_element_memory_limit(),
            Some(MAX_RESPONSE_ELEMENT_MEMORY_BYTES)
        );
    }

    #[test]
    fn pushed_rows_round_trip_only_through_their_own_client() {
        let base = StoreClient::new("http://localhost:8080");
        let a = base.prefixed(StoreKeyPrefix::new(vec![1]).unwrap());
        let b = base.prefixed(StoreKeyPrefix::new(vec![2]).unwrap());
        let key = Bytes::from_static(b"shared-logical-key");

        let mut batch = StoreWriteBatch::new();
        batch.push(&a, &key, b"va").unwrap();
        batch.push(&b, &key, b"vb").unwrap();

        // The same logical key staged through two namespaces produces two
        // distinct physical rows, in staging order.
        let entries = batch.entries();
        assert_eq!(entries.len(), 2);
        assert_ne!(entries[0].0, entries[1].0);

        // Each physical key decodes back through its own namespace and is
        // rejected by the other.
        assert_eq!(a.decode_store_key(&entries[0].0).unwrap(), key);
        assert_eq!(b.decode_store_key(&entries[1].0).unwrap(), key);
        assert!(a.decode_store_key(&entries[1].0).is_err());
        assert!(b.decode_store_key(&entries[0].0).is_err());
    }

    #[test]
    fn identity_prefix_stages_keys_verbatim() {
        let base = StoreClient::new("http://localhost:8080");
        let plain = base.unprefixed();
        let key = Bytes::from_static(b"raw-key");

        let mut batch = StoreWriteBatch::new();
        batch.push(&plain, &key, b"v").unwrap();

        assert_eq!(batch.entries()[0].0, key);
    }

    #[test]
    fn push_rejects_keys_exceeding_prefixed_capacity() {
        let base = StoreClient::new("http://localhost:8080");
        let a = base.prefixed(StoreKeyPrefix::new(vec![1]).unwrap());
        let max = a.key_prefix().max_logical_key_len();

        let mut batch = StoreWriteBatch::new();
        let at_capacity = Key::from(vec![7u8; max]);
        batch.push(&a, &at_capacity, b"v").unwrap();

        let oversize = Key::from(vec![7u8; max + 1]);
        assert!(batch.push(&a, &oversize, b"v").is_err());
        assert_eq!(batch.len(), 1);
    }

    fn hex_encode(data: &[u8]) -> String {
        hex::encode(data)
    }

    fn hex_decode(s: &str) -> Option<Vec<u8>> {
        hex::decode(s).ok()
    }
}
