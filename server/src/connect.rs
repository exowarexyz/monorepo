//! Ingest, query, prune, retention, and stream services; storage is provided by capability
//! traits.

#![allow(refining_impl_trait)]

use crate::{
    ingest::transport::ShutdownSignal,
    query::pull,
    range_many::range_many_frames,
    reduce::{
        decode_group, execute_reduce, plan_reduce, RangeError, ReduceExecution, REDUCE_BATCH_ROWS,
    },
    reduce_many::{reduce_many_frames, Reduction},
    stream::{StreamHub, StreamNotifier},
    subscription::{bound_subscription, SubscriptionLifetime},
    validate::{self, IngestLimits},
    AtSequence, BatchCursor, BatchRequest, FilteredBatch, Ingest, IngestError, Log, LogBatch,
    Lookup, Prune, Query, QueryExtra, RangeRow, RangeSpec, Retention, StoreEngine,
};
use buffa::Message;
use bytes::Bytes;
use connectrpc::{
    Chain, ConnectError, ConnectRpcService, Limits, RequestContext as Context, ServiceRequest,
};
use datafusion::{
    arrow::record_batch::RecordBatch,
    execution::{context::TaskContext, runtime_env::RuntimeEnv},
};
#[cfg(test)]
use exoware_proto::log::retention::v1::SetRetentionRequestView;
#[cfg(test)]
use exoware_proto::log::stream::v1::GetRequestView;
use exoware_proto::{
    common::Entry,
    connect_compression_registry,
    google::rpc::{ErrorInfo, RetryInfo},
    log::{
        retention::v1::{
            Service as RetentionApi, ServiceServer as RetentionServiceServer, SetRetentionResponse,
        },
        stream::v1::{
            Service as StreamApi, ServiceServer as StreamServiceServer, SubscribeRequestView,
            SubscribeResponse,
        },
    },
    prune::{PruneResponse, Service as PruneApi, ServiceServer as PruneServiceServer},
    query::{
        Detail, GetManyEntry, GetManyFrame, GetResponse, RangeFrame, RangeManyFrame,
        ReduceManyFrame, ReduceResponse, Service as QueryApi, ServiceServer as QueryServiceServer,
    },
    stream_filter::{Filter, StreamFilter},
    to_domain_reduce_params_from_view, with_error_info_detail, with_query_detail,
    with_retry_info_detail, RangeMode,
};
use exoware_sdk as exoware_proto;
use exoware_sdk::{
    common::kv::v1::filter::KindView as ProtoFilterKindView,
    keys::Key,
    limits::{INGEST_ERROR_DOMAIN, MAX_REQUEST_MESSAGE_BYTES},
    selector::Selector,
};
use futures::{stream as stream_util, Stream, StreamExt};
use std::{
    collections::HashMap,
    num::NonZeroUsize,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
};
use tokio::sync::Notify;

#[cfg(test)]
mod put_tests;

pub const MAX_CONNECTRPC_BODY_BYTES: usize = MAX_REQUEST_MESSAGE_BYTES;
pub const MAX_CONNECTRPC_MESSAGE_BYTES: usize = MAX_REQUEST_MESSAGE_BYTES;
pub const MAX_CONNECTRPC_ELEMENT_MEMORY_BYTES: usize = 192 * 1024 * 1024;
const RANGE_STREAM_MAX_FRAME_ROWS: NonZeroUsize = NonZeroUsize::new(4096).unwrap();
/// Soft cap on the encoded size of one Range, GetMany, Reduce, RangeMany or ReduceMany frame.
/// A frame stops growing once the next item would pass it, so only a single item larger than
/// the target makes a bigger frame.
const FRAME_TARGET_BYTES: usize = 16 * 1024 * 1024;
/// Default for [`QueryState::with_range_many_concurrency`]. It is a judgment, not a measured
/// optimum: enough that a request of a few thousand one-row ranges takes tens of pulls in a row
/// and not a thousand, and few enough to bound the rows one request holds.
const RANGE_MANY_CONCURRENCY: NonZeroUsize = NonZeroUsize::new(64).unwrap();
// Per-subscription bound on concurrent subscribe log reads. Each slot can pin
// a fully materialized batch (in flight, or completed but held for in-order
// delivery), so server-wide memory and engine read pressure scale with this
// bound times the subscriber count. Engines stay responsible for protecting
// their own read path (for example via caching or request collapsing).
const SUBSCRIBE_GET_BATCH_LOOKAHEAD: usize = 8;
/// Default for [`QueryState::with_reduce_many_concurrency`]. It is lower than RangeMany's
/// default because each slot does a whole reduction (reading, extracting and aggregating a
/// range), not one cursor pull, so it sets the request's CPU parallelism. It is a fixed
/// number, not the core count, because a reduction also waits on its backend. 16 is a
/// judgment, not a measured optimum: enough to use a server's cores for one request, and few
/// enough to bound the group states one request holds.
const REDUCE_MANY_CONCURRENCY: NonZeroUsize = NonZeroUsize::new(16).unwrap();

fn query_detail(sequence_number: u64, extra: QueryExtra) -> Detail {
    Detail {
        sequence_number,
        extra: extra.into_iter().collect(),
        ..Default::default()
    }
}

/// Build a consistency rejection for an observed snapshot with the standard retry hint.
pub fn consistency_not_ready_error(required: u64, current: u64) -> ConnectError {
    let err = with_retry_hint(ConnectError::aborted(
        "minimum consistency token is not yet visible",
    ));
    with_query_detail(
        with_error_info_detail(
            err,
            ErrorInfo {
                reason: "CONSISTENCY_NOT_READY".to_string(),
                domain: "store.query".to_string(),
                metadata: [
                    ("required_sequence_number".to_string(), required.to_string()),
                    ("current_sequence_number".to_string(), current.to_string()),
                ]
                .into_iter()
                .collect(),
                ..Default::default()
            },
        ),
        Detail {
            sequence_number: current,
            ..Default::default()
        },
    )
}

fn ensure_min_sequence_number(
    required: Option<u64>,
    sequence_number: u64,
) -> Result<(), ConnectError> {
    if let Some(required) = required {
        if sequence_number < required {
            return Err(consistency_not_ready_error(required, sequence_number));
        }
    }
    Ok(())
}

fn range_stream<S>(
    result: AtSequence<S>,
    batch_size: NonZeroUsize,
) -> impl Stream<Item = Result<RangeFrame, ConnectError>> + Send
where
    S: BatchCursor<Item = RangeRow>,
{
    let AtSequence {
        value: cursor,
        sequence_number,
    } = result;

    stream_util::unfold(
        Some(RangeFrameState {
            cursor: Some(cursor),
            rows: Vec::new().into_iter(),
            detail: Detail::default(),
            emitted: false,
        }),
        move |state| async move {
            let mut state = state?;
            if state.rows.len() == 0 {
                let request = BatchRequest::new(batch_size).with_target_bytes(FRAME_TARGET_BYTES);
                let batch = match pull(state.cursor.take()?, request).await {
                    Ok(batch) => batch,
                    Err(e) => return Some((Err(ConnectError::internal(e)), None)),
                };
                state.cursor = batch.next;
                let detail = query_detail(sequence_number, batch.extra);
                if batch.items.is_empty() {
                    if state.emitted && detail.extra.is_empty() {
                        return None;
                    }
                    return Some((
                        Ok(RangeFrame {
                            detail: Some(detail).into(),
                            ..Default::default()
                        }),
                        None,
                    ));
                }
                state.rows = batch.items.into_iter();
                state.detail = detail;
            }

            // A batch too big for one frame is split across several. Each one
            // carries the batch's detail, since the backend has already read
            // every row in it.
            let detail_bytes = state.detail.encoded_len() as usize + 16;
            let mut results = Vec::new();
            let mut frame_bytes = detail_bytes;
            while let Some((key, value)) = state.rows.as_slice().first() {
                let entry_bytes = frame_entry_bytes(key, value);
                if !results.is_empty()
                    && frame_bytes.saturating_add(entry_bytes) > FRAME_TARGET_BYTES
                {
                    break;
                }
                frame_bytes = frame_bytes.saturating_add(entry_bytes);
                let (key, value) = state.rows.next().unwrap();
                results.push(Entry {
                    key,
                    value,
                    ..Default::default()
                });
            }
            let detail = if state.rows.len() == 0 {
                std::mem::take(&mut state.detail)
            } else {
                state.detail.clone()
            };
            state.emitted = true;
            Some((
                Ok(RangeFrame {
                    results,
                    detail: Some(detail).into(),
                    ..Default::default()
                }),
                Some(state),
            ))
        },
    )
}

struct RangeFrameState<S> {
    cursor: Option<S>,
    /// Rows of the current backend batch not yet sent.
    rows: std::vec::IntoIter<(Bytes, Bytes)>,
    /// Detail for the current backend batch.
    detail: Detail,
    emitted: bool,
}

/// Keep only the distinct keys for the lifetime of a slow stream.
fn lookup_keys(keys: impl ExactSizeIterator<Item = Bytes>) -> (Vec<Key>, HashMap<Bytes, usize>) {
    let len = keys.len();
    let mut unique = Vec::with_capacity(len);
    let mut counts = HashMap::with_capacity(len);
    for key in keys {
        let count = counts.entry(key).or_insert_with_key(|key| {
            unique.push(key.clone());
            0
        });
        *count += 1;
    }
    if unique.len() < len.div_ceil(2) {
        // The original slices keep the whole request alive. Pack the distinct
        // keys into one buffer shared by the cursor and the smaller count map.
        unique.shrink_to_fit();
        let mut packed = Bytes::from(unique.concat());
        counts = unique
            .iter_mut()
            .map(|key| {
                let count = counts[&*key];
                *key = packed.split_to(key.len());
                (key.clone(), count)
            })
            .collect();
    }
    (unique, counts)
}

struct GetManyFrameState<S> {
    cursor: Option<S>,
    /// Entries from the current backend batch not yet moved into `current`.
    entries: std::vec::IntoIter<(Bytes, Option<Bytes>)>,
    /// Front entry being emitted, paired with how many copies remain for deduplicated duplicates.
    current: Option<(Bytes, Option<Bytes>, usize)>,
    /// Each outstanding key maps to the number of copies the client requested.
    repeat_counts: HashMap<Bytes, usize>,
    /// Detail for the current backend batch.
    detail: Detail,
    emitted: bool,
}

/// Streams deduplicated GetMany entries lazily from a backend cursor, splitting frames by row
/// count and encoded byte target.
fn get_many_stream<S: BatchCursor<Item = Lookup>>(
    result: AtSequence<S>,
    repeat_counts: HashMap<Bytes, usize>,
    batch_size: NonZeroUsize,
) -> impl Stream<Item = Result<GetManyFrame, ConnectError>> + Send {
    let AtSequence {
        value: cursor,
        sequence_number,
    } = result;

    stream_util::unfold(
        Some(GetManyFrameState {
            cursor: Some(cursor),
            entries: Vec::new().into_iter(),
            current: None,
            repeat_counts,
            detail: Detail::default(),
            emitted: false,
        }),
        move |state| async move {
            let mut state = state?;
            if state.current.is_none() && state.entries.len() == 0 {
                let request = BatchRequest::new(batch_size).with_target_bytes(FRAME_TARGET_BYTES);
                let batch = match pull(state.cursor.take()?, request).await {
                    Ok(batch) => batch,
                    Err(e) => return Some((Err(ConnectError::internal(e)), None)),
                };
                state.cursor = batch.next;
                let detail = query_detail(sequence_number, batch.extra);
                if state.cursor.is_none() && batch.items.len() < state.repeat_counts.len() {
                    let missing = state.repeat_counts.len() - batch.items.len();
                    let message = format!(
                        "get_many backend returned fewer entries than requested ({missing} missing)"
                    );
                    return Some((Err(ConnectError::internal(message)), None));
                }
                if batch.items.is_empty() {
                    if state.emitted && detail.extra.is_empty() {
                        return None;
                    }
                    return Some((
                        Ok(GetManyFrame {
                            detail: Some(detail).into(),
                            ..Default::default()
                        }),
                        None,
                    ));
                }
                state.entries = batch.items.into_iter();
                state.detail = detail;
            }

            let detail_bytes = state.detail.encoded_len() as usize + 16;
            let mut results = Vec::new();
            let mut frame_bytes = detail_bytes;
            while results.len() < batch_size.get() {
                if state.current.is_none() {
                    let Some((key, value)) = state.entries.next() else {
                        break;
                    };
                    let Some(count) = state.repeat_counts.remove(&key) else {
                        return Some((
                            Err(ConnectError::internal(
                                "get_many backend returned unexpected or duplicate key",
                            )),
                            None,
                        ));
                    };
                    state.current = Some((key, value, count));
                }

                let (key, value, remaining) = state.current.as_mut().unwrap();
                let entry_bytes = frame_entry_bytes(key, value.as_deref().unwrap_or_default());
                if !results.is_empty()
                    && frame_bytes.saturating_add(entry_bytes) > FRAME_TARGET_BYTES
                {
                    break;
                }
                frame_bytes = frame_bytes.saturating_add(entry_bytes);
                *remaining -= 1;
                let (entry_key, entry_value) = if *remaining == 0 {
                    let (k, v, _) = state.current.take().unwrap();
                    (k, v)
                } else {
                    (key.clone(), value.clone())
                };
                results.push(GetManyEntry {
                    key: entry_key,
                    value: entry_value,
                    ..Default::default()
                });
            }

            let batch_drained = state.current.is_none() && state.entries.len() == 0;
            let detail = if batch_drained {
                std::mem::take(&mut state.detail)
            } else {
                state.detail.clone()
            };
            state.emitted = true;
            Some((
                Ok(GetManyFrame {
                    results,
                    detail: Some(detail).into(),
                    ..Default::default()
                }),
                (!batch_drained || state.cursor.is_some()).then_some(state),
            ))
        },
    )
}

/// Upper bound on what one key/value pair adds to an encoded frame: its bytes,
/// plus field tags and length prefixes, which take well under 16 bytes.
const fn frame_entry_bytes(key: &[u8], value: &[u8]) -> usize {
    key.len() + value.len() + 16
}

/// All-in-one single-process composition for a backend that serves every store capability.
/// Split deployments construct the narrower capability states directly.
pub struct AppState<E> {
    /// Backend that implements every store capability.
    pub engine: Arc<E>,
    /// Limits enforced by the ingest service before writing.
    pub ingest_limits: IngestLimits,
    pub put_config: crate::ingest::service::PutConfig,
    /// Gates ingest (writes) only. The read and administrative services remain available during
    /// drains so that in-flight reads can complete while the worker sheds write traffic.
    pub ready: Arc<AtomicBool>,
    /// Shared fan-out hub for `log.stream.v1.Subscribe`.
    pub stream: Arc<StreamHub>,
    /// Maximum lifetime of each `log.stream.v1.Subscribe` stream.
    pub subscription_lifetime: SubscriptionLifetime,
}

impl<E> Clone for AppState<E> {
    fn clone(&self) -> Self {
        Self {
            engine: self.engine.clone(),
            ingest_limits: self.ingest_limits,
            put_config: self.put_config.clone(),
            ready: self.ready.clone(),
            stream: self.stream.clone(),
            subscription_lifetime: self.subscription_lifetime,
        }
    }
}

impl<E> AppState<E>
where
    E: StoreEngine,
{
    pub fn new(engine: Arc<E>) -> Self {
        let current_sequence = engine.current_sequence();
        Self {
            engine,
            ingest_limits: IngestLimits::default(),
            put_config: crate::ingest::service::PutConfig::default(),
            ready: Arc::new(AtomicBool::new(true)),
            stream: Arc::new(StreamHub::new(current_sequence)),
            subscription_lifetime: SubscriptionLifetime::unbounded(),
        }
    }

    pub const fn with_ingest_limits(mut self, limits: IngestLimits) -> Self {
        self.ingest_limits = limits;
        self
    }
    pub fn with_put_config(mut self, config: crate::ingest::service::PutConfig) -> Self {
        self.put_config = config;
        self
    }

    pub const fn with_subscription_lifetime(mut self, lifetime: SubscriptionLifetime) -> Self {
        self.subscription_lifetime = lifetime;
        self
    }
}

/// State for an ingest-only service.
pub struct IngestState<I> {
    /// Backend used for writes.
    pub ingest: Arc<I>,
    /// Limits enforced before writes reach the backend.
    pub ingest_limits: IngestLimits,
    pub put_config: crate::ingest::service::PutConfig,
    /// Gates ingest writes only.
    pub ready: Arc<AtomicBool>,
    /// Optional live-stream notifier.
    pub notifier: Option<Arc<dyn StreamNotifier>>,
}

impl<I> Clone for IngestState<I> {
    fn clone(&self) -> Self {
        Self {
            ingest: self.ingest.clone(),
            ingest_limits: self.ingest_limits,
            put_config: self.put_config.clone(),
            ready: self.ready.clone(),
            notifier: self.notifier.clone(),
        }
    }
}

impl<I> IngestState<I> {
    pub fn new(ingest: Arc<I>) -> Self {
        Self {
            ingest,
            ingest_limits: IngestLimits::default(),
            put_config: crate::ingest::service::PutConfig::default(),
            ready: Arc::new(AtomicBool::new(true)),
            notifier: None,
        }
    }

    /// Hands `notifier` to each `PutInput`, and the ingest backend advances it
    /// after durable publication.
    pub fn with_notifier(mut self, notifier: Arc<dyn StreamNotifier>) -> Self {
        self.notifier = Some(notifier);
        self
    }

    pub const fn with_ingest_limits(mut self, limits: IngestLimits) -> Self {
        self.ingest_limits = limits;
        self
    }
    pub fn with_put_config(mut self, config: crate::ingest::service::PutConfig) -> Self {
        self.put_config = config;
        self
    }
}

impl<E> From<AppState<E>> for IngestState<E> {
    fn from(state: AppState<E>) -> Self {
        Self {
            ingest: state.engine,
            ingest_limits: state.ingest_limits,
            put_config: state.put_config,
            ready: state.ready,
            notifier: Some(state.stream),
        }
    }
}

/// The number of keys in a GetMany request or ranges in a RangeMany request.
///
/// Middleware can insert a fresh instance into the HTTP request extensions and
/// keep a clone to read after dispatch. Repeated keys and empty ranges count
/// once per input. The count is available when the handler returns a stream,
/// even if that stream later fails.
#[derive(Clone, Default)]
pub struct QueryInputCount(Arc<AtomicUsize>);

impl QueryInputCount {
    /// Returns `None` if the handler rejected the request or the RPC does not report a count.
    pub fn get(&self) -> Option<NonZeroUsize> {
        NonZeroUsize::new(self.0.load(Ordering::Relaxed))
    }

    /// Custom batch handlers can report the input count when they accept a request.
    pub fn record(ctx: &Context, count: usize) {
        if let Some(inputs) = ctx.extensions().get::<Self>() {
            inputs.0.store(count, Ordering::Relaxed);
        }
    }
}

/// State for a query-only service.
pub struct QueryState<Q> {
    /// Backend used for point and range reads.
    pub query: Arc<Q>,
    context: Arc<TaskContext>,
    /// Most cursor pulls of one RangeMany request in flight at once.
    range_many_concurrency: NonZeroUsize,
    /// Most ranges of one ReduceMany request started and not yet sent.
    reduce_many_concurrency: NonZeroUsize,
}

impl<Q> Clone for QueryState<Q> {
    fn clone(&self) -> Self {
        Self {
            query: self.query.clone(),
            context: self.context.clone(),
            range_many_concurrency: self.range_many_concurrency,
            reduce_many_concurrency: self.reduce_many_concurrency,
        }
    }
}

impl<Q> QueryState<Q> {
    /// Creates a query service with DataFusion's shared, unbounded memory pool.
    ///
    /// Group state must fit in memory by default. Supply a native runtime with a
    /// bounded pool through [`Self::with_runtime_env`] to enable native spilling.
    /// The pool excludes transient input, backend, transport, and client buffers.
    pub fn new(query: Arc<Q>) -> Self {
        Self {
            query,
            context: Arc::default(),
            range_many_concurrency: RANGE_MANY_CONCURRENCY,
            reduce_many_concurrency: REDUCE_MANY_CONCURRENCY,
        }
    }

    /// Sets how many cursor pulls of one RangeMany request are in flight at once (default 64).
    /// A request of one-row ranges takes about `ranges / concurrency` pulls in a row, so raise
    /// it for a backend whose pulls wait on storage. The pulls in flight share the frame's row
    /// limit and byte target, so more of them means smaller ones. A pull returns at least one
    /// row whatever its byte target, so one request can hold this many rows of up to
    /// `MAX_VALUE_LEN` each.
    pub const fn with_range_many_concurrency(mut self, concurrency: NonZeroUsize) -> Self {
        self.range_many_concurrency = concurrency;
        self
    }

    /// Sets how many ranges of one ReduceMany request are started and not yet sent (default
    /// 16). On a multi-thread runtime that many reductions run at once. Each holds its own
    /// group state, so one request can use this many times the CPU and group-state memory of
    /// one Reduce request. Each also reads input batches of up to 16 MiB, or less when a
    /// bounded memory pool is small.
    pub const fn with_reduce_many_concurrency(mut self, concurrency: NonZeroUsize) -> Self {
        self.reduce_many_concurrency = concurrency;
        self
    }

    /// Supplies the worker's shared native memory pool and spill configuration.
    pub fn with_runtime_env(mut self, runtime_env: Arc<RuntimeEnv>) -> Self {
        self.context = Arc::new(TaskContext::default().with_runtime(runtime_env));
        self
    }
}

impl<E> From<AppState<E>> for QueryState<E> {
    fn from(state: AppState<E>) -> Self {
        Self::new(state.engine)
    }
}

/// State for a prune-only service.
pub struct PruneState<P> {
    /// Backend used for prune requests.
    pub prune: Arc<P>,
}

impl<P> Clone for PruneState<P> {
    fn clone(&self) -> Self {
        Self {
            prune: self.prune.clone(),
        }
    }
}

impl<P> PruneState<P> {
    pub const fn new(prune: Arc<P>) -> Self {
        Self { prune }
    }
}

impl<E> From<AppState<E>> for PruneState<E> {
    fn from(state: AppState<E>) -> Self {
        Self {
            prune: state.engine,
        }
    }
}

/// State for a retention-only service.
pub struct RetentionState<R> {
    /// Backend that owns the sequence-log retention rule.
    pub retention: Arc<R>,
}

impl<R> Clone for RetentionState<R> {
    fn clone(&self) -> Self {
        Self {
            retention: self.retention.clone(),
        }
    }
}

impl<R> RetentionState<R> {
    pub const fn new(retention: Arc<R>) -> Self {
        Self { retention }
    }
}

impl<E> From<AppState<E>> for RetentionState<E> {
    fn from(state: AppState<E>) -> Self {
        Self {
            retention: state.engine,
        }
    }
}

/// State for a stream-only service.
pub struct StreamState<L> {
    /// Backend used to load committed batches.
    pub log: Arc<L>,
    /// In-process notifier used to wake subscribers after new batches commit.
    pub notifier: Arc<dyn StreamNotifier>,
    /// Maximum lifetime of each subscription.
    pub subscription_lifetime: SubscriptionLifetime,
}

impl<L> Clone for StreamState<L> {
    fn clone(&self) -> Self {
        Self {
            log: self.log.clone(),
            notifier: self.notifier.clone(),
            subscription_lifetime: self.subscription_lifetime,
        }
    }
}

impl<L> StreamState<L> {
    pub fn new(log: Arc<L>, notifier: Arc<dyn StreamNotifier>) -> Self {
        Self {
            log,
            notifier,
            subscription_lifetime: SubscriptionLifetime::unbounded(),
        }
    }

    pub const fn with_subscription_lifetime(mut self, lifetime: SubscriptionLifetime) -> Self {
        self.subscription_lifetime = lifetime;
        self
    }
}

impl<E> From<AppState<E>> for StreamState<E> {
    fn from(state: AppState<E>) -> Self {
        Self {
            log: state.engine,
            notifier: state.stream,
            subscription_lifetime: state.subscription_lifetime,
        }
    }
}

/// Backoff floor advertised to `RetryInfo`-aware clients for transient store conditions.
const RETRY_HINT_DELAY: std::time::Duration = std::time::Duration::from_secs(1);
/// `ErrorInfo.reason` when the ingest worker has not passed its readiness gate.
const REASON_WORKER_NOT_READY: &str = "WORKER_NOT_READY";
/// `ErrorInfo.reason` when the backend discovers a transient ingest write failure.
const REASON_INGEST_UNAVAILABLE: &str = "INGEST_UNAVAILABLE";

pub fn worker_not_ready_error() -> ConnectError {
    with_retry_hint(with_error_info_detail(
        ConnectError::unavailable("ingest is not ready"),
        ErrorInfo {
            reason: REASON_WORKER_NOT_READY.to_string(),
            domain: INGEST_ERROR_DOMAIN.to_string(),
            ..Default::default()
        },
    ))
}

/// Attaches an explicit retry hint for "come back soon" responses.
fn with_retry_hint(err: ConnectError) -> ConnectError {
    with_retry_info_detail(
        err,
        RetryInfo {
            retry_delay: Some(buffa_types::google::protobuf::Duration::from(
                RETRY_HINT_DELAY,
            ))
            .into(),
            ..Default::default()
        },
    )
}

impl IngestError {
    pub fn into_connect(self) -> ConnectError {
        match self {
            Self::PutTooLarge(error) => validate::put_too_large_error(error),
            Self::ResourceExhausted { message } => ConnectError::resource_exhausted(message),
            Self::Unavailable { message } => with_retry_hint(with_error_info_detail(
                ConnectError::unavailable(message),
                ErrorInfo {
                    reason: REASON_INGEST_UNAVAILABLE.to_string(),
                    domain: INGEST_ERROR_DOMAIN.to_string(),
                    ..Default::default()
                },
            )),
            Self::Internal { message } => ConnectError::internal(message),
        }
    }
}

pub struct QueryConnect<Q> {
    state: QueryState<Q>,
}

impl<Q> Clone for QueryConnect<Q> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
        }
    }
}

impl<Q> QueryConnect<Q> {
    pub fn new(state: impl Into<QueryState<Q>>) -> Self {
        Self {
            state: state.into(),
        }
    }
}

impl<Q> QueryApi for QueryConnect<Q>
where
    Q: Query,
{
    async fn get(
        &self,
        _ctx: Context,
        request: ServiceRequest<'_, exoware_proto::store::query::v1::GetRequest>,
    ) -> connectrpc::ServiceResult<GetResponse> {
        validate::validate_get_request(request.view())?;
        ensure_min_sequence_number(
            request.min_sequence_number,
            self.state.query.current_sequence(),
        )?;
        let wire = request.bytes();
        let key: Key = wire.slice_ref(request.key);
        let result = self
            .state
            .query
            .get(key)
            .await
            .map_err(ConnectError::internal)?;
        ensure_min_sequence_number(request.min_sequence_number, result.sequence_number)?;
        let detail = query_detail(result.sequence_number, result.extra);
        connectrpc::Response::ok(GetResponse {
            value: result.value,
            detail: Some(detail).into(),
            ..Default::default()
        })
    }

    async fn get_many(
        &self,
        ctx: Context,
        request: ServiceRequest<'_, exoware_proto::store::query::v1::GetManyRequest>,
    ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<GetManyFrame>> {
        let batch_size =
            validate::validate_get_many_request(request.view())?.min(RANGE_STREAM_MAX_FRAME_ROWS);
        ensure_min_sequence_number(
            request.min_sequence_number,
            self.state.query.current_sequence(),
        )?;

        // Read each distinct key once. The stream restores duplicates as results arrive.
        let wire = request.bytes();
        let (unique_keys, repeat_counts) =
            lookup_keys(request.keys.iter().map(|key| wire.slice_ref(key)));
        let result = self
            .state
            .query
            .get_many(unique_keys)
            .await
            .map_err(ConnectError::internal)?;
        ensure_min_sequence_number(request.min_sequence_number, result.sequence_number)?;
        QueryInputCount::record(&ctx, request.keys.len());
        Ok(connectrpc::Response::stream(get_many_stream(
            result,
            repeat_counts,
            batch_size,
        )))
    }

    async fn range(
        &self,
        _ctx: Context,
        request: ServiceRequest<'_, exoware_proto::store::query::v1::RangeRequest>,
    ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<RangeFrame>> {
        let (mode, batch_size) = validate::validate_range_request(request.view())?;
        let batch_size = batch_size.min(RANGE_STREAM_MAX_FRAME_ROWS);
        ensure_min_sequence_number(
            request.min_sequence_number,
            self.state.query.current_sequence(),
        )?;
        let wire = request.bytes();
        let start_key: Key = wire.slice_ref(request.start);
        let end_key: Key = wire.slice_ref(request.end);
        let limit = request.limit.map(|v| v as usize).unwrap_or(usize::MAX);
        let result = self
            .state
            .query
            .range(RangeSpec {
                start: start_key,
                end: end_key,
                limit,
                mode,
            })
            .await
            .map_err(ConnectError::internal)?;
        ensure_min_sequence_number(request.min_sequence_number, result.sequence_number)?;
        Ok(connectrpc::Response::stream(range_stream(
            result, batch_size,
        )))
    }

    async fn range_many(
        &self,
        ctx: Context,
        request: ServiceRequest<'_, exoware_proto::store::query::v1::RangeManyRequest>,
    ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<RangeManyFrame>> {
        let batch_size =
            validate::validate_range_many_request(request.view())?.min(RANGE_STREAM_MAX_FRAME_ROWS);
        ensure_min_sequence_number(
            request.min_sequence_number,
            self.state.query.current_sequence(),
        )?;
        let wire = request.bytes();
        let ranges = request
            .ranges
            .iter()
            .map(|range| RangeSpec {
                start: wire.slice_ref(range.start),
                end: wire.slice_ref(range.end),
                limit: range.limit.map(|v| v as usize).unwrap_or(usize::MAX),
                mode: if range.mode == exoware_proto::query::TraversalMode::TRAVERSAL_MODE_FORWARD {
                    RangeMode::Forward
                } else {
                    RangeMode::Reverse
                },
            })
            .collect();
        let result = self
            .state
            .query
            .range_many(ranges)
            .await
            .map_err(ConnectError::internal)?;
        if result.value.len() != request.ranges.len() {
            return Err(ConnectError::internal(format!(
                "backend returned {} cursors for {} ranges",
                result.value.len(),
                request.ranges.len()
            )));
        }
        ensure_min_sequence_number(request.min_sequence_number, result.sequence_number)?;
        QueryInputCount::record(&ctx, request.ranges.len());
        Ok(connectrpc::Response::stream(range_many_frames(
            result,
            batch_size,
            FRAME_TARGET_BYTES,
            self.state.range_many_concurrency,
        )))
    }

    async fn reduce(
        &self,
        _ctx: Context,
        request: ServiceRequest<'_, exoware_proto::store::query::v1::ReduceRequest>,
    ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ReduceResponse>> {
        validate::validate_reduce_request(request.view())?;
        ensure_min_sequence_number(
            request.min_sequence_number,
            self.state.query.current_sequence(),
        )?;
        let wire = request.bytes();
        let start_key: Key = wire.slice_ref(request.start);
        let end_key: Key = wire.slice_ref(request.end);
        let domain = to_domain_reduce_params_from_view(&request.params)
            .map_err(validate::reduce_params_error)?;
        let execution = execute_reduce(
            self.state.query.clone(),
            start_key,
            end_key,
            domain,
            self.state.context.clone(),
        )
        .await
        .map_err(|error| match error {
            RangeError::Reduce(message) => validate::reduce_params_error(message),
            error => reduce_error(error),
        })?;
        ensure_min_sequence_number(request.min_sequence_number, execution.sequence_number)?;
        Ok(connectrpc::Response::stream(reduce_frames(execution)))
    }

    async fn reduce_many(
        &self,
        _ctx: Context,
        request: ServiceRequest<'_, exoware_proto::store::query::v1::ReduceManyRequest>,
    ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<ReduceManyFrame>> {
        validate::validate_reduce_many_request(request.view())?;
        // Plan every params before checking the frontier or opening a snapshot. Bad params then
        // fail as such, not as a retryable stale read. Validation checked that a range uses
        // each one.
        let plans = request
            .params
            .iter()
            .enumerate()
            .map(|(index, params)| {
                let domain = to_domain_reduce_params_from_view(params)
                    .map_err(|error| validate::reduce_many_params_error(index, error))?;
                plan_reduce(domain, &self.state.context).map_err(|error| match error {
                    RangeError::Reduce(message) => {
                        validate::reduce_many_params_error(index, message)
                    }
                    error => reduce_error(error),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        ensure_min_sequence_number(
            request.min_sequence_number,
            self.state.query.current_sequence(),
        )?;
        let wire = request.bytes();
        let ranges = request
            .ranges
            .iter()
            .map(|range| RangeSpec {
                start: wire.slice_ref(range.start),
                end: wire.slice_ref(range.end),
                limit: usize::MAX,
                mode: RangeMode::Forward,
            })
            .collect();
        let result = self
            .state
            .query
            .range_many(ranges)
            .await
            .map_err(ConnectError::internal)?;
        if result.value.len() != request.ranges.len() {
            return Err(ConnectError::internal(format!(
                "backend returned {} cursors for {} ranges",
                result.value.len(),
                request.ranges.len()
            )));
        }
        ensure_min_sequence_number(request.min_sequence_number, result.sequence_number)?;
        let reductions = result
            .value
            .into_iter()
            .zip(request.ranges.iter())
            .map(|(scan, range)| Reduction {
                plan: range.params_index as usize,
                scan,
            })
            .collect();
        let frames = reduce_many_frames(
            plans,
            reductions,
            result.sequence_number,
            self.state.context.clone(),
            self.state.reduce_many_concurrency,
            FRAME_TARGET_BYTES,
        )
        .map_err(reduce_error)?;
        Ok(connectrpc::Response::stream(frames))
    }
}

pub(crate) fn reduce_error(error: RangeError) -> ConnectError {
    match error {
        RangeError::Resources(message) => ConnectError::resource_exhausted(message),
        RangeError::Backend(message) => ConnectError::internal(message),
        RangeError::Reduce(message) => ConnectError::failed_precondition(message),
    }
}

struct ReduceFrameState {
    execution: ReduceExecution,
    batch: Option<RecordBatch>,
    row: usize,
    emitted: bool,
}

fn reduce_frames(
    execution: ReduceExecution,
) -> impl Stream<Item = Result<ReduceResponse, ConnectError>> + Send {
    let sequence_number = execution.sequence_number;
    stream_util::unfold(
        Some(ReduceFrameState {
            execution,
            batch: None,
            row: 0,
            emitted: false,
        }),
        move |state| async move {
            let mut state = state?;
            let mut response = ReduceResponse::default();
            let mut frame_bytes = 0usize;
            let mut done = false;
            loop {
                if state
                    .batch
                    .as_ref()
                    .is_none_or(|batch| state.row == batch.num_rows())
                {
                    match state.execution.batches.next().await {
                        Some(Ok(batch)) => {
                            state.batch = Some(batch);
                            state.row = 0;
                        }
                        Some(Err(error)) => return Some((Err(reduce_error(error.into())), None)),
                        None => {
                            done = true;
                            break;
                        }
                    }
                }
                let batch = state.batch.as_ref().unwrap();
                if batch.num_rows() == 0 {
                    continue;
                }
                let group = match decode_group(
                    batch,
                    state.row,
                    state.execution.group_count,
                    &state.execution.result_kinds,
                ) {
                    Ok(group) => group,
                    Err(error) => return Some((Err(reduce_error(error.into())), None)),
                };
                if state.execution.group_count == 0 {
                    response.results = group.results;
                    state.row += 1;
                    break;
                }
                let group_bytes = group.encoded_len() as usize + 16;
                if !response.groups.is_empty()
                    && frame_bytes.saturating_add(group_bytes) > FRAME_TARGET_BYTES
                {
                    break;
                }
                frame_bytes = frame_bytes.saturating_add(group_bytes);
                response.groups.push(group);
                state.row += 1;
                if response.groups.len() == REDUCE_BATCH_ROWS {
                    break;
                }
            }
            if response.results.is_empty() && response.groups.is_empty() && state.emitted && done {
                return None;
            }
            response.detail = Some(query_detail(
                sequence_number,
                state.execution.extra.lock().unwrap().clone(),
            ))
            .into();
            state.emitted = true;
            Some((Ok(response), if done { None } else { Some(state) }))
        },
    )
}

pub struct PruneConnect<P> {
    state: PruneState<P>,
}

impl<P> Clone for PruneConnect<P> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
        }
    }
}

impl<P> PruneConnect<P> {
    pub fn new(state: impl Into<PruneState<P>>) -> Self {
        Self {
            state: state.into(),
        }
    }
}

impl<P> PruneApi for PruneConnect<P>
where
    P: Prune,
{
    async fn prune(
        &self,
        _ctx: Context,
        request: ServiceRequest<'_, exoware_proto::store::prune::v1::PruneRequest>,
    ) -> connectrpc::ServiceResult<PruneResponse> {
        validate::validate_prune_request(request.view())?;
        let document = exoware_proto::parse_prune_request_view(request.view())
            .map_err(ConnectError::invalid_argument)?;

        self.state
            .prune
            .apply_prune_policies(document)
            .await
            .map_err(ConnectError::internal)?;
        connectrpc::Response::ok(PruneResponse::default())
    }
}

pub struct StreamConnect<L> {
    state: StreamState<L>,
}

impl<L> Clone for StreamConnect<L> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
        }
    }
}

impl<L> StreamConnect<L> {
    pub fn new(state: impl Into<StreamState<L>>) -> Self {
        Self {
            state: state.into(),
        }
    }

    fn batch_evicted_connect_error(oldest_retained: Option<u64>) -> ConnectError {
        let mut metadata = HashMap::new();
        if let Some(v) = oldest_retained {
            metadata.insert(
                crate::stream::METADATA_OLDEST_RETAINED.to_string(),
                v.to_string(),
            );
        }
        with_error_info_detail(
            ConnectError::out_of_range("batch has been evicted from the log"),
            ErrorInfo {
                reason: crate::stream::REASON_BATCH_EVICTED.to_string(),
                domain: crate::stream::STREAM_ERROR_DOMAIN.to_string(),
                metadata: metadata.into_iter().collect(),
                ..Default::default()
            },
        )
    }

    fn batch_not_found_error(&self) -> ConnectError {
        with_error_info_detail(
            ConnectError::not_found("batch not found"),
            ErrorInfo {
                reason: crate::stream::REASON_BATCH_NOT_FOUND.to_string(),
                domain: crate::stream::STREAM_ERROR_DOMAIN.to_string(),
                ..Default::default()
            },
        )
    }
}

// Keep each result paired with its requested sequence number. Subscribe
// frames use that number as the resume cursor instead of trusting sequence
// metadata supplied by a custom filtered-read implementation.
type OrderedBatchStream =
    Pin<Box<dyn Stream<Item = (u64, Result<Option<FilteredBatch>, String>)> + Send>>;

fn ordered_batch_stream<L, S>(
    log: Arc<L>,
    sequences: S,
    mut first_batch: Option<FilteredBatch>,
    matchers: Arc<crate::stream::CompiledMatchers>,
) -> OrderedBatchStream
where
    L: Log,
    S: Stream<Item = u64> + Send + 'static,
{
    Box::pin(
        sequences
            .map(move |sequence_number| {
                let log = log.clone();
                // The sequence stream is consumed in order, so only the first
                // closure invocation observes the eagerly fetched batch and it
                // pairs with the first sequence.
                let first_batch = first_batch.take();
                let matchers = matchers.clone();
                async move {
                    let batch = match first_batch {
                        Some(batch) => Ok(Some(batch)),
                        None => {
                            log.get_batch_filtered(sequence_number, matchers.as_ref())
                                .await
                        }
                    };
                    (sequence_number, batch)
                }
            })
            .buffered(SUBSCRIBE_GET_BATCH_LOOKAHEAD),
    )
}

// Live sequences are generated on demand and re-check the published frontier
// on every pull. The lookahead therefore keeps extending through new commits
// while earlier reads drain, instead of stopping at a frontier snapshot. When
// the subscriber is caught up the next pull parks on a publish notification,
// which keeps one live stream serving the whole subscription.
fn live_sequence_stream(
    notifier: Arc<dyn StreamNotifier>,
    notify: Arc<Notify>,
    start: Option<u64>,
) -> impl Stream<Item = u64> + Send {
    stream_util::unfold(start, move |next| {
        let notifier = notifier.clone();
        let notify = notify.clone();
        async move {
            let sequence_number = next?;
            // Re-check the frontier after arming the notifier so a publish
            // racing this pull is not lost.
            while sequence_number > notifier.current_sequence() {
                let notified = notify.clone().notified_owned();
                if sequence_number <= notifier.current_sequence() {
                    break;
                }
                notified.await;
            }
            Some((sequence_number, sequence_number.checked_add(1)))
        }
    })
}

struct ReplayState {
    batches: OrderedBatchStream,
}

enum ReplayProgress {
    Frame(SubscribeResponse),
    Advanced,
    Done,
}

struct SubscriptionState<L> {
    state: StreamState<L>,
    // Both streams are dropped at termination so buffered batches free at the
    // failure boundary instead of when the client tears the stream down.
    replay: Option<ReplayState>,
    live: Option<OrderedBatchStream>,
}

impl<L> SubscriptionState<L>
where
    L: Log,
{
    fn new(state: StreamState<L>, replay: Option<ReplayState>, live: OrderedBatchStream) -> Self {
        Self {
            state,
            replay,
            live: Some(live),
        }
    }

    fn into_stream(self) -> impl Stream<Item = Result<SubscribeResponse, ConnectError>> + Send {
        stream_util::unfold(self, |mut state| async move {
            loop {
                // Batches that match nothing produce no frame, so a long run of
                // ready batches would otherwise never leave this poll. Spending
                // cooperative budget lets lifetime and shutdown bounds run.
                tokio::task::consume_budget().await;

                if state.replay.is_some() {
                    match state.next_replay_frame().await {
                        Ok(ReplayProgress::Frame(frame)) => return Some((Ok(frame), state)),
                        Ok(ReplayProgress::Advanced) => continue,
                        Ok(ReplayProgress::Done) => {}
                        Err(err) => return Some((state.terminate(err), state)),
                    }
                }

                // `terminate` clears `live`, and the live sequence source only
                // ends past u64::MAX, so a missing or exhausted live stream
                // ends the subscription.
                let (sequence_number, batch) = state.live.as_mut()?.next().await?;
                match state.resolve_batch(sequence_number, batch).await {
                    Ok(Some(frame)) => return Some((Ok(frame), state)),
                    Ok(None) => continue,
                    Err(err) => return Some((state.terminate(err), state)),
                }
            }
        })
    }

    fn terminate(&mut self, err: ConnectError) -> Result<SubscribeResponse, ConnectError> {
        self.replay = None;
        self.live = None;
        Err(err)
    }

    async fn next_replay_frame(&mut self) -> Result<ReplayProgress, ConnectError> {
        let Some(replay) = &mut self.replay else {
            return Ok(ReplayProgress::Done);
        };
        let Some((sequence_number, batch)) = replay.batches.next().await else {
            self.replay = None;
            return Ok(ReplayProgress::Done);
        };
        Ok(match self.resolve_batch(sequence_number, batch).await? {
            Some(frame) => ReplayProgress::Frame(frame),
            None => ReplayProgress::Advanced,
        })
    }

    async fn resolve_batch(
        &mut self,
        sequence_number: u64,
        batch: Result<Option<FilteredBatch>, String>,
    ) -> Result<Option<SubscribeResponse>, ConnectError> {
        let batch = batch.map_err(ConnectError::internal)?;
        let Some(batch) = batch else {
            let oldest = self
                .state
                .log
                .oldest_retained_sequence()
                .await
                .map_err(ConnectError::internal)?;
            return Err(StreamConnect::<L>::batch_evicted_connect_error(oldest));
        };
        let entries = batch.into_entries();
        if entries.is_empty() {
            return Ok(None);
        }
        Ok(Some(SubscribeResponse {
            sequence_number,
            entries,
            ..Default::default()
        }))
    }
}

fn domain_filter_from_subscribe_view(
    req: &SubscribeRequestView<'_>,
) -> Result<StreamFilter, ConnectError> {
    let mut selectors = Vec::with_capacity(req.selectors.len());
    for mk in req.selectors.iter() {
        // Prefix length is validated when compile_matchers runs the shared
        // stream_filter::validate_filter over the assembled filter.
        selectors.push(Selector {
            prefix: Bytes::copy_from_slice(mk.prefix),
            payload_regex: exoware_sdk::kv_codec::Utf8::from(mk.payload_regex),
        });
    }
    let mut value_filters = Vec::with_capacity(req.value_filters.len());
    for vf in req.value_filters.iter() {
        value_filters.push(match vf.kind {
            Some(ProtoFilterKindView::Exact(bytes)) => Filter::Exact(Bytes::copy_from_slice(bytes)),
            Some(ProtoFilterKindView::Prefix(bytes)) => {
                Filter::Prefix(Bytes::copy_from_slice(bytes))
            }
            Some(ProtoFilterKindView::Regex(pattern)) => Filter::Regex(pattern.to_string()),
            None => {
                return Err(ConnectError::invalid_argument(
                    "each value_filter must set exactly one of exact, prefix, or regex",
                ))
            }
        });
    }
    Ok(StreamFilter {
        selectors,
        value_filters,
    })
}

impl<L> StreamApi for StreamConnect<L>
where
    L: Log,
{
    async fn subscribe(
        &self,
        ctx: Context,
        request: ServiceRequest<'_, exoware_proto::log::stream::v1::SubscribeRequest>,
    ) -> connectrpc::ServiceResult<connectrpc::ServiceStream<SubscribeResponse>> {
        let filter = domain_filter_from_subscribe_view(request.view())?;
        let since = request.since_sequence_number.filter(|since| *since > 0);

        // Snapshot the published frontier to bound replay and subscribe for
        // live wakeups. Bounded lookahead overlaps log reads while retaining
        // client-driven backpressure.
        let matchers = Arc::new(crate::stream::compile_matchers(&filter)?);
        let subscription = self.state.notifier.subscribe();
        let replay_bound = subscription.current_sequence;
        let live_notify = subscription.notify;

        // Optional replay. The starting batch is read and filtered eagerly, so
        // an already-evicted cursor and a first batch that fails to decode both
        // fail the RPC at setup. Later replay holes and decode failures surface
        // on the established stream itself so callers reconnect from a safe
        // point instead of silently continuing.
        let replay = match since {
            Some(s) if s <= replay_bound => {
                let first_batch = self
                    .state
                    .log
                    .get_batch_filtered(s, matchers.as_ref())
                    .await
                    .map_err(ConnectError::internal)?;
                let Some(first_batch) = first_batch else {
                    let oldest = self
                        .state
                        .log
                        .oldest_retained_sequence()
                        .await
                        .map_err(ConnectError::internal)?;
                    return Err(Self::batch_evicted_connect_error(oldest));
                };
                Some(ReplayState {
                    batches: ordered_batch_stream(
                        self.state.log.clone(),
                        stream_util::iter(s..=replay_bound),
                        Some(first_batch),
                        matchers.clone(),
                    ),
                })
            }
            _ => None,
        };
        // Live delivery starts after the replayed range and never below the
        // cursor. A cursor past the frontier waits for that batch, and the
        // batches between the frontier and the cursor are never read.
        let live_start = replay_bound
            .checked_add(1)
            .map(|next| next.max(since.unwrap_or(0)));
        let live = ordered_batch_stream(
            self.state.log.clone(),
            live_sequence_stream(self.state.notifier.clone(), live_notify, live_start),
            None,
            matchers,
        );

        // The opening frame carries no entries and only tells the client where
        // to resume, at the checkpoint plus one. A cursor keeps its own
        // position even when it is ahead of this instance, because announcing
        // the frontier instead would let a reconnecting client skip the
        // batches between its cursor and that frontier. It precedes the bounds
        // so that a subscription cut short by shutdown or by its lifetime still
        // leaves the client a cursor to resume from.
        let checkpoint = SubscribeResponse {
            sequence_number: since.map_or(replay_bound, |since| since - 1),
            ..Default::default()
        };
        let batches = SubscriptionState::new(self.state.clone(), replay, live).into_stream();

        // Without the transport's signal, only the lifetime, a failure, or the
        // client ends the subscription.
        let close = ctx
            .extensions()
            .get::<ShutdownSignal>()
            .cloned()
            .unwrap_or_default()
            .closed();
        let bounded = bound_subscription(batches, self.state.subscription_lifetime, close);
        Ok(connectrpc::Response::stream(Box::pin(
            stream_util::once(async { Ok(checkpoint) }).chain(bounded),
        )))
    }

    async fn get(
        &self,
        _ctx: Context,
        request: ServiceRequest<'_, exoware_proto::log::stream::v1::GetRequest>,
    ) -> connectrpc::ServiceResult<LogBatch> {
        let seq = request.sequence_number;

        // The frontier is read before the batch, so a publication during the lookup cannot turn a
        // miss into an eviction.
        let current = self.state.log.current_sequence();
        match self
            .state
            .log
            .get_batch(seq)
            .await
            .map_err(ConnectError::internal)?
        {
            Some(batch) => connectrpc::Response::ok(batch),
            None => {
                // Distinguish "never existed" (seq > current) vs "evicted".
                if seq > current {
                    Err(self.batch_not_found_error())
                } else {
                    let oldest = self
                        .state
                        .log
                        .oldest_retained_sequence()
                        .await
                        .map_err(ConnectError::internal)?;
                    Err(Self::batch_evicted_connect_error(oldest))
                }
            }
        }
    }
}

pub struct RetentionConnect<R> {
    state: RetentionState<R>,
}

impl<R> Clone for RetentionConnect<R> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
        }
    }
}

impl<R> RetentionConnect<R> {
    pub fn new(state: impl Into<RetentionState<R>>) -> Self {
        Self {
            state: state.into(),
        }
    }
}

impl<R> RetentionApi for RetentionConnect<R>
where
    R: Retention,
{
    async fn set_retention(
        &self,
        _ctx: Context,
        request: ServiceRequest<'_, exoware_proto::log::retention::v1::SetRetentionRequest>,
    ) -> connectrpc::ServiceResult<SetRetentionResponse> {
        let policy = exoware_proto::parse_set_retention_request_view(request.view())
            .map_err(ConnectError::invalid_argument)?;
        let retention = &self.state.retention;
        let oldest_retained_sequence = match policy {
            Some(policy) => retention.set_retention(policy).await,
            None => retention.clear_retention().await,
        }
        .map_err(ConnectError::internal)?;
        connectrpc::Response::ok(SetRetentionResponse {
            oldest_retained_sequence,
            ..Default::default()
        })
    }
}

/// Transport backstops for services carrying Store payloads.
///
/// Element budgets exclude payload buffers and may reserve extra vector capacity.
/// Deployments must bound concurrent requests separately.
pub fn connect_limits() -> Limits {
    Limits::default()
        .with_max_request_body_size(MAX_CONNECTRPC_BODY_BYTES)
        .with_max_message_size(MAX_CONNECTRPC_MESSAGE_BYTES)
        .with_element_memory_limit(MAX_CONNECTRPC_ELEMENT_MEMORY_BYTES)
}

pub type IngestService<I> = crate::ingest::service::PutService<I, connectrpc::Router>;
pub(crate) type QueryService<Q> = ConnectRpcService<QueryServiceServer<QueryConnect<Q>>>;
pub(crate) type PruneService<P> = ConnectRpcService<PruneServiceServer<PruneConnect<P>>>;
pub(crate) type RetentionService<R> =
    ConnectRpcService<RetentionServiceServer<RetentionConnect<R>>>;
pub(crate) type StreamService<L> = ConnectRpcService<StreamServiceServer<StreamConnect<L>>>;
pub(crate) type QueryStack<Q, L> = ConnectRpcService<
    Chain<QueryServiceServer<QueryConnect<Q>>, StreamServiceServer<StreamConnect<L>>>,
>;
pub type ConnectStack<E> = crate::ingest::service::PutService<
    E,
    Chain<
        QueryServiceServer<QueryConnect<E>>,
        Chain<
            PruneServiceServer<PruneConnect<E>>,
            Chain<
                RetentionServiceServer<RetentionConnect<E>>,
                StreamServiceServer<StreamConnect<E>>,
            >,
        >,
    >,
>;

fn query_server<Q>(state: QueryState<Q>) -> QueryServiceServer<QueryConnect<Q>>
where
    Q: Query,
{
    QueryServiceServer::new(QueryConnect::new(state))
}

fn prune_server<P>(state: PruneState<P>) -> PruneServiceServer<PruneConnect<P>>
where
    P: Prune,
{
    PruneServiceServer::new(PruneConnect::new(state))
}

fn retention_server<R>(state: RetentionState<R>) -> RetentionServiceServer<RetentionConnect<R>>
where
    R: Retention,
{
    RetentionServiceServer::new(RetentionConnect::new(state))
}

fn stream_server<L>(state: StreamState<L>) -> StreamServiceServer<StreamConnect<L>>
where
    L: Log,
{
    StreamServiceServer::new(StreamConnect::new(state))
}

pub fn ingest_service<I: Ingest>(state: IngestState<I>) -> IngestService<I> {
    crate::ingest::service::PutService::new(
        state,
        ConnectRpcService::new(connectrpc::Router::new()),
    )
}

pub fn query_service<Q>(state: QueryState<Q>) -> QueryService<Q>
where
    Q: Query,
{
    ConnectRpcService::new(query_server(state))
        .with_limits(connect_limits())
        .with_compression(connect_compression_registry())
}

pub fn prune_service<P>(state: PruneState<P>) -> PruneService<P>
where
    P: Prune,
{
    ConnectRpcService::new(prune_server(state))
        .with_limits(connect_limits())
        .with_compression(connect_compression_registry())
}

pub fn retention_service<R>(state: RetentionState<R>) -> RetentionService<R>
where
    R: Retention,
{
    ConnectRpcService::new(retention_server(state))
        .with_limits(connect_limits())
        .with_compression(connect_compression_registry())
}

pub fn stream_service<L>(state: StreamState<L>) -> StreamService<L>
where
    L: Log,
{
    ConnectRpcService::new(stream_server(state))
        .with_limits(connect_limits())
        .with_compression(connect_compression_registry())
}

pub fn query_stack<Q, L>(
    query_state: QueryState<Q>,
    stream_state: StreamState<L>,
) -> QueryStack<Q, L>
where
    Q: Query,
    L: Log,
{
    ConnectRpcService::new(Chain(
        query_server(query_state),
        stream_server(stream_state),
    ))
    .with_limits(connect_limits())
    .with_compression(connect_compression_registry())
}

pub fn connect_stack<E>(state: AppState<E>) -> ConnectStack<E>
where
    E: StoreEngine,
{
    let ingest = state.clone().into();
    let other = ConnectRpcService::new(Chain(
        query_server(state.clone().into()),
        Chain(
            prune_server(state.clone().into()),
            Chain(
                retention_server(state.clone().into()),
                stream_server(state.into()),
            ),
        ),
    ))
    .with_limits(connect_limits())
    .with_compression(connect_compression_registry());
    crate::ingest::service::PutService::new(ingest, other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Batch, Ingest, IngestError, Log, LogBatch, Prune, Query, QueryExtra, QueryResult,
        Retention, Sequence, StreamNotification, StreamNotifier,
    };
    use buffa::Message;
    use exoware_proto::{
        common::kv::v1::Selector as ProtoSelector,
        log::{
            retention::v1::{
                retention_policy, RetentionKeepLatest, RetentionPolicy as ProtoRetentionPolicy,
                SetRetentionRequest,
            },
            stream::v1::{GetRequest as StreamGetRequest, SubscribeRequest, SubscribeRequestView},
        },
        store::prune::v1::{
            policy_retain, KeysScope, Policy as ProtoPolicy, PolicyRetain, PruneRequest,
            PruneRequestView, RetainKeepLatest,
        },
    };
    use exoware_sdk::{
        decode_connect_error,
        keys::Prefix,
        kv_codec::KvReducedValue,
        limits::{
            put_entry_encoded_len, PutTooLarge, MAX_PUT_ENTRIES, MAX_RESPONSE_ELEMENT_MEMORY_BYTES,
            MAX_RESPONSE_MESSAGE_BYTES, MAX_VALUE_LEN,
        },
        prune_policy::{PrunePolicyDocument, PRUNE_POLICY_DOCUMENT_VERSION},
        retention::RetentionPolicy,
        to_domain_reduce_response,
        transport::ServiceTransport,
        StoreClient, StoreWriteBatch,
    };
    use futures::StreamExt;
    use std::{
        collections::{BTreeMap, HashMap},
        num::NonZeroU64,
        sync::{
            atomic::{AtomicU64, AtomicUsize},
            Mutex,
        },
        time::Duration,
    };

    const TEST_PREFIX: u8 = 1;

    #[derive(Clone)]
    struct PublishDuringReplay {
        hub: Arc<StreamHub>,
        sequence_offset: u64,
        kvs: Vec<(Bytes, Bytes)>,
    }

    #[derive(Default)]
    struct FakeEngineState {
        current_sequence: u64,
        query_sequence: Option<u64>,
        query_calls: [usize; 4],
        batches: BTreeMap<u64, Option<Vec<(Bytes, Bytes)>>>,
        oldest_retained: Option<u64>,
        publish_on_get_batch: Option<PublishDuringReplay>,
        range_rows: Vec<(Bytes, Bytes)>,
        range_eof_extra: QueryExtra,
        range_next_count: usize,
        range_batch_limit: Option<usize>,
        /// Makes `range_many` open one cursor fewer than asked.
        range_many_drops_a_scan: bool,
        get_many_value: Option<Bytes>,
        last_get_many_keys: Vec<Bytes>,
        get_many_reverse: bool,
        get_many_next_count: usize,
        query_extra: QueryExtra,
        prune_policy_counts: Vec<usize>,
        put_error: Option<IngestError>,
        retention_calls: Vec<Option<RetentionPolicy>>,
        retention_floor: Option<u64>,
    }

    #[derive(Default)]
    struct FakeEngine {
        state: Arc<Mutex<FakeEngineState>>,
    }

    struct TrackingLookupCursor {
        inner: crate::VecLookupCursor,
        state: Arc<Mutex<FakeEngineState>>,
    }

    impl BatchCursor for TrackingLookupCursor {
        type Item = Lookup;
        async fn next_batch(self, request: BatchRequest) -> Result<Batch<Self>, String> {
            self.state.lock().expect("lock").get_many_next_count += 1;
            let Batch { items, extra, next } = self.inner.next_batch(request).await?;
            Ok(Batch {
                items,
                extra,
                next: next.map(|inner| Self {
                    inner,
                    state: self.state,
                }),
            })
        }
    }

    struct IteratorRangeCursor {
        iter: Box<dyn Iterator<Item = Result<(Bytes, Bytes), String>> + Send + 'static>,
        eof_extra: Option<QueryExtra>,
        remaining_batches: Option<usize>,
    }

    impl BatchCursor for IteratorRangeCursor {
        type Item = RangeRow;
        async fn next_batch(mut self, request: BatchRequest) -> Result<Batch<Self>, String> {
            let max_items = request.max_items;
            if let Some(remaining) = &mut self.remaining_batches {
                if *remaining == 0 {
                    futures::future::pending::<()>().await;
                }
                *remaining -= 1;
            }
            let mut rows = Vec::new();
            for row in self.iter.by_ref().take(max_items.get()) {
                rows.push(row?);
            }
            let extra = if rows.is_empty() {
                self.eof_extra.take().unwrap_or_default()
            } else {
                QueryExtra::default()
            };
            Ok(Batch {
                next: (!rows.is_empty()).then_some(self),
                items: rows,
                extra,
            })
        }
    }

    fn range_scan_from_iter<I>(iter: I) -> IteratorRangeCursor
    where
        I: Iterator<Item = Result<(Bytes, Bytes), String>> + Send + 'static,
    {
        range_scan_from_iter_with_eof_extra(iter, QueryExtra::default())
    }

    fn range_scan_from_iter_with_eof_extra<I>(iter: I, eof_extra: QueryExtra) -> IteratorRangeCursor
    where
        I: Iterator<Item = Result<(Bytes, Bytes), String>> + Send + 'static,
    {
        IteratorRangeCursor {
            iter: Box::new(iter),
            eof_extra: Some(eof_extra),
            remaining_batches: None,
        }
    }

    impl FakeEngine {
        fn set_current_sequence(&self, sequence_number: u64) {
            self.state.lock().expect("lock").current_sequence = sequence_number;
        }

        fn set_query_sequence(&self, sequence_number: u64) {
            self.state.lock().expect("lock").query_sequence = Some(sequence_number);
        }

        fn set_put_error(&self, err: IngestError) {
            self.state.lock().expect("lock").put_error = Some(err);
        }

        fn set_batch(&self, sequence_number: u64, kvs: Option<Vec<(Bytes, Bytes)>>) {
            self.state
                .lock()
                .expect("lock")
                .batches
                .insert(sequence_number, kvs);
        }

        fn set_oldest_retained(&self, oldest_retained: Option<u64>) {
            self.state.lock().expect("lock").oldest_retained = oldest_retained;
        }

        fn publish_live(
            &self,
            hub: Arc<StreamHub>,
            sequence_number: u64,
            kvs: Vec<(Bytes, Bytes)>,
        ) {
            let mut state = self.state.lock().expect("lock");
            state.current_sequence = state.current_sequence.max(sequence_number);
            state.batches.insert(sequence_number, Some(kvs));
            drop(state);
            hub.publish(sequence_number);
        }

        fn publish_on_every_get_batch(
            &self,
            hub: Arc<StreamHub>,
            sequence_offset: u64,
            kvs: Vec<(Bytes, Bytes)>,
        ) {
            self.state.lock().expect("lock").publish_on_get_batch = Some(PublishDuringReplay {
                hub,
                sequence_offset,
                kvs,
            });
        }

        fn set_range_rows(&self, rows: Vec<(Bytes, Bytes)>) {
            self.state.lock().expect("lock").range_rows = rows;
        }

        fn set_range_eof_extra(&self, extra: QueryExtra) {
            self.state.lock().expect("lock").range_eof_extra = extra;
        }

        fn range_next_count(&self) -> usize {
            self.state.lock().expect("lock").range_next_count
        }

        fn set_get_many_value(&self, value: Bytes) {
            self.state.lock().expect("lock").get_many_value = Some(value);
        }

        fn last_get_many_keys(&self) -> Vec<Bytes> {
            self.state.lock().expect("lock").last_get_many_keys.clone()
        }

        fn set_get_many_reverse(&self, reverse: bool) {
            self.state.lock().expect("lock").get_many_reverse = reverse;
        }

        fn get_many_next_count(&self) -> usize {
            self.state.lock().expect("lock").get_many_next_count
        }

        fn set_query_extra(&self, extra: QueryExtra) {
            self.state.lock().expect("lock").query_extra = extra;
        }

        fn set_retention_floor(&self, floor: Option<u64>) {
            self.state.lock().expect("lock").retention_floor = floor;
        }

        fn retention_calls(&self) -> Vec<Option<RetentionPolicy>> {
            self.state.lock().expect("lock").retention_calls.clone()
        }

        /// Record a retention call (`None` for a clear) and return the configured floor.
        fn record_retention_call(
            &self,
            policy: Option<RetentionPolicy>,
        ) -> Result<Option<u64>, String> {
            self.state
                .lock()
                .map(|mut state| {
                    state.retention_calls.push(policy);
                    state.retention_floor
                })
                .map_err(|e| e.to_string())
        }
    }

    impl Sequence for FakeEngine {
        fn current_sequence(&self) -> u64 {
            self.state.lock().expect("lock").current_sequence
        }
    }

    impl Ingest for FakeEngine {
        async fn put(&self, input: &mut crate::PutInput) -> Result<u64, crate::PutError> {
            let mut kvs = Vec::new();
            while let Some(chunk) = input
                .next_batch(crate::ingest::DecodeBuffers::default())
                .await?
            {
                kvs.extend(chunk.entries().map(|(key, value)| {
                    (Bytes::copy_from_slice(key), Bytes::copy_from_slice(value))
                }));
            }
            input.finish().await?;
            let mut state = self.state.lock().map_err(|e| IngestError::Internal {
                message: e.to_string(),
            })?;
            if let Some(err) = state.put_error.take() {
                return Err(err.into());
            }
            state.current_sequence += 1;
            let seq = state.current_sequence;
            state.batches.insert(seq, Some(kvs));
            if let Some(notifier) = input.notifier() {
                notifier.advance(seq);
            }
            Ok(seq)
        }
    }

    impl Query for FakeEngine {
        type RangeCursor = IteratorRangeCursor;
        type LookupCursor = TrackingLookupCursor;

        async fn get(&self, _key: Bytes) -> Result<QueryResult<Option<Bytes>>, String> {
            let mut state = self.state.lock().map_err(|e| e.to_string())?;
            state.query_calls[0] += 1;
            let sequence_number = state.query_sequence.unwrap_or(state.current_sequence);
            Ok(QueryResult {
                value: None,
                sequence_number,
                extra: state.query_extra.clone(),
            })
        }

        async fn get_many(
            &self,
            mut keys: Vec<Bytes>,
        ) -> Result<AtSequence<Self::LookupCursor>, String> {
            let mut state = self.state.lock().map_err(|e| e.to_string())?;
            state.query_calls[1] += 1;
            state.last_get_many_keys = keys.clone();
            if state.get_many_reverse {
                keys.reverse();
            }
            let sequence_number = state.query_sequence.unwrap_or(state.current_sequence);
            let entries = keys
                .into_iter()
                .map(|key| (key, state.get_many_value.clone()))
                .collect();
            let extra = state.query_extra.clone();
            drop(state);
            Ok(AtSequence {
                value: TrackingLookupCursor {
                    inner: crate::VecLookupCursor::new(entries, extra),
                    state: Arc::clone(&self.state),
                },
                sequence_number,
            })
        }

        async fn range(&self, _spec: RangeSpec) -> Result<AtSequence<Self::RangeCursor>, String> {
            let result = self
                .state
                .lock()
                .map(|mut state| {
                    state.query_calls[2] += 1;
                    (
                        state.range_rows.clone(),
                        state.range_eof_extra.clone(),
                        state.range_batch_limit,
                        state.query_sequence.unwrap_or(state.current_sequence),
                    )
                })
                .map_err(|e| e.to_string());
            let state = self.state.clone();
            let cursor = result.map(|(rows, eof_extra, remaining_batches, sequence_number)| {
                let mut cursor = range_scan_from_iter_with_eof_extra(
                    rows.into_iter().map(move |row| {
                        state.lock().expect("lock").range_next_count += 1;
                        Ok(row)
                    }),
                    eof_extra,
                );
                cursor.remaining_batches = remaining_batches;
                AtSequence {
                    value: cursor,
                    sequence_number,
                }
            });
            cursor
        }

        async fn range_many(
            &self,
            ranges: Vec<RangeSpec>,
        ) -> Result<AtSequence<Vec<Self::RangeCursor>>, String> {
            let mut state = self.state.lock().map_err(|e| e.to_string())?;
            state.query_calls[3] += 1;
            let mut scans = ranges
                .into_iter()
                .map(|range| {
                    let mut rows = state
                        .range_rows
                        .iter()
                        .filter(|(key, _)| {
                            *key >= range.start && (range.end.is_empty() || *key <= range.end)
                        })
                        .cloned()
                        .collect::<Vec<_>>();
                    if range.mode == RangeMode::Reverse {
                        rows.reverse();
                    }
                    rows.truncate(range.limit);
                    range_scan_from_iter(rows.into_iter().map(Ok))
                })
                .collect::<Vec<_>>();
            if state.range_many_drops_a_scan {
                scans.pop();
            }
            Ok(AtSequence {
                value: scans,
                sequence_number: state.query_sequence.unwrap_or(state.current_sequence),
            })
        }
    }

    impl Prune for FakeEngine {
        async fn apply_prune_policies(&self, document: PrunePolicyDocument) -> Result<(), String> {
            self.state
                .lock()
                .map(|mut state| {
                    state.prune_policy_counts.push(document.policies.len());
                })
                .map_err(|e| e.to_string())
        }
    }

    impl Log for FakeEngine {
        async fn get_batch(&self, sequence_number: u64) -> Result<Option<LogBatch>, String> {
            let result: Result<_, String> = (|| {
                let mut state = self.state.lock().map_err(|e| e.to_string())?;
                let publish = state.publish_on_get_batch.clone();
                if let Some(publish) = publish.as_ref() {
                    let live_sequence = publish.sequence_offset + sequence_number;
                    state.current_sequence = state.current_sequence.max(live_sequence);
                    state
                        .batches
                        .entry(live_sequence)
                        .or_insert_with(|| Some(publish.kvs.clone()));
                }
                Ok((
                    publish,
                    state.batches.get(&sequence_number).cloned().unwrap_or(None),
                ))
            })();
            let (publish, batch) = result?;
            if let Some(publish) = publish {
                publish
                    .hub
                    .publish(publish.sequence_offset + sequence_number);
            }
            Ok(batch.map(|kvs| LogBatch::from_kvs(sequence_number, kvs)))
        }

        async fn oldest_retained_sequence(&self) -> Result<Option<u64>, String> {
            self.state
                .lock()
                .map(|state| state.oldest_retained)
                .map_err(|e| e.to_string())
        }
    }

    impl Retention for FakeEngine {
        async fn set_retention(&self, policy: RetentionPolicy) -> Result<Option<u64>, String> {
            self.record_retention_call(Some(policy))
        }

        async fn clear_retention(&self) -> Result<Option<u64>, String> {
            self.record_retention_call(None)
        }
    }

    #[derive(Default)]
    struct BatchGate {
        released: AtomicBool,
        waits: AtomicUsize,
        notify: Notify,
    }

    impl BatchGate {
        async fn wait(&self) {
            loop {
                if self.released.load(Ordering::Acquire) {
                    return;
                }
                let notified = self.notify.notified();
                self.waits.fetch_add(1, Ordering::Release);
                if self.released.load(Ordering::Acquire) {
                    return;
                }
                notified.await;
            }
        }

        fn release(&self) {
            self.released.store(true, Ordering::Release);
            self.notify.notify_waiters();
        }

        fn wake(&self) {
            self.notify.notify_waiters();
        }

        fn wait_count(&self) -> usize {
            self.waits.load(Ordering::Acquire)
        }
    }

    #[derive(Default)]
    struct GatedLogState {
        batches: BTreeMap<u64, Vec<(Bytes, Bytes)>>,
        errors: HashMap<u64, String>,
        gates: HashMap<u64, Arc<BatchGate>>,
        started_sequences: Vec<u64>,
        get_counts: HashMap<u64, usize>,
        in_flight: usize,
        max_in_flight: usize,
    }

    #[derive(Default)]
    struct GatedLog {
        current_sequence: AtomicU64,
        state: Arc<Mutex<GatedLogState>>,
        started: Arc<Notify>,
    }

    impl GatedLog {
        fn set_batch(&self, sequence_number: u64, kvs: Vec<(Bytes, Bytes)>) {
            self.current_sequence
                .fetch_max(sequence_number, Ordering::Release);
            self.state
                .lock()
                .expect("lock")
                .batches
                .insert(sequence_number, kvs);
        }

        fn gate(&self, sequence_number: u64) {
            self.state
                .lock()
                .expect("lock")
                .gates
                .insert(sequence_number, Arc::new(BatchGate::default()));
        }

        fn set_error(&self, sequence_number: u64, error: impl Into<String>) {
            self.state
                .lock()
                .expect("lock")
                .errors
                .insert(sequence_number, error.into());
        }

        fn release(&self, sequence_number: u64) {
            self.state
                .lock()
                .expect("lock")
                .gates
                .get(&sequence_number)
                .expect("gate")
                .release();
        }

        fn wake(&self, sequence_number: u64) {
            self.state
                .lock()
                .expect("lock")
                .gates
                .get(&sequence_number)
                .expect("gate")
                .wake();
        }

        fn gate_wait_count(&self, sequence_number: u64) -> usize {
            self.state
                .lock()
                .expect("lock")
                .gates
                .get(&sequence_number)
                .expect("gate")
                .wait_count()
        }

        fn started_sequences(&self) -> Vec<u64> {
            self.state.lock().expect("lock").started_sequences.clone()
        }

        fn get_count(&self, sequence_number: u64) -> usize {
            self.state
                .lock()
                .expect("lock")
                .get_counts
                .get(&sequence_number)
                .copied()
                .unwrap_or_default()
        }

        fn in_flight(&self) -> usize {
            self.state.lock().expect("lock").in_flight
        }

        fn max_in_flight(&self) -> usize {
            self.state.lock().expect("lock").max_in_flight
        }

        async fn wait_for_started(&self, count: usize) {
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if self.started_sequences().len() >= count {
                        return;
                    }
                    let notified = self.started.notified();
                    if self.started_sequences().len() >= count {
                        return;
                    }
                    notified.await;
                }
            })
            .await
            .expect("batch reads should start");
        }

        async fn wait_for_gate_waits(&self, sequence_number: u64, count: usize) {
            tokio::time::timeout(Duration::from_secs(1), async {
                while self.gate_wait_count(sequence_number) < count {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("batch gate should be polled");
        }
    }

    struct InFlightGuard {
        state: Arc<Mutex<GatedLogState>>,
    }

    impl Drop for InFlightGuard {
        fn drop(&mut self) {
            self.state.lock().expect("lock").in_flight -= 1;
        }
    }

    impl Sequence for GatedLog {
        fn current_sequence(&self) -> u64 {
            self.current_sequence.load(Ordering::Acquire)
        }
    }

    impl Log for GatedLog {
        async fn get_batch(&self, sequence_number: u64) -> Result<Option<LogBatch>, String> {
            let (gate, batch, error) = {
                let mut state = self.state.lock().map_err(|err| err.to_string())?;
                state.started_sequences.push(sequence_number);
                *state.get_counts.entry(sequence_number).or_default() += 1;
                state.in_flight += 1;
                state.max_in_flight = state.max_in_flight.max(state.in_flight);
                (
                    state.gates.get(&sequence_number).cloned(),
                    state.batches.get(&sequence_number).cloned(),
                    state.errors.get(&sequence_number).cloned(),
                )
            };
            self.started.notify_waiters();
            let _guard = InFlightGuard {
                state: self.state.clone(),
            };
            if let Some(gate) = gate {
                gate.wait().await;
            }
            if let Some(error) = error {
                return Err(error);
            }
            Ok(batch.map(|kvs| LogBatch::from_kvs(sequence_number, kvs)))
        }

        async fn oldest_retained_sequence(&self) -> Result<Option<u64>, String> {
            Ok(self
                .state
                .lock()
                .map_err(|err| err.to_string())?
                .batches
                .first_key_value()
                .map(|(sequence_number, _)| *sequence_number))
        }
    }

    impl Retention for GatedLog {
        async fn set_retention(&self, _policy: RetentionPolicy) -> Result<Option<u64>, String> {
            self.oldest_retained_sequence().await
        }

        async fn clear_retention(&self) -> Result<Option<u64>, String> {
            self.oldest_retained_sequence().await
        }
    }

    struct DispatchLog {
        current_sequence: u64,
        get_batch_calls: AtomicUsize,
        get_batch_filtered_calls: AtomicUsize,
    }

    impl DispatchLog {
        fn new(current_sequence: u64) -> Self {
            Self {
                current_sequence,
                get_batch_calls: AtomicUsize::new(0),
                get_batch_filtered_calls: AtomicUsize::new(0),
            }
        }
    }

    impl Sequence for DispatchLog {
        fn current_sequence(&self) -> u64 {
            self.current_sequence
        }
    }

    impl Log for DispatchLog {
        async fn get_batch(&self, sequence_number: u64) -> Result<Option<LogBatch>, String> {
            self.get_batch_calls.fetch_add(1, Ordering::Relaxed);
            Ok(Some(LogBatch::from_kvs(
                sequence_number,
                vec![matching_kv(b"unfiltered", b"whole")],
            )))
        }

        async fn get_batch_filtered(
            &self,
            sequence_number: u64,
            _matchers: &crate::stream::CompiledMatchers,
        ) -> Result<Option<FilteredBatch>, String> {
            self.get_batch_filtered_calls
                .fetch_add(1, Ordering::Relaxed);
            let entries = if sequence_number == 1 {
                Vec::new()
            } else {
                let (key, value) = matching_kv(b"filtered", b"selected");
                vec![Entry {
                    key,
                    value,
                    ..Default::default()
                }]
            };
            Ok(Some(FilteredBatch::from_entries(entries)))
        }

        async fn oldest_retained_sequence(&self) -> Result<Option<u64>, String> {
            Ok(Some(1))
        }
    }

    impl Retention for DispatchLog {
        async fn set_retention(&self, _policy: RetentionPolicy) -> Result<Option<u64>, String> {
            Ok(Some(1))
        }

        async fn clear_retention(&self) -> Result<Option<u64>, String> {
            Ok(Some(1))
        }
    }

    struct MalformedLog {
        current_sequence: u64,
        malformed: u64,
    }

    impl Sequence for MalformedLog {
        fn current_sequence(&self) -> u64 {
            self.current_sequence
        }
    }

    impl Log for MalformedLog {
        async fn get_batch(&self, sequence_number: u64) -> Result<Option<LogBatch>, String> {
            if sequence_number > self.current_sequence {
                return Ok(None);
            }
            if sequence_number == self.malformed {
                return Ok(Some(LogBatch::from_response_bytes(
                    sequence_number,
                    Bytes::from_static(&[0xff, 0xff, 0xff, 0xff]),
                )));
            }
            Ok(Some(LogBatch::from_kvs(
                sequence_number,
                vec![matching_kv(b"ok", &[sequence_number as u8])],
            )))
        }

        async fn oldest_retained_sequence(&self) -> Result<Option<u64>, String> {
            Ok(Some(1))
        }
    }

    struct QueryOnlyEngine {
        sequence_number: u64,
        value: Option<Bytes>,
    }

    impl Sequence for QueryOnlyEngine {
        fn current_sequence(&self) -> u64 {
            self.sequence_number
        }
    }

    impl Query for QueryOnlyEngine {
        type RangeCursor = IteratorRangeCursor;
        type LookupCursor = crate::VecLookupCursor;

        async fn get(&self, _key: Bytes) -> Result<QueryResult<Option<Bytes>>, String> {
            Ok(QueryResult {
                value: self.value.clone(),
                sequence_number: self.sequence_number,
                extra: QueryExtra::default(),
            })
        }

        async fn range_many(
            &self,
            ranges: Vec<RangeSpec>,
        ) -> Result<AtSequence<Vec<Self::RangeCursor>>, String> {
            Ok(AtSequence {
                value: ranges
                    .iter()
                    .map(|_| range_scan_from_iter(std::iter::empty()))
                    .collect(),
                sequence_number: self.sequence_number,
            })
        }

        async fn get_many(
            &self,
            keys: Vec<Bytes>,
        ) -> Result<AtSequence<Self::LookupCursor>, String> {
            let entries = keys.into_iter().map(|key| (key, None)).collect();
            Ok(AtSequence {
                value: crate::VecLookupCursor::new(entries, QueryExtra::default()),
                sequence_number: self.sequence_number,
            })
        }
    }

    #[derive(Default)]
    struct PruneOnlyEngine {
        documents: Mutex<Vec<(u32, usize)>>,
    }

    impl PruneOnlyEngine {
        fn applied_count(&self) -> usize {
            self.documents.lock().expect("lock").len()
        }

        fn last_document(&self) -> Option<(u32, usize)> {
            self.documents.lock().expect("lock").last().copied()
        }
    }

    impl Prune for PruneOnlyEngine {
        async fn apply_prune_policies(&self, document: PrunePolicyDocument) -> Result<(), String> {
            self.documents
                .lock()
                .map(|mut documents| {
                    documents.push((document.version, document.policies.len()));
                })
                .map_err(|e| e.to_string())
        }
    }

    impl Retention for PruneOnlyEngine {
        async fn set_retention(&self, _policy: RetentionPolicy) -> Result<Option<u64>, String> {
            Ok(None)
        }

        async fn clear_retention(&self) -> Result<Option<u64>, String> {
            Ok(None)
        }
    }

    struct ManualNotifier {
        current_sequence: AtomicU64,
        notify: Arc<Notify>,
    }

    impl ManualNotifier {
        fn new(current_sequence: u64) -> Self {
            Self {
                current_sequence: AtomicU64::new(current_sequence),
                notify: Arc::new(Notify::new()),
            }
        }
    }

    impl StreamNotifier for ManualNotifier {
        fn subscribe(&self) -> StreamNotification {
            StreamNotification {
                current_sequence: self.current_sequence.load(Ordering::Acquire),
                notify: self.notify.clone(),
            }
        }

        fn current_sequence(&self) -> u64 {
            self.current_sequence.load(Ordering::Acquire)
        }

        fn advance(&self, seq: u64) {
            self.current_sequence.fetch_max(seq, Ordering::SeqCst);
            self.notify.notify_waiters();
        }
    }

    fn matching_kv(payload: &[u8], value: &[u8]) -> (Bytes, Bytes) {
        let key = Prefix::from_byte(TEST_PREFIX)
            .encode(payload)
            .expect("encode key");
        (key, Bytes::copy_from_slice(value))
    }

    fn nonmatching_kv(payload: &[u8], value: &[u8]) -> (Bytes, Bytes) {
        let key = Prefix::from_byte(TEST_PREFIX + 1)
            .encode(payload)
            .expect("encode key");
        (key, Bytes::copy_from_slice(value))
    }

    fn numeric_query_extra(name: &str, value: f64) -> QueryExtra {
        HashMap::from([(
            name.to_string(),
            buffa_types::google::protobuf::Value::from(value),
        )])
    }

    fn subscribe_request_bytes(since_sequence_number: Option<u64>) -> Vec<u8> {
        SubscribeRequest {
            selectors: vec![ProtoSelector {
                prefix: Bytes::from(vec![TEST_PREFIX]),
                payload_regex: "(?s).*".to_string(),
                ..Default::default()
            }],
            since_sequence_number,
            ..Default::default()
        }
        .encode_to_vec()
    }

    async fn dispatch_put<I: Ingest>(
        state: &IngestState<I>,
        wire: Bytes,
    ) -> Result<Bytes, ConnectError> {
        use connectrpc::client::{full_body, ClientTransport};
        use http_body_util::BodyExt;

        let transport = ServiceTransport::new(ingest_service(state.clone()));
        let request = http::Request::post("http://store.test/log.ingest.v1.Service/Put")
            .header(http::header::CONTENT_TYPE, "application/proto")
            .header("connect-protocol-version", "1")
            .body(full_body(wire))
            .unwrap();
        let response = transport.send(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        if status.is_success() {
            Ok(body)
        } else {
            Err(serde_json::from_slice(&body).unwrap())
        }
    }

    fn put_request(value_len: usize) -> Bytes {
        exoware_proto::ingest::PutRequest {
            kvs: vec![exoware_proto::common::Entry {
                key: Bytes::from_static(b"k"),
                value: Bytes::from(vec![1u8; value_len]),
                ..Default::default()
            }],
            ..Default::default()
        }
        .encode_to_vec()
        .into()
    }

    fn keys_scope() -> KeysScope {
        KeysScope {
            selector: Some(ProtoSelector {
                prefix: Bytes::from(vec![TEST_PREFIX]),
                payload_regex: "(?s).*".to_string(),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        }
    }

    fn keys_drop_all_policy() -> ProtoPolicy {
        ProtoPolicy {
            keys: Some(keys_scope()).into(),
            retain: Some(PolicyRetain {
                kind: Some(policy_retain::Kind::DropAll(Box::default())),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        }
    }

    fn keys_keep_latest_policy(count: u64) -> ProtoPolicy {
        ProtoPolicy {
            keys: Some(keys_scope()).into(),
            retain: Some(PolicyRetain {
                kind: Some(policy_retain::Kind::KeepLatest(Box::new(
                    RetainKeepLatest {
                        count,
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        }
    }

    fn prune_request(
        policies: Vec<ProtoPolicy>,
    ) -> buffa::view::OwnedView<PruneRequestView<'static>> {
        let bytes = PruneRequest {
            policies,
            ..Default::default()
        }
        .encode_to_vec();
        buffa::view::OwnedView::<PruneRequestView<'static>>::decode(bytes.into())
            .expect("decode prune request")
    }

    async fn subscribe_stream_with_checkpoint<L>(
        connect: &StreamConnect<L>,
        since_sequence_number: Option<u64>,
    ) -> Result<
        Pin<Box<dyn Stream<Item = Result<SubscribeResponse, ConnectError>> + Send>>,
        ConnectError,
    >
    where
        L: Log,
    {
        let bytes = subscribe_request_bytes(since_sequence_number);
        let request = buffa::view::OwnedView::<SubscribeRequestView<'static>>::decode(bytes.into())
            .expect("decode subscribe request");
        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        Ok(StreamApi::subscribe(connect, Context::default(), request)
            .await?
            .body)
    }

    async fn subscribe_stream<B>(
        connect: &StreamConnect<B>,
        since_sequence_number: Option<u64>,
    ) -> Result<
        Pin<Box<dyn Stream<Item = Result<SubscribeResponse, ConnectError>> + Send>>,
        ConnectError,
    >
    where
        B: Log,
    {
        let mut stream = subscribe_stream_with_checkpoint(connect, since_sequence_number).await?;
        let checkpoint = stream
            .next()
            .await
            .expect("opening frame")
            .expect("opening frame ok");
        assert!(checkpoint.entries.is_empty());
        Ok(stream)
    }

    async fn checkpoint_of<B>(connect: &StreamConnect<B>, since: Option<u64>) -> u64
    where
        B: Log,
    {
        let mut stream = subscribe_stream_with_checkpoint(connect, since)
            .await
            .expect("subscribe");
        let frame = stream
            .next()
            .await
            .expect("opening frame")
            .expect("opening frame ok");
        assert!(frame.entries.is_empty());
        frame.sequence_number
    }

    async fn next_subscribe_frame(
        frames: &mut tokio::sync::mpsc::UnboundedReceiver<Result<SubscribeResponse, ConnectError>>,
    ) -> SubscribeResponse {
        tokio::time::timeout(Duration::from_secs(1), frames.recv())
            .await
            .expect("stream should yield")
            .expect("frame should exist")
            .expect("frame should be ok")
    }

    async fn set_retention<R>(
        connect: &RetentionConnect<R>,
        policy: Option<RetentionPolicy>,
    ) -> Result<SetRetentionResponse, ConnectError>
    where
        R: Retention,
    {
        set_retention_proto(
            connect,
            policy
                .as_ref()
                .map(exoware_proto::to_proto_retention_policy),
        )
        .await
    }

    async fn set_retention_proto<R>(
        connect: &RetentionConnect<R>,
        policy: Option<ProtoRetentionPolicy>,
    ) -> Result<SetRetentionResponse, ConnectError>
    where
        R: Retention,
    {
        let bytes = SetRetentionRequest {
            policy: policy.into(),
            ..Default::default()
        }
        .encode_to_vec();
        let request =
            buffa::view::OwnedView::<SetRetentionRequestView<'static>>::decode(bytes.into())
                .expect("decode set_retention request");
        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        Ok(
            RetentionApi::set_retention(connect, Context::default(), request)
                .await?
                .body,
        )
    }

    #[tokio::test]
    async fn prune_connect_accepts_prune_only_engine() {
        let prune = Arc::new(PruneOnlyEngine::default());
        let connect = PruneConnect::new(PruneState::new(prune.clone()));
        let request = prune_request(vec![keys_drop_all_policy()]);

        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        PruneApi::prune(&connect, Context::default(), request)
            .await
            .expect("prune");

        assert_eq!(prune.applied_count(), 1);
        assert_eq!(
            prune.last_document(),
            Some((PRUNE_POLICY_DOCUMENT_VERSION, 1))
        );
    }

    #[tokio::test]
    async fn prune_rejects_unparseable_policy_before_engine_prune() {
        let prune = Arc::new(PruneOnlyEngine::default());
        let connect = PruneConnect::new(PruneState::new(prune.clone()));
        // A Keys scope without its required selector fails to parse into a
        // domain policy, so the handler rejects it before reaching the engine.
        let invalid_policy = ProtoPolicy {
            keys: Some(KeysScope::default()).into(),
            ..Default::default()
        };
        let request = prune_request(vec![invalid_policy]);

        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let err = PruneApi::prune(&connect, Context::default(), request)
            .await
            .expect_err("invalid prune");

        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
        assert_eq!(prune.applied_count(), 0);
    }

    #[tokio::test]
    async fn prune_rejects_invalid_policy_before_engine_prune() {
        let prune = Arc::new(PruneOnlyEngine::default());
        let connect = PruneConnect::new(PruneState::new(prune.clone()));
        let request = prune_request(vec![keys_keep_latest_policy(1)]);

        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let err = PruneApi::prune(&connect, Context::default(), request)
            .await
            .expect_err("invalid prune");

        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
        assert_eq!(
            err.message.as_deref(),
            Some("keep_latest requires order_by to be configured")
        );
        assert_eq!(prune.applied_count(), 0);
    }

    #[tokio::test]
    async fn set_retention_applies_policy_and_returns_floor() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(5);
        engine.set_retention_floor(Some(4));
        let connect = RetentionConnect::new(RetentionState::new(engine.clone()));

        let policy = RetentionPolicy::KeepLatest {
            count: NonZeroU64::new(2).unwrap(),
        };
        let response = set_retention(&connect, Some(policy.clone()))
            .await
            .expect("set_retention");

        // The floor is whatever the backend reports after one enforcement.
        assert_eq!(response.oldest_retained_sequence, Some(4));
        assert_eq!(engine.retention_calls(), vec![Some(policy)]);
    }

    #[tokio::test]
    async fn set_retention_rejects_zero_keep_latest_before_engine() {
        let engine = Arc::new(FakeEngine::default());
        let connect = RetentionConnect::new(RetentionState::new(engine.clone()));

        let policy = ProtoRetentionPolicy {
            kind: Some(retention_policy::Kind::KeepLatest(Box::new(
                RetentionKeepLatest {
                    count: 0,
                    ..Default::default()
                },
            ))),
            ..Default::default()
        };
        let err = set_retention_proto(&connect, Some(policy))
            .await
            .expect_err("count 0 rejected");

        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
        // Parsing is authoritative, so the backend is never touched.
        assert!(engine.retention_calls().is_empty());
    }

    #[tokio::test]
    async fn set_retention_absent_policy_clears_rule() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_retention_floor(None);
        let connect = RetentionConnect::new(RetentionState::new(engine.clone()));

        let response = set_retention(&connect, None)
            .await
            .expect("clear retention");

        // Clearing keeps enforcement off; no floor exists so none is returned.
        assert_eq!(response.oldest_retained_sequence, None);
        assert_eq!(engine.retention_calls(), vec![None]);
    }

    #[tokio::test]
    async fn query_connect_accepts_query_only_engine() {
        let query = Arc::new(QueryOnlyEngine {
            sequence_number: 9,
            value: Some(Bytes::from_static(b"value")),
        });
        let connect = QueryConnect::new(QueryState::new(query));
        let bytes = exoware_proto::query::GetRequest {
            key: Bytes::from_static(b"k"),
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::GetRequestView<'static>,
        >::decode(bytes.into())
        .expect("decode get request");

        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let response = QueryApi::get(&connect, Context::default(), request)
            .await
            .expect("get")
            .body;
        let detail = response.detail.as_option().expect("query detail");

        assert_eq!(response.value.as_deref(), Some(b"value".as_slice()));
        assert_eq!(detail.sequence_number, 9);
    }

    #[tokio::test]
    async fn get_includes_engine_query_extra() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(5);
        engine.set_query_extra(HashMap::from([(
            "scanned_bytes".to_string(),
            buffa_types::google::protobuf::Value::from(123.0),
        )]));
        let connect = QueryConnect::new(AppState::new(engine));
        let bytes = exoware_proto::query::GetRequest {
            key: Bytes::from_static(b"k"),
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::GetRequestView<'static>,
        >::decode(bytes.into())
        .expect("decode get request");

        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let response = QueryApi::get(&connect, Context::default(), request)
            .await
            .expect("get")
            .body;
        let detail = response.detail.as_option().expect("query detail");

        assert_eq!(detail.sequence_number, 5);
        assert_eq!(
            detail
                .extra
                .get("scanned_bytes")
                .and_then(|v| v.as_number()),
            Some(123.0)
        );
    }

    /// An encoded RangeMany request for one unbounded range.
    fn range_many_request_bytes(limit: Option<u32>, min_sequence_number: Option<u64>) -> Vec<u8> {
        exoware_proto::query::RangeManyRequest {
            ranges: vec![exoware_proto::query::RangeManyRange {
                limit,
                ..Default::default()
            }],
            min_sequence_number,
            batch_size: 1,
            ..Default::default()
        }
        .encode_to_vec()
    }

    /// Calls the RangeMany handler with an encoded request and collects its frames.
    async fn send_range_many<Q: Query>(
        connect: &QueryConnect<Q>,
        bytes: Vec<u8>,
    ) -> Result<Vec<Result<RangeManyFrame, ConnectError>>, ConnectError> {
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::RangeManyRequestView<'static>,
        >::decode(bytes.into())
        .expect("decode range_many request");
        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let frames = QueryApi::range_many(connect, Context::default(), request)
            .await?
            .body;
        Ok(frames.collect().await)
    }

    /// Reduce params that count every row.
    fn count_all_params() -> exoware_proto::query::ReduceParams {
        exoware_proto::query::ReduceParams {
            reducers: vec![exoware_proto::query::RangeReducerSpec {
                op: exoware_proto::query::RangeReduceOp::RANGE_REDUCE_OP_COUNT_ALL.into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    /// An encoded ReduceMany request that counts one unbounded range.
    fn reduce_many_request_bytes(min_sequence_number: Option<u64>) -> Vec<u8> {
        exoware_proto::query::ReduceManyRequest {
            params: vec![count_all_params()],
            ranges: vec![Default::default()],
            min_sequence_number,
            ..Default::default()
        }
        .encode_to_vec()
    }

    /// Calls the ReduceMany handler with an encoded request and collects its frames.
    async fn send_reduce_many<Q: Query>(
        connect: &QueryConnect<Q>,
        bytes: Vec<u8>,
    ) -> Result<Vec<Result<ReduceManyFrame, ConnectError>>, ConnectError> {
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::ReduceManyRequestView<'static>,
        >::decode(bytes.into())
        .expect("decode reduce_many request");
        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let frames = QueryApi::reduce_many(connect, Context::default(), request)
            .await?
            .body;
        Ok(frames.collect().await)
    }

    async fn query_rpc_sequences(
        connect: &QueryConnect<FakeEngine>,
        min_sequence_number: Option<u64>,
    ) -> [u64; 6] {
        let bytes = exoware_proto::query::GetRequest {
            key: Bytes::from_static(b"k"),
            min_sequence_number,
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::GetRequestView<'static>,
        >::decode(bytes.into())
        .unwrap();
        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let get = QueryApi::get(connect, Context::default(), request)
            .await
            .unwrap()
            .body
            .detail
            .as_option()
            .unwrap()
            .sequence_number;

        let bytes = exoware_proto::query::GetManyRequest {
            keys: vec![Bytes::from_static(b"k")],
            min_sequence_number,
            batch_size: 1,
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::GetManyRequestView<'static>,
        >::decode(bytes.into())
        .unwrap();
        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let mut frames = QueryApi::get_many(connect, Context::default(), request)
            .await
            .unwrap()
            .body;
        let get_many = frames
            .next()
            .await
            .unwrap()
            .unwrap()
            .detail
            .as_option()
            .unwrap()
            .sequence_number;

        let bytes = exoware_proto::query::RangeRequest {
            start: Bytes::new(),
            end: Bytes::new(),
            min_sequence_number,
            batch_size: 1,
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::RangeRequestView<'static>,
        >::decode(bytes.into())
        .unwrap();
        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let mut frames = QueryApi::range(connect, Context::default(), request)
            .await
            .unwrap()
            .body;
        let range = frames
            .next()
            .await
            .unwrap()
            .unwrap()
            .detail
            .as_option()
            .unwrap()
            .sequence_number;

        let bytes = exoware_proto::query::ReduceRequest {
            start: Bytes::new(),
            end: Bytes::new(),
            params: Some(exoware_proto::query::ReduceParams {
                reducers: vec![exoware_proto::query::RangeReducerSpec {
                    op: exoware_proto::query::RangeReduceOp::RANGE_REDUCE_OP_COUNT_ALL.into(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .into(),
            min_sequence_number,
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::ReduceRequestView<'static>,
        >::decode(bytes.into())
        .unwrap();
        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let mut frames = QueryApi::reduce(connect, Context::default(), request)
            .await
            .unwrap()
            .body;
        let reduce = frames
            .next()
            .await
            .unwrap()
            .unwrap()
            .detail
            .as_option()
            .unwrap()
            .sequence_number;

        let range_many =
            send_range_many(connect, range_many_request_bytes(None, min_sequence_number))
                .await
                .unwrap()[0]
                .as_ref()
                .unwrap()
                .detail
                .as_option()
                .unwrap()
                .sequence_number;

        let reduce_many = send_reduce_many(connect, reduce_many_request_bytes(min_sequence_number))
            .await
            .unwrap()[0]
            .as_ref()
            .unwrap()
            .detail
            .as_option()
            .unwrap()
            .sequence_number;

        [get, get_many, range, reduce, range_many, reduce_many]
    }

    #[tokio::test]
    async fn query_rpcs_report_and_certify_the_backend_snapshot() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(100);
        engine.set_query_sequence(7);
        let connect = QueryConnect::new(AppState::new(engine.clone()));
        assert_eq!(query_rpc_sequences(&connect, None).await, [7; 6]);

        assert_eq!(query_rpc_sequences(&connect, Some(5)).await, [7; 6]);
        assert_eq!(query_rpc_sequences(&connect, Some(7)).await, [7; 6]);
    }

    async fn query_rpc_errors(
        connect: &QueryConnect<FakeEngine>,
        empty: bool,
    ) -> [ConnectError; 6] {
        let bytes = exoware_proto::query::GetRequest {
            key: Bytes::from_static(b"k"),
            min_sequence_number: Some(8),
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::GetRequestView<'static>,
        >::decode(bytes.into())
        .unwrap();
        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let get = QueryApi::get(connect, Context::default(), request)
            .await
            .expect_err("reject before returning the value");

        let bytes = exoware_proto::query::GetManyRequest {
            keys: vec![Bytes::from_static(b"k")],
            min_sequence_number: Some(8),
            batch_size: 1,
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::GetManyRequestView<'static>,
        >::decode(bytes.into())
        .unwrap();
        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let get_many = QueryApi::get_many(connect, Context::default(), request)
            .await
            .err()
            .expect("reject before returning the stream");

        let bytes = exoware_proto::query::RangeRequest {
            limit: empty.then_some(0),
            min_sequence_number: Some(8),
            batch_size: 1,
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::RangeRequestView<'static>,
        >::decode(bytes.into())
        .unwrap();
        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let range = QueryApi::range(connect, Context::default(), request)
            .await
            .err()
            .expect("reject before returning the stream");

        let bytes = exoware_proto::query::ReduceRequest {
            params: Some(exoware_proto::query::ReduceParams {
                reducers: vec![exoware_proto::query::RangeReducerSpec {
                    op: exoware_proto::query::RangeReduceOp::RANGE_REDUCE_OP_COUNT_ALL.into(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .into(),
            min_sequence_number: Some(8),
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::ReduceRequestView<'static>,
        >::decode(bytes.into())
        .unwrap();
        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let reduce = QueryApi::reduce(connect, Context::default(), request)
            .await
            .err()
            .expect("reject before returning the stream");
        let range_many = send_range_many(
            connect,
            range_many_request_bytes(empty.then_some(0), Some(8)),
        )
        .await
        .expect_err("reject before returning the stream");
        let reduce_many = send_reduce_many(connect, reduce_many_request_bytes(Some(8)))
            .await
            .expect_err("reject before returning the stream");
        [get, get_many, range, reduce, range_many, reduce_many]
    }

    fn assert_consistency_not_ready(error: ConnectError) {
        assert_eq!(error.code, connectrpc::ErrorCode::Aborted);
        let details = decode_connect_error(&error).unwrap();
        let info = details.error_info.unwrap();
        assert_eq!(info.reason, "CONSISTENCY_NOT_READY");
        assert_eq!(info.metadata["required_sequence_number"], "8");
        assert_eq!(info.metadata["current_sequence_number"], "7");
        assert!(details.retry_info.is_some());
        assert_eq!(details.query_detail.unwrap().sequence_number, 7);
    }

    #[tokio::test]
    async fn query_rpcs_reject_before_reading_when_frontier_is_below_minimum() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(7);
        engine.set_query_sequence(100);
        let connect = QueryConnect::new(QueryState::new(engine.clone()));
        for error in query_rpc_errors(&connect, false).await {
            assert_consistency_not_ready(error);
        }
        assert_eq!(engine.state.lock().unwrap().query_calls, [0; 4]);
    }

    #[tokio::test]
    async fn query_rpcs_reject_read_sequence_below_minimum_before_returning_data() {
        for empty in [false, true] {
            let engine = Arc::new(FakeEngine::default());
            engine.set_current_sequence(100);
            engine.set_query_sequence(7);
            if !empty {
                engine.set_range_rows(vec![(Bytes::from_static(b"k"), Bytes::new())]);
            }
            let connect = QueryConnect::new(QueryState::new(engine.clone()));
            for error in query_rpc_errors(&connect, empty).await {
                assert_consistency_not_ready(error);
            }
            assert_eq!(engine.state.lock().unwrap().query_calls, [1, 1, 2, 2]);
            assert_eq!(engine.range_next_count(), 0);
        }
    }

    #[test]
    fn consistency_rejection_preserves_snapshot_and_retry_details() {
        let error = consistency_not_ready_error(9, 7);
        assert_eq!(error.code, connectrpc::ErrorCode::Aborted);
        let decoded = decode_connect_error(&error).expect("decode consistency error");
        let info = decoded.error_info.expect("error info");
        assert_eq!(info.domain, "store.query");
        assert_eq!(info.reason, "CONSISTENCY_NOT_READY");
        assert_eq!(info.metadata["required_sequence_number"], "9");
        assert_eq!(info.metadata["current_sequence_number"], "7");
        assert_eq!(
            decoded.query_detail.expect("query detail").sequence_number,
            7
        );
        let retry = decoded.retry_info.expect("retry info").retry_delay;
        let retry = retry.as_option().expect("retry delay");
        assert_eq!((retry.seconds, retry.nanos), (1, 0));
    }

    #[tokio::test]
    async fn empty_range_and_reduce_keep_opened_snapshot_after_advancement() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(7);
        engine.set_query_sequence(7);
        let connect = QueryConnect::new(AppState::new(engine.clone()));

        let bytes = exoware_proto::query::RangeRequest {
            start: Bytes::new(),
            end: Bytes::new(),
            batch_size: 1,
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::RangeRequestView<'static>,
        >::decode(bytes.into())
        .unwrap();
        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let mut range = QueryApi::range(&connect, Context::default(), request)
            .await
            .unwrap()
            .body;

        let bytes = exoware_proto::query::ReduceRequest {
            start: Bytes::new(),
            end: Bytes::new(),
            params: Some(exoware_proto::query::ReduceParams {
                reducers: vec![exoware_proto::query::RangeReducerSpec {
                    op: exoware_proto::query::RangeReduceOp::RANGE_REDUCE_OP_COUNT_ALL.into(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .into(),
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::ReduceRequestView<'static>,
        >::decode(bytes.into())
        .unwrap();
        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let mut reduce = QueryApi::reduce(&connect, Context::default(), request)
            .await
            .unwrap()
            .body;

        engine.set_current_sequence(9);
        engine.set_query_sequence(9);

        let range_frame = range.next().await.unwrap().unwrap();
        assert!(range_frame.results.is_empty());
        assert_eq!(range_frame.detail.as_option().unwrap().sequence_number, 7);
        assert!(range.next().await.is_none());

        let reduce_frame = reduce.next().await.unwrap().unwrap();
        assert_eq!(reduce_frame.results.len(), 1);
        assert!(reduce_frame.groups.is_empty());
        assert_eq!(reduce_frame.detail.as_option().unwrap().sequence_number, 7);
        assert!(reduce.next().await.is_none());
    }

    #[test]
    fn split_service_constructors_build_independent_process_surfaces() {
        let engine = Arc::new(FakeEngine::default());
        let state = AppState::new(engine);

        let _ingest = ingest_service(state.clone().into());
        let _query = query_service(state.clone().into());
        let _prune = prune_service(state.clone().into());
        let _retention = retention_service(state.clone().into());
        let _stream = stream_service(state.clone().into());
        let _query_stack = query_stack(state.clone().into(), state.into());
    }

    #[tokio::test]
    async fn ingest_uses_configured_value_limit() {
        let engine = Arc::new(FakeEngine::default());
        let connect = IngestState::new(engine)
            .with_ingest_limits(IngestLimits {
                max_value_len: 4,
                ..IngestLimits::default()
            })
            .with_notifier(Arc::new(ManualNotifier::new(0)));

        let request = put_request(5);
        let err = dispatch_put(&connect, request)
            .await
            .expect_err("put should reject oversized value");

        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
    }

    #[test]
    fn transport_bounds_put_wire_bytes() {
        let limits = connect_limits();
        assert_eq!(limits.max_request_body_size(), MAX_REQUEST_MESSAGE_BYTES);
        assert_eq!(limits.max_message_size(), MAX_REQUEST_MESSAGE_BYTES);
    }

    #[tokio::test]
    async fn put_limits_round_trip_through_sdk() {
        let engine = Arc::new(FakeEngine::default());
        let state = AppState::new(engine.clone()).with_ingest_limits(IngestLimits {
            max_entries: 2,
            ..IngestLimits::default()
        });
        let client = StoreClient::builder()
            .url("http://store.test")
            .client_transport(ServiceTransport::new(connect_stack(state)))
            .build()
            .unwrap();
        let client = client.unprefixed();
        let mut batch = StoreWriteBatch::new();
        batch
            .push(&client, &Bytes::from_static(b"a"), b"ab")
            .unwrap();
        batch
            .push(&client, &Bytes::from_static(b"b"), b"cd")
            .unwrap();
        assert_eq!(batch.commit(client.client()).await.unwrap(), 1);

        batch.push(&client, &Bytes::from_static(b"c"), b"").unwrap();
        let error = batch.commit(client.client()).await.unwrap_err();
        assert_eq!(
            error.rpc_code(),
            Some(connectrpc::ErrorCode::InvalidArgument)
        );
        let decoded = error.decoded_rpc_error().unwrap().unwrap();
        assert_eq!(
            decoded.bad_request.unwrap().field_violations[0].field,
            "kvs"
        );
        assert_eq!(decoded.error_info.as_ref().unwrap().domain, "log.ingest");
        assert_eq!(decoded.error_info.as_ref().unwrap().reason, "PUT_TOO_LARGE");
        assert_eq!(engine.current_sequence(), 1);
        assert_eq!(
            error.put_too_large(),
            Some(PutTooLarge {
                entries: 3,
                max_entries: 2,
            })
        );
    }

    #[tokio::test]
    async fn maximum_entry_count_reads_back() {
        let engine = Arc::new(FakeEngine::default());
        let client = StoreClient::builder()
            .url("http://store.test")
            .client_transport(ServiceTransport::new(connect_stack(AppState::new(
                engine.clone(),
            ))))
            .build()
            .unwrap();
        let client = client.unprefixed();
        let keys = [Bytes::from_static(b"a"), Bytes::from_static(b"b")];
        let mut batch = StoreWriteBatch::new();
        batch.reserve(MAX_PUT_ENTRIES);
        for index in 0..MAX_PUT_ENTRIES {
            let value: &[u8] = if index % 2 == 0 { b"a" } else { b"b" };
            batch.push(&client, &keys[index % 2], value).unwrap();
        }
        let sequence = batch.commit(client.client()).await.unwrap();
        batch
            .push(&client, &Bytes::from_static(b"extra"), b"extra")
            .unwrap();
        let error = batch.commit(client.client()).await.unwrap_err();
        assert_eq!(error.put_too_large().unwrap().entries, MAX_PUT_ENTRIES + 1);
        drop(batch);
        let entries = client.stream().get_batch(sequence).await.unwrap().unwrap();
        assert_eq!(entries.sequence_number, sequence);
        assert_eq!(entries.entries.len(), MAX_PUT_ENTRIES);
        for (index, entry) in entries.entries.iter().enumerate() {
            assert_eq!(entry.key, keys[index % 2]);
            assert_eq!(
                entry.value.as_ref(),
                if index % 2 == 0 { b"a" } else { b"b" }
            );
        }
        drop(entries);
        let json_client = exoware_proto::log::stream::v1::ServiceClient::new(
            ServiceTransport::new(connect_stack(AppState::new(engine))),
            connectrpc::client::ClientConfig::new("http://store.test".parse().unwrap())
                .json()
                .with_default_max_message_size(MAX_RESPONSE_MESSAGE_BYTES)
                .with_default_element_memory_limit(MAX_RESPONSE_ELEMENT_MEMORY_BYTES),
        );
        let response = json_client
            .get(StreamGetRequest {
                sequence_number: sequence,
                ..Default::default()
            })
            .await
            .unwrap();
        let response = response.view();
        assert_eq!(response.sequence_number, sequence);
        assert_eq!(response.entries.len(), MAX_PUT_ENTRIES);
        for (index, entry) in response.entries.iter().enumerate() {
            assert_eq!(entry.key, keys[index % 2]);
            assert_eq!(entry.value, if index % 2 == 0 { b"a" } else { b"b" });
        }
        let filter = StreamFilter {
            selectors: vec![Selector {
                prefix: Bytes::new(),
                payload_regex: ".*".into(),
            }],
            value_filters: vec![],
        };
        let mut stream = client
            .stream()
            .subscribe(filter, Some(sequence))
            .await
            .unwrap();
        let frame = stream.next().await.unwrap().unwrap();
        assert_eq!(frame.sequence_number, sequence);
        assert_eq!(frame.entries.len(), MAX_PUT_ENTRIES);
        for (index, entry) in frame.entries.iter().enumerate() {
            assert_eq!(entry.key, keys[index % 2]);
            assert_eq!(
                entry.value.as_ref(),
                if index % 2 == 0 { b"a" } else { b"b" }
            );
        }
    }

    #[tokio::test]
    async fn maximum_request_bytes_read_back() {
        let engine = Arc::new(FakeEngine::default());
        let client = StoreClient::builder()
            .url("http://store.test")
            .client_transport(ServiceTransport::new(connect_stack(AppState::new(
                engine.clone(),
            ))))
            .build()
            .unwrap();
        let client = client.unprefixed();
        let value = Bytes::from(vec![1; MAX_VALUE_LEN]);
        let overhead = 8 * put_entry_encoded_len(&[0], &value) - MAX_REQUEST_MESSAGE_BYTES;
        let mut batch = StoreWriteBatch::new();
        for extra in [1, 0] {
            batch.clear();
            for index in 0..8 {
                let value = if index == 7 {
                    value.slice(..MAX_VALUE_LEN - overhead + extra)
                } else {
                    value.clone()
                };
                batch
                    .push(&client, &Bytes::from(vec![index]), value)
                    .unwrap();
            }
            assert_eq!(batch.encoded_len(), MAX_REQUEST_MESSAGE_BYTES + extra);
            if extra == 1 {
                let error = batch.commit(client.client()).await.unwrap_err();
                assert_eq!(
                    error.rpc_code(),
                    Some(connectrpc::ErrorCode::ResourceExhausted)
                );
                assert!(error.put_too_large().is_none());
                assert_eq!(engine.current_sequence(), 0);
            }
        }
        let sequence = batch.commit(client.client()).await.unwrap();
        let entries = client.stream().get_batch(sequence).await.unwrap().unwrap();
        assert_eq!(entries.sequence_number, sequence);
        assert_eq!(entries.entries.len(), batch.len());
        for (actual, (key, value)) in entries.entries.iter().zip(batch.entries()) {
            assert_eq!(actual.key, key.as_ref());
            assert_eq!(&actual.value, value);
        }
        drop(entries);
        let filter = StreamFilter {
            selectors: vec![Selector {
                prefix: Bytes::new(),
                payload_regex: ".*".into(),
            }],
            value_filters: vec![],
        };
        let mut stream = client
            .stream()
            .subscribe(filter, Some(sequence))
            .await
            .unwrap();
        let frame = stream.next().await.unwrap().unwrap();
        assert_eq!(frame.sequence_number, sequence);
        assert_eq!(frame.entries.len(), batch.len());
        for (actual, (key, value)) in frame.entries.iter().zip(batch.entries()) {
            assert_eq!(actual.key, key.as_ref());
            assert_eq!(&actual.value, value);
        }
    }

    #[tokio::test]
    async fn backend_byte_rejection_uses_generic_resource_exhausted() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_put_error(IngestError::ResourceExhausted {
            message: "backend capacity exceeded".to_string(),
        });
        let connect = IngestState::new(engine);
        let request = put_request(1);
        let error = dispatch_put(&connect, request).await.unwrap_err();
        assert_eq!(error.code, connectrpc::ErrorCode::ResourceExhausted);
        assert!(error.details.is_empty());
    }

    #[tokio::test]
    async fn backend_size_rejection_uses_validation_contract() {
        let engine = Arc::new(FakeEngine::default());
        let error = PutTooLarge {
            entries: 3,
            max_entries: 2,
        };
        engine.set_put_error(error.into());
        let connect = IngestState::new(engine);
        let request = put_request(1);
        let actual = dispatch_put(&connect, request).await.unwrap_err();
        let expected = validate::put_too_large_error(error);
        assert_eq!(
            decode_connect_error(&actual).unwrap(),
            decode_connect_error(&expected).unwrap()
        );
    }

    #[tokio::test]
    async fn ingest_unavailable_surfaces_as_unavailable_with_retry_info() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_put_error(IngestError::Unavailable {
            message: "backend bouncing".to_string(),
        });
        let connect = IngestState::new(engine);

        let request = put_request(1);
        let err = dispatch_put(&connect, request)
            .await
            .expect_err("transient put failure should surface");

        assert_eq!(err.code, connectrpc::ErrorCode::Unavailable);
        let decoded = decode_connect_error(&err).expect("decode details");
        assert_eq!(
            decoded.error_info.expect("error info").reason,
            REASON_INGEST_UNAVAILABLE
        );
        let retry_delay = decoded.retry_info.expect("retry info").retry_delay;
        let retry_delay = retry_delay.as_option().expect("retry delay");
        assert_eq!((retry_delay.seconds, retry_delay.nanos), (1, 0));
    }

    #[tokio::test]
    async fn ingest_internal_surfaces_as_internal_without_error_info() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_put_error(IngestError::Internal {
            message: "invariant violated".to_string(),
        });
        let connect = IngestState::new(engine);

        let request = put_request(1);
        let err = dispatch_put(&connect, request)
            .await
            .expect_err("fatal put failure should surface");

        assert_eq!(err.code, connectrpc::ErrorCode::Internal);
        let decoded = decode_connect_error(&err).expect("decode details");
        assert!(decoded.error_info.is_none());
    }

    #[tokio::test]
    async fn put_when_not_ready_keeps_worker_not_ready_reason() {
        let engine = Arc::new(FakeEngine::default());
        let state = IngestState::new(engine);
        state.ready.store(false, Ordering::SeqCst);
        let connect = state;

        let request = put_request(1);
        let err = dispatch_put(&connect, request)
            .await
            .expect_err("not-ready gate should reject");

        // Both the gate and a backend-discovered outage surface `unavailable`; the reason string is
        // what keeps them distinguishable, so pin it against drift toward `INGEST_UNAVAILABLE`.
        assert_eq!(err.code, connectrpc::ErrorCode::Unavailable);
        let decoded = decode_connect_error(&err).expect("decode details");
        assert_eq!(
            decoded.error_info.expect("error info").reason,
            REASON_WORKER_NOT_READY
        );
    }

    #[tokio::test]
    async fn stream_can_be_advanced_by_external_notifier() {
        let engine = Arc::new(FakeEngine::default());
        let notifier = Arc::new(ManualNotifier::new(0));
        let connect = StreamConnect::new(StreamState::new(engine.clone(), notifier.clone()));
        let mut stream = subscribe_stream(&connect, None).await.expect("subscribe");

        engine.set_current_sequence(1);
        engine.set_batch(1, Some(vec![matching_kv(b"hit", b"v1")]));
        notifier.advance(1);

        let frame = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .expect("stream should yield")
            .expect("frame should exist")
            .expect("frame should be ok");
        assert_eq!(frame.sequence_number, 1);
        assert_eq!(frame.entries.len(), 1);
        assert_eq!(frame.entries[0].value.as_ref(), b"v1");
    }

    #[tokio::test]
    async fn reduce_consumes_range_iterator_and_returns_detail() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(7);
        engine.set_range_rows(vec![
            (Bytes::from_static(b"a"), Bytes::from_static(b"xx")),
            (Bytes::from_static(b"bb"), Bytes::from_static(b"yyy")),
        ]);
        let connect = QueryConnect::new(AppState::new(engine.clone()));
        let bytes = exoware_proto::query::ReduceRequest {
            start: Bytes::from_static(b"a"),
            end: Bytes::from_static(b"z"),
            params: Some(exoware_proto::query::ReduceParams {
                reducers: vec![exoware_proto::query::RangeReducerSpec {
                    op: exoware_proto::query::RangeReduceOp::RANGE_REDUCE_OP_COUNT_ALL.into(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .into(),
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::ReduceRequestView<'static>,
        >::decode(bytes.into())
        .expect("decode reduce request");

        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let mut frames = QueryApi::reduce(&connect, Context::default(), request)
            .await
            .expect("reduce")
            .body;
        let response = frames
            .next()
            .await
            .expect("scalar frame")
            .expect("reduce frame");
        assert!(frames.next().await.is_none());
        let detail = response.detail.as_option().expect("query detail").clone();
        let response =
            to_domain_reduce_response(connectrpc::StreamMessage::from_message(&response).view())
                .expect("decode reduce response");

        assert_eq!(engine.range_next_count(), 2);
        assert_eq!(response.results.len(), 1);
        assert_eq!(response.results[0].value, Some(KvReducedValue::UInt64(2)));
        assert_eq!(detail.sequence_number, 7);
        assert!(detail.extra.is_empty());
    }

    #[tokio::test]
    async fn reduce_uses_eof_query_extra() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(8);
        engine.set_range_rows(vec![
            (Bytes::from_static(b"a"), Bytes::from_static(b"xx")),
            (Bytes::from_static(b"bb"), Bytes::from_static(b"yyy")),
        ]);
        engine.set_range_eof_extra(numeric_query_extra("final_rows", 2.0));
        let connect = QueryConnect::new(AppState::new(engine));
        let bytes = exoware_proto::query::ReduceRequest {
            start: Bytes::from_static(b"a"),
            end: Bytes::from_static(b"z"),
            params: Some(exoware_proto::query::ReduceParams {
                reducers: vec![exoware_proto::query::RangeReducerSpec {
                    op: exoware_proto::query::RangeReduceOp::RANGE_REDUCE_OP_COUNT_ALL.into(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .into(),
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::ReduceRequestView<'static>,
        >::decode(bytes.into())
        .expect("decode reduce request");

        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let mut frames = QueryApi::reduce(&connect, Context::default(), request)
            .await
            .expect("reduce")
            .body;
        let response = frames
            .next()
            .await
            .expect("scalar frame")
            .expect("reduce frame");
        assert!(frames.next().await.is_none());
        let detail = response.detail.as_option().expect("query detail");

        assert_eq!(detail.sequence_number, 8);
        assert_eq!(
            detail.extra.get("final_rows").and_then(|v| v.as_number()),
            Some(2.0)
        );
    }

    fn grouped_reduce_fixture(
        groups: usize,
        width: usize,
    ) -> (Arc<FakeEngine>, exoware_proto::RangeReduceParams) {
        use commonware_codec::Encode as _;
        use exoware_sdk::kv_codec::{KvExpr, KvFieldKind, KvFieldRef, StoredRow, StoredValue};
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(9);
        engine.set_range_rows(
            (0..groups)
                .map(|group| {
                    (
                        Bytes::copy_from_slice(&group.to_be_bytes()),
                        StoredRow {
                            values: vec![Some(StoredValue::Utf8(format!(
                                "{group:08}-{}",
                                "x".repeat(width)
                            )))],
                        }
                        .encode(),
                    )
                })
                .collect(),
        );
        let request = exoware_proto::RangeReduceParams {
            reducers: vec![exoware_proto::RangeReducerSpec {
                op: exoware_proto::RangeReduceOp::CountAll,
                expr: None,
                filter: None,
            }],
            group_by: vec![KvExpr::Field(KvFieldRef::Value {
                index: 0,
                kind: KvFieldKind::Utf8,
                nullable: true,
            })],
            filter: None,
        };
        (engine, request)
    }

    #[tokio::test]
    async fn reduce_frames_bound_rows_and_preserve_final_detail() {
        let (engine, request) = grouped_reduce_fixture(5000, 0);
        engine.set_range_eof_extra(numeric_query_extra("final_rows", 5000.0));
        let state = QueryState::new(engine.clone());
        let execution = execute_reduce(
            engine,
            Bytes::new(),
            Bytes::new(),
            request,
            state.context.clone(),
        )
        .await
        .unwrap();
        let mut frames = Box::pin(reduce_frames(execution));
        let mut seen = std::collections::BTreeSet::new();
        let mut frame_count = 0;
        while let Some(frame) = frames.next().await {
            let frame = frame.unwrap();
            assert!(frame.groups.len() <= REDUCE_BATCH_ROWS);
            assert!(frame.encoded_len() as usize <= FRAME_TARGET_BYTES);
            assert_eq!(frame.detail.as_option().unwrap().sequence_number, 9);
            assert_eq!(
                frame.detail.as_option().unwrap().extra["final_rows"].as_number(),
                Some(5000.0)
            );
            for group in
                to_domain_reduce_response(connectrpc::StreamMessage::from_message(&frame).view())
                    .unwrap()
                    .groups
            {
                let Some(KvReducedValue::Utf8(key)) =
                    group.group_values.into_iter().next().unwrap()
                else {
                    panic!("group key");
                };
                assert!(seen.insert(key));
                assert_eq!(group.results[0].value, Some(KvReducedValue::UInt64(1)));
            }
            frame_count += 1;
        }
        assert_eq!(seen.len(), 5000);
        assert!(frame_count > 1);
        assert_eq!(state.context.memory_pool().reserved(), 0);
    }

    #[tokio::test]
    async fn reduce_splits_wide_evaluated_batches_and_wire_frames() {
        let (engine, request) = grouped_reduce_fixture(40, 512 * 1024);
        let state = QueryState::new(engine.clone());
        let execution = execute_reduce(
            engine,
            Bytes::new(),
            Bytes::new(),
            request,
            state.context.clone(),
        )
        .await
        .unwrap();
        let mut frames = Box::pin(reduce_frames(execution));
        let mut count = 0;
        let mut frame_count = 0;
        while let Some(frame) = frames.next().await {
            let frame = frame.unwrap();
            assert!(frame.encoded_len() as usize <= FRAME_TARGET_BYTES);
            count += frame.groups.len();
            frame_count += 1;
        }
        assert_eq!(count, 40);
        assert!(frame_count > 1);
    }

    #[tokio::test]
    async fn reduce_allows_one_group_larger_than_the_frame_target() {
        let (engine, mut request) = grouped_reduce_fixture(1, 9 * 1024 * 1024);
        request.reducers.push(exoware_proto::RangeReducerSpec {
            op: exoware_proto::RangeReduceOp::MinField,
            expr: Some(request.group_by[0].clone()),
            filter: None,
        });
        let state = QueryState::new(engine.clone());
        let execution = execute_reduce(engine, Bytes::new(), Bytes::new(), request, state.context)
            .await
            .unwrap();
        let mut frames = Box::pin(reduce_frames(execution));
        let frame = frames.next().await.unwrap().unwrap();
        assert!(frame.encoded_len() as usize > FRAME_TARGET_BYTES);
        assert!((frame.encoded_len() as usize) < MAX_CONNECTRPC_BODY_BYTES);
        let response =
            to_domain_reduce_response(connectrpc::StreamMessage::from_message(&frame).view())
                .unwrap();
        assert_eq!(response.groups.len(), 1);
        assert_eq!(
            response.groups[0].results[0].value,
            Some(KvReducedValue::UInt64(1))
        );
        assert_eq!(
            response.groups[0].results[1].value,
            response.groups[0].group_values[0]
        );
        assert!(frames.next().await.is_none());
    }

    #[tokio::test]
    async fn empty_grouped_reduce_emits_one_detail_frame() {
        let (engine, request) = grouped_reduce_fixture(0, 0);
        engine.set_range_eof_extra(numeric_query_extra("final_rows", 0.0));
        let state = QueryState::new(engine.clone());
        let execution = execute_reduce(engine, Bytes::new(), Bytes::new(), request, state.context)
            .await
            .unwrap();
        let mut frames = Box::pin(reduce_frames(execution));
        let frame = frames.next().await.unwrap().unwrap();
        assert!(frame.results.is_empty());
        assert!(frame.groups.is_empty());
        assert_eq!(frame.detail.as_option().unwrap().sequence_number, 9);
        assert_eq!(
            frame.detail.as_option().unwrap().extra["final_rows"].as_number(),
            Some(0.0)
        );
        assert!(frames.next().await.is_none());
    }

    #[tokio::test]
    async fn concurrent_reduce_cancellation_releases_shared_pool() {
        use datafusion::execution::{memory_pool::FairSpillPool, runtime_env::RuntimeEnvBuilder};
        let (engine, request) = grouped_reduce_fixture(5000, 0);
        engine.state.lock().unwrap().range_batch_limit = Some(1);
        let runtime = RuntimeEnvBuilder::new()
            .with_memory_pool(Arc::new(FairSpillPool::new(256 * 1024 * 1024)))
            .build_arc()
            .unwrap();
        let state = QueryState::new(engine.clone()).with_runtime_env(runtime);
        let cloned = state.clone();
        assert!(Arc::ptr_eq(&state.context, &cloned.context));
        let left = execute_reduce(
            engine.clone(),
            Bytes::new(),
            Bytes::new(),
            request.clone(),
            state.context.clone(),
        )
        .await
        .unwrap();
        let right = execute_reduce(
            engine.clone(),
            Bytes::new(),
            Bytes::new(),
            request,
            cloned.context.clone(),
        )
        .await
        .unwrap();
        let mut left = Box::pin(reduce_frames(left));
        let mut right = Box::pin(reduce_frames(right));
        while engine.range_next_count() < REDUCE_BATCH_ROWS * 2 {
            assert!(futures::poll!(left.next()).is_pending());
            assert!(futures::poll!(right.next()).is_pending());
            tokio::task::yield_now().await;
        }
        assert!(state.context.memory_pool().reserved() > 0);
        drop(left);
        assert!(state.context.memory_pool().reserved() > 0);
        drop(right);
        assert_eq!(state.context.memory_pool().reserved(), 0);
        let consumed = engine.range_next_count();
        tokio::task::yield_now().await;
        assert_eq!(engine.range_next_count(), consumed);
        assert_eq!(consumed, REDUCE_BATCH_ROWS * 2);
    }

    #[tokio::test]
    async fn range_many_counts_requested_ranges_only_when_it_opens_the_stream() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(9);
        let connect = QueryConnect::new(QueryState::new(engine));
        for minimum in [9, 10] {
            let inputs = QueryInputCount::default();
            let mut ctx = Context::default();
            ctx.extensions_mut().insert(inputs.clone());
            let bytes = exoware_proto::query::RangeManyRequest {
                ranges: vec![Default::default(); 3],
                batch_size: 1,
                min_sequence_number: Some(minimum),
                ..Default::default()
            }
            .encode_to_vec();
            let request = buffa::view::OwnedView::<
                exoware_proto::query::RangeManyRequestView<'static>,
            >::decode(bytes.into())
            .unwrap();
            let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
            let result = QueryApi::range_many(&connect, ctx, request).await;
            assert_eq!(result.is_ok(), minimum == 9);
            assert_eq!(
                inputs.get().map(NonZeroUsize::get),
                (minimum == 9).then_some(3)
            );
        }
    }

    #[tokio::test]
    async fn range_many_reads_every_range_at_one_sequence() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(9);
        engine.set_range_rows(
            [b"a", b"b", b"c", b"d"]
                .into_iter()
                .map(|key| (Bytes::from_static(key), Bytes::from_static(b"v")))
                .collect(),
        );
        let connect = QueryConnect::new(QueryState::new(engine));
        let range = |start: &[u8], end: &[u8], limit: Option<u32>, reverse: bool| {
            exoware_proto::query::RangeManyRange {
                start: Bytes::copy_from_slice(start),
                end: Bytes::copy_from_slice(end),
                limit,
                mode: if reverse {
                    exoware_proto::query::TraversalMode::TRAVERSAL_MODE_REVERSE
                } else {
                    exoware_proto::query::TraversalMode::TRAVERSAL_MODE_FORWARD
                }
                .into(),
                ..Default::default()
            }
        };
        let bytes = exoware_proto::query::RangeManyRequest {
            ranges: vec![
                range(b"a", b"c", None, false),
                range(b"b", b"d", Some(2), true),
                range(b"x", b"z", None, false),
                range(b"c", b"", None, false),
            ],
            batch_size: 2,
            ..Default::default()
        }
        .encode_to_vec();
        let frames = send_range_many(&connect, bytes).await.expect("range_many");

        let mut rows: Vec<Vec<&[u8]>> = vec![Vec::new(); 4];
        let mut reports = [0usize; 4];
        for frame in &frames {
            let frame = frame.as_ref().expect("frame");
            assert_eq!(frame.detail.as_option().unwrap().sequence_number, 9);
            let units: usize = frame
                .results
                .iter()
                .map(|result| result.entries.len().max(1))
                .sum();
            assert!(units <= 2, "frame holds {units} rows");
            for result in &frame.results {
                reports[result.range_index as usize] += 1;
                rows[result.range_index as usize]
                    .extend(result.entries.iter().map(|entry| &entry.key[..]));
            }
        }
        assert_eq!(rows[0], [b"a", b"b", b"c"]);
        assert_eq!(rows[1], [b"d", b"c"]);
        assert!(rows[2].is_empty());
        assert_eq!(reports[2], 1, "an empty range reports exactly once");
        assert_eq!(rows[3], [b"c", b"d"]);
    }

    // Several ranges on a multi-thread runtime, so each reduction runs in its own task.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn reduce_many_reduces_every_range_at_one_sequence() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(9);
        engine.set_range_rows(
            [b"a", b"b", b"c", b"d"]
                .into_iter()
                .map(|key| (Bytes::from_static(key), Bytes::from_static(b"v")))
                .collect(),
        );
        // The largest setting works too.
        let connect = QueryConnect::new(
            QueryState::new(engine.clone()).with_reduce_many_concurrency(NonZeroUsize::MAX),
        );
        let range = |start: &[u8], end: &[u8], params| exoware_proto::query::ReduceManyRange {
            start: Bytes::copy_from_slice(start),
            end: Bytes::copy_from_slice(end),
            params_index: params,
            ..Default::default()
        };
        // The second params counts twice, so each result shows which params it used.
        let mut count_twice = count_all_params();
        count_twice.reducers.push(count_twice.reducers[0].clone());
        let bytes = exoware_proto::query::ReduceManyRequest {
            params: vec![count_all_params(), count_twice],
            // The first range repeats, as SQL sends a job's ranges once per job.
            ranges: vec![
                range(b"a", b"c", 0),
                range(b"x", b"z", 1),
                range(b"c", b"", 0),
                range(b"a", b"c", 1),
            ],
            ..Default::default()
        }
        .encode_to_vec();
        let frames = send_reduce_many(&connect, bytes)
            .await
            .expect("reduce_many");

        let mut counts = Vec::new();
        for frame in &frames {
            let frame = frame.as_ref().expect("frame");
            assert_eq!(frame.detail.as_option().unwrap().sequence_number, 9);
            for result in &frame.results {
                let response = to_domain_reduce_response(
                    connectrpc::StreamMessage::from_message(&ReduceResponse {
                        results: result.results.clone(),
                        ..Default::default()
                    })
                    .view(),
                )
                .unwrap();
                let values = response
                    .results
                    .into_iter()
                    .map(|result| result.value)
                    .collect::<Vec<_>>();
                counts.push((result.range_index, values));
            }
        }
        let count = |n| Some(KvReducedValue::UInt64(n));
        assert_eq!(
            counts,
            [
                (0, vec![count(3)]),
                (1, vec![count(0), count(0)]),
                (2, vec![count(2)]),
                (3, vec![count(3), count(3)]),
            ]
        );
        assert_eq!(engine.state.lock().unwrap().query_calls[3], 1);
    }

    #[tokio::test]
    async fn reduce_many_rejects_bad_params_before_the_frontier_check() {
        let engine = Arc::new(FakeEngine::default());
        let connect = QueryConnect::new(QueryState::new(engine.clone()));
        // SUM needs an expression.
        let sum_without_expr = exoware_proto::query::ReduceParams {
            reducers: vec![exoware_proto::query::RangeReducerSpec {
                op: exoware_proto::query::RangeReduceOp::RANGE_REDUCE_OP_SUM_FIELD.into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let bytes = exoware_proto::query::ReduceManyRequest {
            params: vec![count_all_params(), sum_without_expr],
            ranges: vec![
                Default::default(),
                exoware_proto::query::ReduceManyRange {
                    params_index: 1,
                    ..Default::default()
                },
            ],
            // Ahead of the store, so a frontier check that ran first would answer ABORTED.
            min_sequence_number: Some(u64::MAX),
            ..Default::default()
        }
        .encode_to_vec();
        let error = send_reduce_many(&connect, bytes)
            .await
            .expect_err("bad params");
        assert_eq!(error.code, connectrpc::ErrorCode::InvalidArgument);
        let details = decode_connect_error(&error).unwrap();
        assert_eq!(details.error_info.unwrap().reason, "INVALID_REDUCE_PARAMS");
        assert_eq!(
            details.bad_request.unwrap().field_violations[0].field,
            "params[1]"
        );
        assert_eq!(engine.state.lock().unwrap().query_calls[3], 0);
    }

    #[tokio::test]
    async fn range_many_rejects_a_backend_that_opens_the_wrong_number_of_scans() {
        let engine = Arc::new(FakeEngine::default());
        engine.state.lock().unwrap().range_many_drops_a_scan = true;
        let connect = QueryConnect::new(QueryState::new(engine));
        let error = send_range_many(&connect, range_many_request_bytes(None, None))
            .await
            .expect_err("a missing scan is an internal error");
        assert_eq!(error.code, connectrpc::ErrorCode::Internal);
        assert!(error
            .message
            .as_deref()
            .unwrap_or_default()
            .contains("0 cursors for 1 ranges"));
    }

    #[tokio::test]
    async fn reduce_many_rejects_a_backend_that_opens_the_wrong_number_of_scans() {
        let engine = Arc::new(FakeEngine::default());
        engine.state.lock().unwrap().range_many_drops_a_scan = true;
        let connect = QueryConnect::new(QueryState::new(engine));
        let error = send_reduce_many(&connect, reduce_many_request_bytes(None))
            .await
            .expect_err("a missing scan is an internal error");
        assert_eq!(error.code, connectrpc::ErrorCode::Internal);
        assert!(error
            .message
            .as_deref()
            .unwrap_or_default()
            .contains("0 cursors for 1 ranges"));
    }

    #[test]
    fn lookup_keys_detach_when_fewer_than_half_are_distinct() {
        for (input, detach) in [
            (&b"aa"[..], false),
            (b"aaa", true),
            (b"aabb", false),
            (b"aaabb", true),
            (b"aaabc", false),
        ] {
            let wire = Bytes::copy_from_slice(input);
            let (keys, counts) = lookup_keys((0..wire.len()).map(|i| wire.slice(i..i + 1)));
            assert_eq!(wire.is_unique(), detach, "{input:?}");
            assert_eq!(keys.len(), counts.len());
            assert_eq!(counts.values().sum::<usize>(), input.len());
        }
    }

    #[test]
    fn lookup_keys_share_one_buffer_after_detaching_from_the_request() {
        let wire = Bytes::copy_from_slice(b"babab");
        let (keys, counts) = lookup_keys((0..wire.len()).map(|i| wire.slice(i..i + 1)));
        assert!(wire.is_unique());
        assert_eq!(keys, [b"b".as_slice(), b"a"]);
        assert_eq!(counts[&keys[0]], 3);
        assert_eq!(counts[&keys[1]], 2);
        for key in &keys {
            let (stored, _) = counts.get_key_value(key).unwrap();
            assert_eq!(stored.as_ptr(), key.as_ptr());
        }

        // With the map gone, only the two distinct keys share the buffer.
        drop(counts);
        assert!(!keys[0].is_unique());
    }

    #[tokio::test]
    async fn a_slow_lookup_consumer_retains_only_distinct_keys() {
        let wire = Bytes::from(vec![b'a'; 65_536]);
        let (keys, counts) = lookup_keys((0..wire.len()).map(|i| wire.slice(i..i + 1)));
        assert!(wire.is_unique(), "lookup keys still pin the request");
        assert_eq!(keys.len(), 1);
        assert!(keys.capacity() < 16 && counts.capacity() < 16);
        let key = keys.into_iter().next().unwrap();
        assert_eq!(counts[&key], 65_536);
        let cursor = crate::VecLookupCursor::new(vec![(key, None)], QueryExtra::new());
        let mut frames = Box::pin(get_many_stream(
            AtSequence {
                value: cursor,
                sequence_number: 7,
            },
            counts,
            NonZeroUsize::MIN,
        ));
        for _ in 0..2 {
            let frame = frames.next().await.unwrap().unwrap();
            assert_eq!(frame.results.len(), 1);
            assert!(frame.results[0].value.is_none());
        }
        drop(frames);
    }

    #[tokio::test]
    async fn get_many_rejects_short_duplicate_and_unexpected_terminal_results() {
        let a = Bytes::from_static(b"a");
        let b = Bytes::from_static(b"b");
        for keys in [
            vec![a.clone()],
            vec![a.clone(), a.clone()],
            vec![a.clone(), Bytes::from_static(b"c")],
        ] {
            let entries = keys.into_iter().map(|key| (key, None)).collect();
            let cursor = crate::VecLookupCursor::new(entries, QueryExtra::new());
            let expected = HashMap::from([(a.clone(), 1), (b.clone(), 1)]);
            let mut frames = Box::pin(get_many_stream(
                AtSequence {
                    value: cursor,
                    sequence_number: 7,
                },
                expected,
                NonZeroUsize::MAX,
            ));
            assert!(frames.next().await.unwrap().is_err());
            assert!(frames.next().await.is_none());
        }
    }

    #[tokio::test]
    async fn get_many_populates_detail_on_each_frame() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(11);
        let connect = QueryConnect::new(AppState::new(engine));
        let bytes = exoware_proto::query::GetManyRequest {
            keys: vec![
                Bytes::from_static(b"a"),
                Bytes::from_static(b"bb"),
                Bytes::from_static(b"ccc"),
            ],
            batch_size: 2,
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::GetManyRequestView<'static>,
        >::decode(bytes.into())
        .expect("decode get_many request");

        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let mut stream = QueryApi::get_many(&connect, Context::default(), request)
            .await
            .expect("get_many")
            .body;
        let mut frame_sizes = Vec::new();
        let mut detail_frames = 0usize;
        while let Some(frame) = stream.next().await {
            let frame = frame.expect("get_many frame");
            frame_sizes.push(frame.results.len());
            let detail = frame.detail.as_option().expect("query detail");
            assert_eq!(detail.sequence_number, 11);
            assert!(detail.extra.is_empty());
            detail_frames += 1;
        }

        assert_eq!(frame_sizes, vec![2, 1]);
        assert_eq!(detail_frames, 2);
    }

    #[tokio::test]
    async fn get_many_splits_frames_by_bytes() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(11);
        engine.set_get_many_value(Bytes::from(vec![0u8; 7 * 1024 * 1024]));
        let connect = QueryConnect::new(AppState::new(engine));
        let bytes = exoware_proto::query::GetManyRequest {
            keys: vec![
                Bytes::from_static(b"a"),
                Bytes::from_static(b"b"),
                Bytes::from_static(b"c"),
            ],
            batch_size: 10,
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::GetManyRequestView<'static>,
        >::decode(bytes.into())
        .expect("decode get_many request");

        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let mut stream = QueryApi::get_many(&connect, Context::default(), request)
            .await
            .expect("get_many")
            .body;
        let mut frame_sizes = Vec::new();
        let mut keys = Vec::new();
        while let Some(frame) = stream.next().await {
            let frame = frame.expect("get_many frame");
            assert!(frame.encoded_len() as usize <= FRAME_TARGET_BYTES);
            let detail = frame.detail.as_option().expect("query detail");
            assert_eq!(detail.sequence_number, 11);
            frame_sizes.push(frame.results.len());
            keys.extend(frame.results.into_iter().map(|entry| entry.key));
        }

        // Two 7 MiB values fit under the 16 MiB target and a third would not.
        assert_eq!(frame_sizes, vec![2, 1]);
        assert_eq!(
            keys,
            vec![
                Bytes::from_static(b"a"),
                Bytes::from_static(b"b"),
                Bytes::from_static(b"c"),
            ]
        );
    }

    #[tokio::test]
    async fn get_many_deduplicates_keys_before_backend_read() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(11);
        engine.set_get_many_value(Bytes::from(vec![0u8; 7 * 1024 * 1024]));
        let connect = QueryConnect::new(AppState::new(engine.clone()));
        let bytes = exoware_proto::query::GetManyRequest {
            keys: vec![
                Bytes::from_static(b"a"),
                Bytes::from_static(b"b"),
                Bytes::from_static(b"a"),
                Bytes::from_static(b"a"),
            ],
            batch_size: 10,
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::GetManyRequestView<'static>,
        >::decode(bytes.into())
        .expect("decode get_many request");

        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let inputs = QueryInputCount::default();
        let mut ctx = Context::default();
        ctx.extensions_mut().insert(inputs.clone());
        let mut stream = QueryApi::get_many(&connect, ctx, request)
            .await
            .expect("get_many")
            .body;
        assert_eq!(inputs.get(), NonZeroUsize::new(4));
        let mut frame_sizes = Vec::new();
        let mut keys = Vec::new();
        let mut value_ptrs = Vec::new();
        while let Some(frame) = stream.next().await {
            let frame = frame.expect("get_many frame");
            assert!(frame.encoded_len() as usize <= FRAME_TARGET_BYTES);
            frame_sizes.push(frame.results.len());
            for entry in frame.results {
                keys.push(entry.key);
                value_ptrs.push(entry.value.expect("value").as_ptr());
            }
        }

        // The backend sees each key once. Duplicates share the value across frames.
        assert_eq!(
            engine.last_get_many_keys(),
            vec![Bytes::from_static(b"a"), Bytes::from_static(b"b")]
        );
        assert_eq!(frame_sizes, vec![2, 2]);
        assert_eq!(
            keys,
            vec![
                Bytes::from_static(b"a"),
                Bytes::from_static(b"a"),
                Bytes::from_static(b"a"),
                Bytes::from_static(b"b"),
            ]
        );
        assert_eq!(value_ptrs[0], value_ptrs[1]);
        assert_eq!(value_ptrs[0], value_ptrs[2]);
    }

    #[tokio::test]
    async fn get_many_handles_out_of_order_backend_with_duplicates() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(11);
        engine.set_get_many_reverse(true);
        let connect = QueryConnect::new(AppState::new(engine));
        let bytes = exoware_proto::query::GetManyRequest {
            keys: [b"ab".as_slice(), b"", b"a", b"ab", b"a", b"ab", b"ab"]
                .into_iter()
                .map(Bytes::from_static)
                .collect(),
            batch_size: 2,
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::GetManyRequestView<'static>,
        >::decode(bytes.into())
        .expect("decode get_many request");

        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let mut stream = QueryApi::get_many(&connect, Context::default(), request)
            .await
            .expect("get_many")
            .body;
        let mut keys = Vec::new();
        while let Some(frame) = stream.next().await {
            let frame = frame.expect("get_many frame");
            keys.extend(frame.results.into_iter().map(|entry| entry.key));
        }

        assert_eq!(
            keys,
            [b"a".as_slice(), b"a", b"", b"ab", b"ab", b"ab", b"ab"]
        );
    }

    #[tokio::test]
    async fn get_many_pulls_batches_lazily_and_stops_on_drop() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(11);
        let connect = QueryConnect::new(AppState::new(engine.clone()));
        let bytes = exoware_proto::query::GetManyRequest {
            keys: (0..10u8).map(|i| Bytes::from(vec![i])).collect(),
            batch_size: 2,
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::GetManyRequestView<'static>,
        >::decode(bytes.into())
        .expect("decode get_many request");

        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let mut stream = QueryApi::get_many(&connect, Context::default(), request)
            .await
            .expect("get_many")
            .body;
        assert_eq!(engine.get_many_next_count(), 0);

        let first = stream.next().await.expect("first frame").expect("ok");
        assert_eq!(first.results.len(), 2);
        assert_eq!(engine.get_many_next_count(), 1);
        drop(stream);
        assert_eq!(engine.get_many_next_count(), 1);
    }

    #[tokio::test]
    async fn range_splits_frames_by_bytes() {
        const MIB: usize = 1024 * 1024;
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(9);
        let sizes = [7 * MIB, 7 * MIB, 7 * MIB, 20 * MIB, 1024];
        engine.set_range_rows(
            sizes
                .iter()
                .enumerate()
                .map(|(i, &len)| (Bytes::from(format!("key-{i}")), Bytes::from(vec![0u8; len])))
                .collect(),
        );
        let connect = QueryConnect::new(AppState::new(engine));
        let bytes = exoware_proto::query::RangeRequest {
            start: Bytes::from_static(b"a"),
            end: Bytes::from_static(b"z"),
            batch_size: 4096,
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::RangeRequestView<'static>,
        >::decode(bytes.into())
        .expect("decode range request");

        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let mut stream = QueryApi::range(&connect, Context::default(), request)
            .await
            .expect("range")
            .body;
        let mut frame_sizes = Vec::new();
        let mut value_lens = Vec::new();
        while let Some(frame) = stream.next().await {
            let frame = frame.expect("range frame");
            let detail = frame.detail.as_option().expect("query detail");
            assert_eq!(detail.sequence_number, 9);
            // Only a frame holding the single 20 MiB row may pass the target.
            if frame
                .results
                .iter()
                .all(|entry| entry.value.len() < 20 * MIB)
            {
                assert!(frame.encoded_len() as usize <= FRAME_TARGET_BYTES);
            }
            frame_sizes.push(frame.results.len());
            value_lens.extend(frame.results.iter().map(|entry| entry.value.len()));
        }

        // The backend returns all five rows in one batch. Two 7 MiB rows fill a
        // frame, the 20 MiB row goes alone, and the small row follows it.
        assert_eq!(frame_sizes, vec![2, 1, 1, 1]);
        assert_eq!(value_lens, sizes);
    }

    #[tokio::test]
    async fn range_returns_without_materializing_full_iterator() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(9);
        engine.set_range_rows(
            (0..1000)
                .map(|i| {
                    (
                        Bytes::from(format!("key-{i:04}")),
                        Bytes::from_static(b"value"),
                    )
                })
                .collect(),
        );
        let connect = QueryConnect::new(AppState::new(engine.clone()));
        let bytes = exoware_proto::query::RangeRequest {
            start: Bytes::from_static(b"a"),
            end: Bytes::from_static(b"z"),
            limit: Some(1000),
            batch_size: 1,
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::RangeRequestView<'static>,
        >::decode(bytes.into())
        .expect("decode range request");

        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let mut stream = QueryApi::range(&connect, Context::default(), request)
            .await
            .expect("range")
            .body;

        tokio::time::sleep(Duration::from_millis(50)).await;
        let consumed = engine.range_next_count();
        assert!(
            consumed < 1000,
            "range should not consume the full iterator before the response stream is read; consumed {consumed}",
        );

        let mut rows = 0;
        let mut latest_detail = None;
        let mut detail_frames = 0usize;
        while let Some(frame) = stream.next().await {
            let frame = frame.expect("range frame");
            rows += frame.results.len();
            if let Some(detail) = frame.detail.as_option() {
                detail_frames += 1;
                latest_detail = Some(detail.clone());
            }
        }

        assert_eq!(rows, 1000);
        assert_eq!(detail_frames, 1000);
        let detail = latest_detail.expect("query detail");
        assert_eq!(detail.sequence_number, 9);
        assert!(detail.extra.is_empty());
    }

    #[tokio::test]
    async fn range_emits_eof_query_extra_after_rows() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(10);
        engine.set_range_rows(vec![
            (Bytes::from_static(b"a"), Bytes::from_static(b"1")),
            (Bytes::from_static(b"b"), Bytes::from_static(b"2")),
        ]);
        engine.set_range_eof_extra(numeric_query_extra("final_rows", 2.0));
        let connect = QueryConnect::new(AppState::new(engine));
        let bytes = exoware_proto::query::RangeRequest {
            start: Bytes::from_static(b"a"),
            end: Bytes::from_static(b"z"),
            limit: Some(2),
            batch_size: 2,
            ..Default::default()
        }
        .encode_to_vec();
        let request = buffa::view::OwnedView::<
            exoware_proto::store::query::v1::RangeRequestView<'static>,
        >::decode(bytes.into())
        .expect("decode range request");

        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        let mut stream = QueryApi::range(&connect, Context::default(), request)
            .await
            .expect("range")
            .body;
        let mut frames = Vec::new();
        while let Some(frame) = stream.next().await {
            frames.push(frame.expect("range frame"));
        }

        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].results.len(), 2);
        let row_detail = frames[0].detail.as_option().expect("row detail");
        assert!(row_detail.extra.is_empty());

        assert!(frames[1].results.is_empty());
        let final_detail = frames[1].detail.as_option().expect("final detail");
        assert_eq!(final_detail.sequence_number, 10);
        assert_eq!(
            final_detail
                .extra
                .get("final_rows")
                .and_then(|v| v.as_number()),
            Some(2.0)
        );
    }

    #[tokio::test]
    async fn subscribe_without_replay_reads_the_next_live_batch() {
        let engine = Arc::new(FakeEngine::default());
        let state = AppState::new(engine.clone());
        let connect = StreamConnect::new(state.clone());
        let mut stream = subscribe_stream(&connect, None).await.expect("subscribe");
        engine.publish_live(state.stream.clone(), 1, vec![matching_kv(b"hit", b"v1")]);
        let frame = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .expect("stream should yield")
            .expect("frame should exist")
            .expect("frame should be ok");
        assert_eq!(frame.sequence_number, 1);
        assert_eq!(frame.entries.len(), 1);
        assert_eq!(frame.entries[0].value.as_ref(), b"v1");
    }

    #[tokio::test]
    async fn dropping_subscription_cancels_in_flight_lookahead() {
        let last_sequence = SUBSCRIBE_GET_BATCH_LOOKAHEAD as u64 + 1;
        let engine = Arc::new(GatedLog::default());
        for sequence_number in 1..=last_sequence {
            engine.set_batch(
                sequence_number,
                vec![matching_kv(b"replay", &[sequence_number as u8])],
            );
        }
        for sequence_number in 2..=last_sequence {
            engine.gate(sequence_number);
        }

        let notifier = Arc::new(ManualNotifier::new(last_sequence));
        let connect = StreamConnect::new(StreamState::new(engine.clone(), notifier));
        let mut stream = subscribe_stream(&connect, Some(1))
            .await
            .expect("subscribe");

        let first = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .expect("first frame")
            .expect("frame exists")
            .expect("frame ok");
        assert_eq!(first.sequence_number, 1);

        assert!(
            tokio::time::timeout(Duration::from_millis(50), stream.next())
                .await
                .is_err(),
            "gated batches must hold the stream pending",
        );
        engine.wait_for_started(last_sequence as usize).await;
        assert_eq!(engine.in_flight(), SUBSCRIBE_GET_BATCH_LOOKAHEAD);

        drop(stream);
        assert_eq!(engine.in_flight(), 0);
    }

    #[tokio::test]
    async fn subscribe_uses_filtered_override_and_get_remains_unfiltered() {
        let engine = Arc::new(DispatchLog::new(3));
        let notifier = Arc::new(ManualNotifier::new(2));
        let connect = StreamConnect::new(StreamState::new(engine.clone(), notifier.clone()));
        let mut stream = subscribe_stream(&connect, Some(1))
            .await
            .expect("subscribe");

        let replay = stream.next().await.unwrap().unwrap();
        assert_eq!(replay.sequence_number, 2);
        assert_eq!(replay.entries[0].value.as_ref(), b"selected");
        assert_eq!(engine.get_batch_filtered_calls.load(Ordering::Relaxed), 2);
        assert_eq!(engine.get_batch_calls.load(Ordering::Relaxed), 0);

        notifier.advance(3);
        let live = stream.next().await.unwrap().unwrap();
        assert_eq!(live.sequence_number, 3);
        assert_eq!(engine.get_batch_filtered_calls.load(Ordering::Relaxed), 3);

        let request = buffa::view::OwnedView::<GetRequestView<'static>>::decode(
            StreamGetRequest {
                sequence_number: 3,
                ..Default::default()
            }
            .encode_to_vec()
            .into(),
        )
        .expect("decode get request");
        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());
        StreamApi::get(&connect, Context::default(), request)
            .await
            .expect("get");

        assert_eq!(engine.get_batch_calls.load(Ordering::Relaxed), 1);
        assert_eq!(engine.get_batch_filtered_calls.load(Ordering::Relaxed), 3);
    }

    /// A Get that misses a batch published during its lookup reports the batch as not found, and
    /// never as evicted.
    #[tokio::test]
    async fn get_that_misses_a_batch_published_during_its_lookup_reports_not_found() {
        let engine = Arc::new(GatedLog::default());
        engine.gate(1);
        let notifier = Arc::new(ManualNotifier::new(0));
        let connect = StreamConnect::new(StreamState::new(engine.clone(), notifier));

        let request = buffa::view::OwnedView::<GetRequestView<'static>>::decode(
            StreamGetRequest {
                sequence_number: 1,
                ..Default::default()
            }
            .encode_to_vec()
            .into(),
        )
        .expect("decode get request");
        let request = ServiceRequest::from_parts(request.reborrow(), request.bytes());

        // The lookup has missed batch 1 and waits at its gate while the batch is published.
        let publish = async {
            engine.wait_for_started(1).await;
            engine.set_batch(1, vec![matching_kv(b"k", b"v")]);
            engine.release(1);
        };
        let (reply, ()) = tokio::join!(
            StreamApi::get(&connect, Context::default(), request),
            publish
        );
        let Err(err) = reply else {
            panic!("the lookup missed the batch");
        };

        assert_eq!(err.code, connectrpc::ErrorCode::NotFound);
        let decoded = decode_connect_error(&err).expect("decode connect error");
        let info = decoded.error_info.expect("error info");
        assert_eq!(info.reason, crate::stream::REASON_BATCH_NOT_FOUND);
    }

    #[tokio::test]
    async fn subscribe_since_evicted_batch_fails_setup_with_batch_evicted_metadata() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(3);
        engine.set_oldest_retained(Some(2));
        engine.set_batch(2, Some(vec![matching_kv(b"replay", b"v2")]));
        engine.set_batch(3, Some(vec![matching_kv(b"replay", b"v3")]));

        let connect = StreamConnect::new(AppState::new(engine));
        let Err(err) = subscribe_stream(&connect, Some(1)).await else {
            panic!("evicted cursor must fail subscription setup");
        };

        assert_eq!(err.code, connectrpc::ErrorCode::OutOfRange);
        let decoded = decode_connect_error(&err).expect("decode connect error");
        let info = decoded.error_info.expect("error info");
        assert_eq!(info.reason, crate::stream::REASON_BATCH_EVICTED);
        assert_eq!(
            info.metadata
                .get(crate::stream::METADATA_OLDEST_RETAINED)
                .map(String::as_str),
            Some("2"),
        );
    }

    #[tokio::test]
    async fn malformed_first_replay_batch_fails_subscription_setup() {
        let engine = Arc::new(MalformedLog {
            current_sequence: 2,
            malformed: 1,
        });
        let notifier = Arc::new(ManualNotifier::new(2));
        let connect = StreamConnect::new(StreamState::new(engine, notifier));

        let Err(err) = subscribe_stream(&connect, Some(1)).await else {
            panic!("malformed first replay batch must fail setup");
        };
        assert_eq!(err.code, connectrpc::ErrorCode::Internal);
    }

    #[tokio::test]
    async fn malformed_later_replay_batch_terminates_established_stream() {
        let engine = Arc::new(MalformedLog {
            current_sequence: 2,
            malformed: 2,
        });
        let notifier = Arc::new(ManualNotifier::new(2));
        let connect = StreamConnect::new(StreamState::new(engine, notifier));
        let mut stream = subscribe_stream(&connect, Some(1))
            .await
            .expect("subscribe");

        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(first.sequence_number, 1);

        let err = stream
            .next()
            .await
            .unwrap()
            .expect_err("malformed later batch must surface on the stream");
        assert_eq!(err.code, connectrpc::ErrorCode::Internal);
        assert!(
            stream.next().await.is_none(),
            "stream must terminate after the decode failure",
        );
    }

    #[tokio::test]
    async fn all_replay_batches_filtered_advance_silently_to_live() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(3);
        engine.set_oldest_retained(Some(1));
        for seq in 1..=3 {
            engine.set_batch(seq, Some(vec![nonmatching_kv(b"skip", &[seq as u8])]));
        }

        let state = AppState::new(engine.clone());
        let connect = StreamConnect::new(state.clone());
        let mut stream = subscribe_stream(&connect, Some(1))
            .await
            .expect("subscribe");

        engine.publish_live(state.stream.clone(), 4, vec![matching_kv(b"live", b"v4")]);
        let frame = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .expect("stream should yield")
            .expect("frame should exist")
            .expect("frame should be ok");
        assert_eq!(frame.sequence_number, 4);
        assert_eq!(frame.entries[0].value.as_ref(), b"v4");
    }

    #[tokio::test]
    async fn replay_lookahead_is_bounded_and_emits_in_order() {
        let last_sequence = SUBSCRIBE_GET_BATCH_LOOKAHEAD as u64 + 1;
        let engine = Arc::new(GatedLog::default());
        for sequence_number in 1..=last_sequence {
            engine.set_batch(
                sequence_number,
                vec![matching_kv(b"replay", &[sequence_number as u8])],
            );
        }
        for sequence_number in 2..=last_sequence {
            engine.gate(sequence_number);
        }

        let notifier = Arc::new(ManualNotifier::new(last_sequence));
        let connect = StreamConnect::new(StreamState::new(engine.clone(), notifier));
        let mut stream = subscribe_stream(&connect, Some(1))
            .await
            .expect("subscribe");

        assert_eq!(engine.started_sequences(), vec![1]);

        let (sender, mut frames) = tokio::sync::mpsc::unbounded_channel();
        let reader = tokio::spawn(async move {
            while let Some(frame) = stream.next().await {
                if sender.send(frame).is_err() {
                    return;
                }
            }
        });

        assert_eq!(next_subscribe_frame(&mut frames).await.sequence_number, 1);
        engine.wait_for_started(last_sequence as usize).await;

        assert_eq!(engine.in_flight(), SUBSCRIBE_GET_BATCH_LOOKAHEAD);
        assert_eq!(engine.max_in_flight(), SUBSCRIBE_GET_BATCH_LOOKAHEAD);
        assert_eq!(
            engine.started_sequences(),
            (1..=last_sequence).collect::<Vec<_>>()
        );

        for sequence_number in (3..=last_sequence).rev() {
            engine.release(sequence_number);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), frames.recv())
                .await
                .is_err(),
            "later batches must wait for the first pending batch",
        );

        engine.release(2);
        for expected in 2..=last_sequence {
            assert_eq!(
                next_subscribe_frame(&mut frames).await.sequence_number,
                expected
            );
        }
        assert_eq!(engine.get_count(1), 1);

        reader.abort();
        let _ = reader.await;
    }

    #[tokio::test]
    async fn replay_lookahead_refills_after_filtered_batches() {
        let last_sequence = SUBSCRIBE_GET_BATCH_LOOKAHEAD as u64 + 2;
        let engine = Arc::new(GatedLog::default());
        for sequence_number in 1..=last_sequence {
            let kv = if sequence_number == last_sequence {
                matching_kv(b"match", &[sequence_number as u8])
            } else {
                nonmatching_kv(b"skip", &[sequence_number as u8])
            };
            engine.set_batch(sequence_number, vec![kv]);
        }

        let notifier = Arc::new(ManualNotifier::new(last_sequence));
        let connect = StreamConnect::new(StreamState::new(engine.clone(), notifier));
        let mut stream = subscribe_stream(&connect, Some(1))
            .await
            .expect("subscribe");

        let last = stream.next().await.unwrap().unwrap();
        assert_eq!(last.sequence_number, last_sequence);

        for sequence_number in 1..=last_sequence {
            assert_eq!(engine.get_count(sequence_number), 1);
        }
    }

    #[derive(Default)]
    struct GatedFilteredLog {
        inner: GatedLog,
    }

    impl Sequence for GatedFilteredLog {
        fn current_sequence(&self) -> u64 {
            self.inner.current_sequence()
        }
    }

    impl Log for GatedFilteredLog {
        async fn get_batch(&self, _sequence_number: u64) -> Result<Option<LogBatch>, String> {
            Err("subscribe must not use the unfiltered read".into())
        }

        async fn get_batch_filtered(
            &self,
            sequence_number: u64,
            matchers: &crate::stream::CompiledMatchers,
        ) -> Result<Option<FilteredBatch>, String> {
            let Some(batch) = self.inner.get_batch(sequence_number).await? else {
                return Ok(None);
            };
            let response = batch.decode_response()?;
            let entries = crate::stream::apply_filter(matchers, response.entries);
            Ok(Some(FilteredBatch::from_entries(entries)))
        }

        async fn oldest_retained_sequence(&self) -> Result<Option<u64>, String> {
            self.inner.oldest_retained_sequence().await
        }
    }

    #[tokio::test]
    async fn custom_filtered_override_keeps_lookahead_bound_and_order() {
        let last_sequence = SUBSCRIBE_GET_BATCH_LOOKAHEAD as u64 + 1;
        let engine = Arc::new(GatedFilteredLog::default());
        for sequence_number in 1..=last_sequence {
            engine.inner.set_batch(
                sequence_number,
                vec![matching_kv(b"replay", &[sequence_number as u8])],
            );
        }
        for sequence_number in 2..=last_sequence {
            engine.inner.gate(sequence_number);
        }

        let notifier = Arc::new(ManualNotifier::new(last_sequence));
        let connect = StreamConnect::new(StreamState::new(engine.clone(), notifier));
        let mut stream = subscribe_stream(&connect, Some(1))
            .await
            .expect("subscribe");

        let (sender, mut frames) = tokio::sync::mpsc::unbounded_channel();
        let reader = tokio::spawn(async move {
            while let Some(frame) = stream.next().await {
                if sender.send(frame).is_err() {
                    return;
                }
            }
        });

        assert_eq!(next_subscribe_frame(&mut frames).await.sequence_number, 1);
        engine.inner.wait_for_started(last_sequence as usize).await;
        assert_eq!(engine.inner.in_flight(), SUBSCRIBE_GET_BATCH_LOOKAHEAD);
        assert_eq!(engine.inner.max_in_flight(), SUBSCRIBE_GET_BATCH_LOOKAHEAD);

        // Completions land in reverse order to prove delivery stays sequence
        // ordered and duplicate free through the override path.
        for sequence_number in (2..=last_sequence).rev() {
            engine.inner.release(sequence_number);
        }
        for expected in 2..=last_sequence {
            assert_eq!(
                next_subscribe_frame(&mut frames).await.sequence_number,
                expected
            );
        }
        for sequence_number in 1..=last_sequence {
            assert_eq!(engine.inner.get_count(sequence_number), 1);
        }

        reader.abort();
        let _ = reader.await;
    }

    #[tokio::test]
    async fn replay_lookahead_emits_earliest_error_and_terminates() {
        let engine = Arc::new(GatedLog::default());
        engine.set_batch(1, vec![matching_kv(b"first", b"v1")]);
        engine.set_batch(3, vec![matching_kv(b"later", b"v3")]);
        engine.set_error(2, "batch read failed");
        engine.gate(2);

        let notifier = Arc::new(ManualNotifier::new(3));
        let connect = StreamConnect::new(StreamState::new(engine.clone(), notifier));
        let mut stream = subscribe_stream(&connect, Some(1))
            .await
            .expect("subscribe");

        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(first.sequence_number, 1);
        let mut next = Box::pin(stream.next());
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut next)
                .await
                .is_err(),
            "later successes must wait behind an earlier error",
        );
        engine.wait_for_started(3).await;
        assert_eq!(engine.get_count(3), 1);

        engine.release(2);
        let error = next.await.unwrap().expect_err("stream error");
        assert_eq!(error.code, connectrpc::ErrorCode::Internal);
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn replay_to_live_catch_up_extends_bounded_lookahead() {
        const REPLAY_BOUND: u64 = 4;

        let first_live_bound = REPLAY_BOUND + SUBSCRIBE_GET_BATCH_LOOKAHEAD as u64;
        let second_live_bound = first_live_bound + SUBSCRIBE_GET_BATCH_LOOKAHEAD as u64;
        let engine = Arc::new(GatedLog::default());
        for sequence_number in 1..=second_live_bound {
            engine.set_batch(
                sequence_number,
                vec![matching_kv(b"batch", &[sequence_number as u8])],
            );
        }
        engine.gate(2);
        for sequence_number in (REPLAY_BOUND + 1)..=second_live_bound {
            engine.gate(sequence_number);
        }

        let notifier = Arc::new(ManualNotifier::new(REPLAY_BOUND));
        let connect = StreamConnect::new(StreamState::new(engine.clone(), notifier.clone()));
        let mut stream = subscribe_stream(&connect, Some(1))
            .await
            .expect("subscribe");
        let (sender, mut frames) = tokio::sync::mpsc::unbounded_channel();
        let reader = tokio::spawn(async move {
            while let Some(frame) = stream.next().await {
                if sender.send(frame).is_err() {
                    return;
                }
            }
        });

        assert_eq!(next_subscribe_frame(&mut frames).await.sequence_number, 1);
        engine.wait_for_started(REPLAY_BOUND as usize).await;
        engine.wait_for_gate_waits(2, 1).await;

        notifier.advance(first_live_bound);
        engine.wake(2);
        engine.wait_for_gate_waits(2, 2).await;
        assert_eq!(
            engine.started_sequences(),
            (1..=REPLAY_BOUND).collect::<Vec<_>>()
        );

        engine.release(2);
        for expected in 2..=REPLAY_BOUND {
            assert_eq!(
                next_subscribe_frame(&mut frames).await.sequence_number,
                expected
            );
        }

        engine.wait_for_started(first_live_bound as usize).await;
        assert_eq!(engine.in_flight(), SUBSCRIBE_GET_BATCH_LOOKAHEAD);

        notifier.advance(second_live_bound);
        for sequence_number in ((REPLAY_BOUND + 2)..=first_live_bound).rev() {
            engine.release(sequence_number);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), frames.recv())
                .await
                .is_err(),
            "live batches must remain ordered within the lookahead",
        );
        assert_eq!(engine.started_sequences().len(), first_live_bound as usize);

        engine.release(REPLAY_BOUND + 1);
        for expected in (REPLAY_BOUND + 1)..=first_live_bound {
            assert_eq!(
                next_subscribe_frame(&mut frames).await.sequence_number,
                expected
            );
        }

        engine.wait_for_started(second_live_bound as usize).await;
        assert_eq!(engine.in_flight(), SUBSCRIBE_GET_BATCH_LOOKAHEAD);
        assert_eq!(engine.max_in_flight(), SUBSCRIBE_GET_BATCH_LOOKAHEAD);

        for sequence_number in ((first_live_bound + 2)..=second_live_bound).rev() {
            engine.release(sequence_number);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), frames.recv())
                .await
                .is_err(),
            "batches read past the old frontier must preserve batch order",
        );

        engine.release(first_live_bound + 1);
        for expected in (first_live_bound + 1)..=second_live_bound {
            assert_eq!(
                next_subscribe_frame(&mut frames).await.sequence_number,
                expected
            );
        }

        reader.abort();
        let _ = reader.await;
    }

    #[tokio::test]
    async fn live_lookahead_extends_while_earlier_reads_are_in_flight() {
        let last_sequence = 12u64;
        let engine = Arc::new(GatedLog::default());
        for sequence_number in 3..=last_sequence {
            engine.set_batch(
                sequence_number,
                vec![matching_kv(b"live", &[sequence_number as u8])],
            );
            engine.gate(sequence_number);
        }

        let notifier = Arc::new(ManualNotifier::new(2));
        let connect = StreamConnect::new(StreamState::new(engine.clone(), notifier.clone()));
        let mut stream = subscribe_stream(&connect, None).await.expect("subscribe");
        let (sender, mut frames) = tokio::sync::mpsc::unbounded_channel();
        let reader = tokio::spawn(async move {
            while let Some(frame) = stream.next().await {
                if sender.send(frame).is_err() {
                    return;
                }
            }
        });

        notifier.advance(4);
        engine.wait_for_started(2).await;
        assert_eq!(engine.in_flight(), 2);

        // Reads past the old frontier must start while 3 and 4 are still in
        // flight, rather than after the pre-advance window fully drains.
        notifier.advance(last_sequence);
        engine.wait_for_started(SUBSCRIBE_GET_BATCH_LOOKAHEAD).await;
        assert_eq!(engine.in_flight(), SUBSCRIBE_GET_BATCH_LOOKAHEAD);
        assert_eq!(
            engine.started_sequences(),
            (3..=2 + SUBSCRIBE_GET_BATCH_LOOKAHEAD as u64).collect::<Vec<_>>()
        );

        for sequence_number in 3..=last_sequence {
            engine.release(sequence_number);
        }
        for expected in 3..=last_sequence {
            assert_eq!(
                next_subscribe_frame(&mut frames).await.sequence_number,
                expected
            );
        }
        assert_eq!(engine.max_in_flight(), SUBSCRIBE_GET_BATCH_LOOKAHEAD);

        reader.abort();
        let _ = reader.await;
    }

    #[tokio::test]
    async fn subscribe_past_end_starts_at_the_cursor() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(5);
        for seq in 1..=5 {
            engine.set_batch(seq, Some(vec![matching_kv(b"seed", b"v")]));
        }
        let state = AppState::new(engine.clone());
        let connect = StreamConnect::new(state.clone());
        let mut stream = subscribe_stream(&connect, Some(8))
            .await
            .expect("subscribe");

        // Every published batch matches, so only the cursor keeps 6 and 7 off
        // the stream. It stays silent until the frontier reaches the cursor.
        let publish = |seq: u64| {
            engine.publish_live(
                state.stream.clone(),
                seq,
                vec![matching_kv(b"live", &[seq as u8])],
            )
        };
        publish(6);
        publish(7);
        assert!(futures::poll!(stream.next()).is_pending());
        publish(8);
        publish(9);
        for expected in 8..=9 {
            let frame = tokio::time::timeout(Duration::from_secs(1), stream.next())
                .await
                .expect("stream should yield")
                .expect("frame should exist")
                .expect("frame should be ok");
            assert_eq!(frame.sequence_number, expected);
            assert_eq!(frame.entries.len(), 1);
            assert_eq!(frame.entries[0].value.as_ref(), &[expected as u8]);
        }
    }

    #[tokio::test]
    async fn replay_hole_returns_batch_evicted_error_instead_of_empty_frame() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(3);
        engine.set_oldest_retained(Some(2));
        engine.set_batch(2, Some(vec![matching_kv(b"replay", b"v2")]));

        let state = AppState::new(engine);
        let connect = StreamConnect::new(state);
        let mut stream = subscribe_stream(&connect, Some(2))
            .await
            .expect("subscribe");

        let first = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .expect("stream should yield")
            .expect("first replay frame should exist")
            .expect("first replay frame should be ok");
        assert_eq!(first.sequence_number, 2);
        assert_eq!(first.entries.len(), 1);

        let err = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .expect("stream should yield error")
            .expect("error item should exist")
            .expect_err("replay hole must be surfaced as an error");
        let decoded = decode_connect_error(&err).expect("decode connect error");
        assert_eq!(
            decoded.error_info.expect("error info").reason,
            crate::stream::REASON_BATCH_EVICTED,
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(1), stream.next())
                .await
                .expect("stream should terminate")
                .is_none(),
            "stream must terminate after surfacing the replay hole",
        );
    }

    #[tokio::test]
    async fn replay_with_live_burst_under_capacity_still_delivers_in_order() {
        const REPLAY_BATCHES: u64 = 100;

        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(REPLAY_BATCHES);
        engine.set_oldest_retained(Some(1));
        for seq in 1..=REPLAY_BATCHES {
            engine.set_batch(seq, Some(vec![matching_kv(b"replay", b"v")]));
        }

        let state = AppState::new(engine.clone());
        engine.publish_on_every_get_batch(
            state.stream.clone(),
            REPLAY_BATCHES,
            vec![matching_kv(b"live", b"tail")],
        );

        let connect = StreamConnect::new(state);
        let mut stream = subscribe_stream(&connect, Some(1))
            .await
            .expect("subscribe");
        let mut sequence_numbers = Vec::with_capacity((REPLAY_BATCHES * 2) as usize);
        while sequence_numbers.len() < (REPLAY_BATCHES * 2) as usize {
            let frame = tokio::time::timeout(Duration::from_secs(2), stream.next())
                .await
                .expect("stream should keep yielding")
                .expect("frame should exist")
                .expect("frame should be ok");
            sequence_numbers.push(frame.sequence_number);
        }

        let expected: Vec<u64> = (1..=(REPLAY_BATCHES * 2)).collect();
        assert_eq!(sequence_numbers, expected);
    }

    #[tokio::test]
    async fn replay_large_live_burst_is_paced_by_client_reads() {
        const REPLAY_BATCHES: u64 = 300;

        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(REPLAY_BATCHES);
        engine.set_oldest_retained(Some(1));
        for seq in 1..=REPLAY_BATCHES {
            engine.set_batch(seq, Some(vec![matching_kv(b"replay", b"v")]));
        }

        let state = AppState::new(engine.clone());
        engine.publish_on_every_get_batch(
            state.stream.clone(),
            REPLAY_BATCHES,
            vec![matching_kv(b"live", b"tail")],
        );

        let connect = StreamConnect::new(state);
        let mut stream = subscribe_stream(&connect, Some(1))
            .await
            .expect("subscribe");
        let mut sequence_numbers = Vec::with_capacity((REPLAY_BATCHES * 2) as usize);
        while sequence_numbers.len() < (REPLAY_BATCHES * 2) as usize {
            let frame = tokio::time::timeout(Duration::from_secs(2), stream.next())
                .await
                .expect("stream should keep yielding")
                .expect("frame should exist")
                .expect("frame should be ok");
            sequence_numbers.push(frame.sequence_number);
        }
        let expected: Vec<u64> = (1..=(REPLAY_BATCHES * 2)).collect();
        assert_eq!(sequence_numbers, expected);
    }

    #[tokio::test]
    async fn opening_checkpoint_names_the_safe_resume_cursor() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(5);
        for seq in 1..=5 {
            engine.set_batch(seq, Some(vec![matching_kv(b"seed", b"v")]));
        }
        let connect = StreamConnect::new(AppState::new(engine));

        assert_eq!(checkpoint_of(&connect, None).await, 5);
        assert_eq!(checkpoint_of(&connect, Some(0)).await, 5);
        assert_eq!(checkpoint_of(&connect, Some(1)).await, 0);
        assert_eq!(checkpoint_of(&connect, Some(3)).await, 2);
        assert_eq!(checkpoint_of(&connect, Some(6)).await, 5);
        assert_eq!(checkpoint_of(&connect, Some(15)).await, 14);
    }

    #[tokio::test]
    async fn opening_checkpoint_on_an_empty_log_is_zero() {
        let engine = Arc::new(FakeEngine::default());
        let state = AppState::new(engine.clone());
        let connect = StreamConnect::new(state.clone());
        assert_eq!(checkpoint_of(&connect, None).await, 0);

        let mut stream = subscribe_stream(&connect, None).await.expect("subscribe");
        engine.publish_live(state.stream.clone(), 1, vec![matching_kv(b"hit", b"v")]);
        let frame = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .expect("stream should yield")
            .expect("frame should exist")
            .expect("frame should be ok");
        assert_eq!(frame.sequence_number, 1);
    }

    #[tokio::test]
    async fn opening_checkpoint_precedes_replay_from_an_earlier_cursor() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(3);
        for seq in 1..=3 {
            engine.set_batch(seq, Some(vec![matching_kv(b"seed", &[seq as u8])]));
        }
        let connect = StreamConnect::new(AppState::new(engine));
        let mut stream = subscribe_stream_with_checkpoint(&connect, Some(2))
            .await
            .expect("subscribe");

        let mut observed = Vec::new();
        for _ in 0..3 {
            let frame = stream.next().await.expect("frame").expect("frame ok");
            observed.push((frame.sequence_number, frame.entries.len()));
        }
        assert_eq!(observed, vec![(1, 0), (2, 1), (3, 1)]);
    }

    #[tokio::test(start_paused = true)]
    async fn subscription_ends_with_unavailable_at_its_lifetime() {
        let engine = Arc::new(FakeEngine::default());
        let state = AppState::new(engine.clone()).with_subscription_lifetime(
            SubscriptionLifetime::new(Duration::from_secs(10)).with_jitter(0.0),
        );
        let connect = StreamConnect::new(state.clone());
        let mut stream = subscribe_stream(&connect, None).await.expect("subscribe");

        tokio::time::advance(Duration::from_secs(9)).await;
        engine.publish_live(state.stream.clone(), 1, vec![matching_kv(b"hit", b"v")]);
        let frame = stream.next().await.expect("frame").expect("frame ok");
        assert_eq!(frame.sequence_number, 1);

        let started = tokio::time::Instant::now();
        let error = stream
            .next()
            .await
            .expect("error item")
            .expect_err("lifetime must end the subscription");
        assert_eq!(started.elapsed(), Duration::from_secs(1));
        assert_eq!(error.code, connectrpc::ErrorCode::Unavailable);
        let decoded = decode_connect_error(&error).expect("decode connect error");
        assert_eq!(
            decoded.error_info.expect("error info").reason,
            crate::REASON_SUBSCRIPTION_EXPIRED,
        );
        assert!(stream.next().await.is_none());
    }

    // A client that is cut off before any batch still needs a cursor, or a
    // live-only subscriber could only resume by skipping batches.
    #[tokio::test(start_paused = true)]
    async fn an_already_expired_subscription_still_opens_with_its_checkpoint() {
        let engine = Arc::new(FakeEngine::default());
        engine.set_current_sequence(5);
        for seq in 1..=5 {
            engine.set_batch(seq, Some(vec![matching_kv(b"seed", b"v")]));
        }
        let state = AppState::new(engine)
            .with_subscription_lifetime(SubscriptionLifetime::new(Duration::ZERO));
        let connect = StreamConnect::new(state);

        for (since, checkpoint) in [(None, 5), (Some(0), 5), (Some(2), 1), (Some(8), 7)] {
            let mut stream = subscribe_stream_with_checkpoint(&connect, since)
                .await
                .expect("subscribe");
            let frame = stream.next().await.expect("frame").expect("checkpoint");
            assert_eq!(
                (frame.sequence_number, frame.entries.len()),
                (checkpoint, 0)
            );

            let error = stream
                .next()
                .await
                .expect("error item")
                .expect_err("the lifetime must end the subscription");
            assert_eq!(error.code, connectrpc::ErrorCode::Unavailable);
            assert!(stream.next().await.is_none());
        }
    }
}
