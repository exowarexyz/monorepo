#![allow(clippy::type_complexity)]
//! Store server for ingest/query/prune/retention/stream APIs.
//!
//! Use [`AppState`] with [`connect_stack`] for an all-in-one server, or the narrower
//! state and service constructors when capabilities are served separately.
//!
//! Names with `Ingest` refer to the `log.ingest.v1` service and capability, including its
//! state, budget, and backend error. Names with `Put` refer to that service's single RPC and
//! the adapter pipeline that reads its request.

mod connect;
mod engine;
mod frame;
pub mod ingest;
mod query;
mod range_many;
mod reduce;
mod reduce_many;
mod stream;
mod subscription;
mod validate;

pub use connect::{
    connect_limits, connect_stack, consistency_not_ready_error, ingest_service, prune_service,
    query_service, query_stack, retention_service, stream_service, worker_not_ready_error,
    AppState, IngestState, PruneState, QueryInputCount, QueryState, RetentionState, StreamState,
    MAX_CONNECTRPC_BODY_BYTES, MAX_CONNECTRPC_ELEMENT_MEMORY_BYTES, MAX_CONNECTRPC_MESSAGE_BYTES,
};
pub use engine::{
    FilteredBatch, Ingest, IngestError, Log, LogBatch, Prune, Retention, Sequence, StoreEngine,
};
/// Types used by filtered-batch and matcher APIs, re-exported so backends can
/// use the server API without a version-matched direct SDK dependency.
pub use exoware_sdk::{
    common::kv::v1::Entry,
    kv_codec::Utf8,
    selector::Selector,
    stream_filter::{Filter, StreamFilter},
};
pub use ingest::{
    parser::{decode_entry_with_budget, Field, PutEntryCursor, PutParseError, UnknownBudget},
    service::{PutConfig, PutMiddleware, PutService},
    transport::ShutdownSignal,
    PutError, PutInput,
};
pub use query::{
    AtSequence, Batch, BatchCursor, BatchRequest, Lookup, Query, QueryExtra, QueryResult,
    RangeMode, RangeRow, RangeSpec, VecLookupCursor,
};
pub use reduce::RangeError;
pub use stream::{
    CompiledMatchers, CompiledSelector, InvalidFilter, StreamHub, StreamNotification,
    StreamNotifier,
};
pub use subscription::{
    bound_subscription, BoundedSubscription, SubscriptionLifetime, REASON_SERVER_SHUTDOWN,
    REASON_SUBSCRIPTION_EXPIRED,
};
pub use validate::{
    put_too_large_error, validate_get_many_request, validate_put_count, validate_put_entry,
    validate_range_many_request, validate_reduce_many_request, IngestLimits,
};
