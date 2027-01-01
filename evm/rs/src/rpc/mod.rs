//! Standalone Ethereum JSON-RPC server (HTTP + WebSocket) backed by an Exoware Store.
//!
//! A read-only deployment needs only a [`Reader`], chain [`ExecutionRules`], and [`RpcConfig`].
//! Chains can plug in transaction submission, pending state, txpool inspection, and
//! Ethereum-compatible state proofs (`eth_getProof`) via [`RpcExtensions`]. Unsupported methods
//! return JSON-RPC `-32601`.

mod builder;
mod convert;
mod debug;
pub mod error;
mod eth;
mod filters;
pub(crate) mod limits;
mod listener;
pub mod methods;
pub(crate) mod metrics;
mod params;
mod server;
mod socket;
mod submission;
mod subscriptions;

use crate::{
    blocks::{BlockRef, Loaded},
    execution::{
        simpool::{default_cpus, default_threads, Seat, SimPool},
        ExecutionRules,
    },
    head::{self, Feed, Follower},
    prepared::PreparedBlock,
    reader::{Reader, Snapshot},
    recent::Block,
    rpc::{
        builder::RegisteredMethod,
        error::{
            revert_message, revert_reason_min_bytes, EXECUTION_REVERTED, REVERT_RESPONSE_OVERHEAD,
        },
        filters::Filters,
        limits::{
            weight, Budget, ClientCalls, ClientKey, ClientPermit, Exhausted, PerClient, RateLimiter,
        },
        metrics::{CallGuard, Metrics},
        subscriptions::Notifications,
    },
    state::HistoricalDatabase,
};
use alloy_consensus::{transaction::Recovered, Header, TxEnvelope};
use alloy_eips::{BlockId, BlockNumberOrTag};
use alloy_primitives::{Address, Bytes, B256};
use alloy_rpc_types_eth::{EIP1186AccountProofResponse, Filter, SyncStatus};
use alloy_serde::JsonStorageKey;
pub use builder::{MethodContext, MethodSpec, Override, RpcBuilder, RpcModule};
pub use error::{RpcError, RpcResult};
use futures::future::BoxFuture;
pub use methods::{Builtin, RpcMethod};
pub use params::RpcParams;
use parking_lot::Mutex;
use serde::Serialize;
use std::{
    collections::{BTreeSet, HashMap},
    future::Future,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Once,
    },
    time::{Duration, Instant},
};
pub use submission::{RelayElection, RouteFollower, Submission};
use tokio::{
    sync::{broadcast, OnceCell},
    task::AbortHandle,
};

/// All standard JSON-RPC namespaces supported by the server.
pub const NAMESPACES: [&str; 6] = ["eth", "net", "web3", "txpool", "debug", "trace"];
/// Namespaces recommended for public read-only endpoints (excludes `debug`, `trace`, `txpool`).
pub const PUBLIC_NAMESPACES: [&str; 3] = ["eth", "net", "web3"];

/// Default for [`RpcConfig::recent_block_bytes`].
const DEFAULT_RECENT_BLOCK_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const FALLBACK_ERROR_OVERHEAD: usize = 153;
/// Bytes of a response that are not its list of logs.
const MIN_ARRAY_ENVELOPE: usize = r#"{"jsonrpc":"2.0","id":1,"result":[]}"#.len();

/// Pending and queued transactions returned by a plugged-in txpool provider.
#[derive(Clone, Debug, Default)]
pub struct PoolContent {
    /// Executable pending transactions.
    pub pending: Vec<Recovered<TxEnvelope>>,
    /// Future/queued transactions.
    pub queued: Vec<Recovered<TxEnvelope>>,
}

/// Errors returned by optional [`RpcExtensions`] hooks.
#[derive(Debug, thiserror::Error)]
pub enum ExtensionError {
    /// The extension does not support this method (maps to JSON-RPC `-32601`).
    #[error("method not supported")]
    Unsupported,
    /// Client-visible rejection (for example, invalid nonce or insufficient funds; maps to `-32000`).
    #[error("{0}")]
    Rejected(String),
    /// Upstream backend temporarily unavailable (detail is logged, generic message returned).
    #[error("{0}")]
    Unavailable(String),
    /// A signed transaction may have reached a validator before the reply was lost.
    #[error("transaction {0} admission is unknown")]
    Uncertain(B256),
}

/// Optional hooks allowing an application to plug transaction submission, pending state, txpool,
/// and Ethereum-compatible proofs into [`RpcServer`].
///
/// The default implementation ([`ReadOnlyExtensions`]) leaves every write/proof/txpool hook
/// unsupported so those methods return JSON-RPC `-32601`.
pub trait RpcExtensions: Send + Sync + 'static {
    /// Whether `eth_sendRawTransaction` / `eth_sendRawTransactionSync` are supported.
    ///
    /// The latter hears of new blocks only from [`RpcServer::start_head_task`] or
    /// [`RpcServer::notify_block`]. Without both, it finds only a transaction that is published at
    /// once.
    fn supports_submit(&self) -> bool {
        false
    }

    /// Submits a raw signed EIP-2718 transaction (for example, to a private submission service).
    fn submit_raw_transaction(&self, _raw: Bytes) -> BoxFuture<'_, Result<B256, ExtensionError>> {
        Box::pin(async { Err(ExtensionError::Unsupported) })
    }

    /// Next pending nonce for `address`, used by `eth_getTransactionCount(addr, "pending")`.
    fn pending_nonce(&self, _address: Address) -> Option<u64> {
        None
    }

    /// Looks up a pending (unmined) transaction by hash.
    fn pending_transaction(&self, _hash: B256) -> Option<Recovered<TxEnvelope>> {
        None
    }

    /// Broadcast channel of newly admitted pending transaction hashes (for
    /// `eth_newPendingTransactionFilter` and `eth_subscribe("newPendingTransactions")`).
    fn subscribe_pending(&self) -> Option<broadcast::Receiver<B256>> {
        None
    }

    /// Whether [`Self::pending_transaction`] can supply bodies for hashes from
    /// [`Self::subscribe_pending`] when a subscriber asks for full transactions.
    fn supports_full_pending(&self) -> bool {
        false
    }

    /// `(pending, queued)` counts for `txpool_status`. `None` disables `txpool_status` (`-32601`).
    fn pool_status(&self) -> Option<(u64, u64)> {
        None
    }

    /// Full pool content for `txpool_content` / `txpool_inspect`. `None` disables them (`-32601`).
    fn pool_content(&self) -> Option<PoolContent> {
        None
    }

    /// Per-sender pool content for `txpool_contentFrom`. `None` disables it (`-32601`).
    fn pool_content_from(&self, _address: Address) -> Option<PoolContent> {
        None
    }

    /// Whether `eth_getProof` is supported. Defaults to `false` (returns `-32601` immediately
    /// without parsing params or resolving blocks).
    fn supports_proof(&self) -> bool {
        false
    }

    /// Produces an EIP-1186 Ethereum-compatible account/storage proof at `block`.
    ///
    /// Return [`ExtensionError::Unsupported`] (the default) unless the chain produces
    /// Ethereum-compatible Merkle-Patricia trie proofs; the server responds with `-32601`.
    fn get_proof(
        &self,
        _address: Address,
        _keys: Vec<JsonStorageKey>,
        _block: u64,
    ) -> BoxFuture<'_, Result<EIP1186AccountProofResponse, ExtensionError>> {
        Box::pin(async { Err(ExtensionError::Unsupported) })
    }

    /// Value returned by `eth_syncing` and `eth_subscribe("syncing")`.
    fn sync_status(&self) -> SyncStatus {
        SyncStatus::None
    }

    /// Value returned by `net_peerCount`.
    fn peer_count(&self) -> u64 {
        0
    }

    /// Value returned by `eth_coinbase`. Defaults to the latest block's `beneficiary`.
    fn coinbase(&self, head: &Header) -> Address {
        head.beneficiary
    }
}

/// Default read-only [`RpcExtensions`]: no submission, no txpool, no `eth_getProof`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReadOnlyExtensions;

impl RpcExtensions for ReadOnlyExtensions {}

/// Configuration and operational limits for [`RpcServer`].
#[derive(Clone, Debug)]
pub struct RpcConfig {
    /// Maximum accepted HTTP/WS request body size in bytes.
    pub max_request_bytes: usize,
    /// Maximum serialized JSON-RPC response size in bytes, shared across a batch.
    /// Must fit a refusal with a null ID (157 bytes).
    pub max_response_bytes: usize,
    /// Maximum memory for requests and responses across all clients. Each client gets the
    /// larger of one thirty-second of this limit and `max_response_bytes + 2 * max_request_bytes`,
    /// capped at this limit.
    ///
    /// A request counts for twice its bytes, and for the structure of its JSON, which can take far
    /// more. It takes at most about twice what is counted, except while the text of an error about a
    /// long string is made.
    pub max_inflight_bytes: usize,
    /// Maximum calls per JSON-RPC batch.
    pub max_batch: usize,
    /// Per-client weighted rate limit (cost units/sec); `0` disables rate limiting.
    pub rate_limit_per_sec: u32,
    /// Trust the rightmost `X-Forwarded-For` header entry for client IP attribution.
    pub trust_forwarded_for: bool,
    /// Allowed browser origins for HTTP CORS and WebSocket `Origin` checks (empty or `"*"`
    /// allows any origin; non-browser WebSocket clients without an `Origin` header are allowed).
    pub cors_origins: Vec<String>,
    /// Enabled JSON-RPC namespaces. See [`NAMESPACES`] and [`PUBLIC_NAMESPACES`]. Methods registered
    /// with [`RpcBuilder`] in any other namespace are always served.
    pub namespaces: BTreeSet<String>,
    /// Per-request deadline (enforced on simulations and reads). A request has as long to arrive.
    pub request_timeout: Duration,
    /// Gas cap for `eth_call` / `eth_estimateGas` (further bounded by EIP-7825 per-tx cap). A call
    /// whose values are not in memory may run up to nine times, each time up to this cap.
    pub gas_cap: u64,
    /// Maximum block span for `eth_getLogs` (`0` means unlimited, bounded only by log candidate/result caps).
    pub max_log_blocks: u64,
    /// Maximum logs returned by one `eth_getLogs` call.
    pub max_log_results: usize,
    /// Maximum addresses in one log filter.
    pub max_filter_addresses: usize,
    /// Maximum alternatives per topic slot in one log filter.
    pub max_filter_topics: usize,
    /// Maximum blocks spanned by one `trace_filter` call.
    pub max_trace_blocks: u64,
    /// Idle expiration for installed filters (Geth default: 5 minutes).
    pub filter_timeout: Duration,
    /// Maximum installed filters across all clients.
    pub max_filters: usize,
    /// Maximum installed filters per client.
    pub max_filters_per_client: usize,
    /// Maximum concurrent subscriptions per WebSocket connection.
    pub max_subscriptions: usize,
    /// Maximum concurrent TCP connections (HTTP + WebSocket).
    pub max_connections: usize,
    /// Maximum concurrent TCP connections per client IP. Does not apply with `trust_forwarded_for`,
    /// because all connections then come from the proxy.
    pub max_connections_per_client: usize,
    /// Maximum concurrent WebSocket connections.
    pub max_websockets: usize,
    /// Maximum concurrent WebSocket connections per client IP.
    pub max_websockets_per_client: usize,
    /// Per-WebSocket byte cap applied independently to queued notifications and queued replies. More
    /// wait for room.
    pub ws_buffer_bytes: usize,
    /// WebSocket server ping interval.
    pub ws_ping_interval: Duration,
    /// Idle connection timeout.
    pub idle_timeout: Duration,
    /// Maximum simulations that use the CPU at once. Must be positive. One that waits for
    /// the Store does not count.
    pub max_simulations: usize,
    /// Maximum simulation threads. Each run of a simulation keeps one until it ends, also while it
    /// waits for the Store. A call has none while it reads what a run missed. Never fewer than
    /// `max_simulations`, which needs a thread for each.
    pub max_simulation_threads: usize,
    /// Maximum queued simulations waiting for a thread. A simulation has one of
    /// `max_simulation_threads + max_simulation_queue` places from its first run until it ends, also
    /// while a call reads what a run missed. One that finds no place is refused as busy.
    pub max_simulation_queue: usize,
    /// Maximum simulations one client may have at once. Must be positive. Further ones wait.
    ///
    /// One client has the same part of the queue, and that part of `max_simulations` as places in
    /// the line for a CPU slot, but at least one of each. A client alone uses every free CPU slot.
    /// With others, slots go to the line in order. So a call has no more calls of another client
    /// ahead of it than that client has places, however many calls that client has.
    pub max_simulations_per_client: usize,
    /// Default wait duration for `eth_sendRawTransactionSync` (EIP-7966).
    pub send_sync_timeout: Duration,
    /// Maximum allowed wait duration for `eth_sendRawTransactionSync`.
    pub send_sync_max_timeout: Duration,
    /// Floor for `eth_maxPriorityFeePerGas`.
    pub min_priority_fee: u128,
    /// Time from the end of one check for the newest block to the start of the next. The head task
    /// makes these checks next to its subscription.
    ///
    /// The subscription delivers new blocks at once, but cannot tell that it stalled. While it
    /// does, `latest` can lag by this time and that of a check, which finds the block and loads it.
    /// A check that fails is made again after the same time. At least 50 ms.
    pub head_poll_interval: Duration,
    /// Memory for the rows of recent blocks, in bytes. Requests about these blocks do not read
    /// them from the Store. `0` keeps none. The last 16 blocks that WebSocket clients heard of are
    /// kept apart from this, with their messages.
    pub recent_block_bytes: usize,
    /// Value returned by `web3_clientVersion`.
    pub client_version: String,
}

impl RpcConfig {
    /// Sets `max_simulations` to `cpus`, and the other limits on simulations to match: eight times
    /// as many threads, or 256 if that is less, unless `threads` says how many, but never fewer than
    /// `cpus`, a queue of `cpus`, and a quarter of the threads for one client.
    #[must_use]
    pub fn with_simulations(mut self, cpus: usize, threads: Option<usize>) -> Self {
        let threads = threads.unwrap_or_else(|| default_threads(cpus)).max(cpus);
        self.max_simulations = cpus;
        self.max_simulation_threads = threads;
        self.max_simulation_queue = cpus;
        self.max_simulations_per_client = (threads / 4).max(1);
        self
    }

    /// The part of `limit` that is open to one client.
    fn client_share(&self, limit: usize) -> usize {
        let share = limit.saturating_mul(self.max_simulations_per_client);
        (share / self.max_simulation_threads).clamp(1, limit.max(1))
    }
}

impl Default for RpcConfig {
    fn default() -> Self {
        let config = Self {
            max_request_bytes: 5 * 1024 * 1024,
            max_response_bytes: 25 * 1024 * 1024,
            max_inflight_bytes: 512 * 1024 * 1024,
            max_batch: 100,
            rate_limit_per_sec: 500,
            trust_forwarded_for: false,
            cors_origins: Vec::new(),
            namespaces: PUBLIC_NAMESPACES
                .iter()
                .map(|ns| (*ns).to_owned())
                .collect(),
            request_timeout: Duration::from_secs(30),
            gas_cap: 50_000_000,
            max_log_blocks: 10_000,
            max_log_results: 10_000,
            max_filter_addresses: 256,
            max_filter_topics: 32,
            max_trace_blocks: 100,
            filter_timeout: Duration::from_secs(300),
            max_filters: 10_000,
            max_filters_per_client: 100,
            max_subscriptions: 128,
            max_connections: 4_096,
            max_connections_per_client: 128,
            max_websockets: 2_048,
            max_websockets_per_client: 32,
            ws_buffer_bytes: 1024 * 1024,
            ws_ping_interval: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(120),
            max_simulations: 1,
            max_simulation_threads: 1,
            max_simulation_queue: 1,
            max_simulations_per_client: 1,
            send_sync_timeout: Duration::from_secs(5),
            send_sync_max_timeout: Duration::from_secs(20),
            min_priority_fee: 0,
            head_poll_interval: Duration::from_secs(2),
            recent_block_bytes: DEFAULT_RECENT_BLOCK_BYTES,
            client_version: format!("exoware-evm/v{}", env!("CARGO_PKG_VERSION")),
        };
        config.with_simulations(default_cpus(), None)
    }
}

/// Standalone Ethereum JSON-RPC server backed by an Exoware Store [`Reader`].
///
/// Cheap to clone; all clones share limits, filters, simulation pool, and subscription feeds.
pub struct RpcServer<R: ExecutionRules, X: RpcExtensions = ReadOnlyExtensions> {
    pub(crate) inner: Arc<Inner<R, X>>,
}

impl<R: ExecutionRules, X: RpcExtensions> Clone for RpcServer<R, X> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<R: ExecutionRules, X: RpcExtensions> std::fmt::Debug for RpcServer<R, X> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpcServer")
            .field("chain_id", &self.inner.rules.chain_id())
            .finish_non_exhaustive()
    }
}

impl<R: ExecutionRules> RpcServer<R, ReadOnlyExtensions> {
    /// Creates a read-only JSON-RPC server over `reader`, `rules`, and `config`.
    ///
    /// # Panics
    ///
    /// Panics under the same conditions as [`Self::with_extensions`].
    pub fn new(reader: Reader, rules: R, config: RpcConfig) -> Self {
        Self::with_extensions(reader, rules, ReadOnlyExtensions, config)
    }
}

impl<R: ExecutionRules, X: RpcExtensions> RpcServer<R, X> {
    /// Starts an [`RpcBuilder`] to optionally override built-in JSON-RPC methods or register
    /// custom methods before building the server.
    ///
    /// Use [`Self::new`] or [`Self::with_extensions`] directly if no method overrides or custom
    /// methods are needed.
    ///
    /// # Panics
    ///
    /// Panics if `reader.chain().chain_id != rules.chain_id()`.
    #[track_caller]
    pub fn builder(reader: Reader, rules: R, extensions: X, config: RpcConfig) -> RpcBuilder<R, X> {
        RpcBuilder::new(reader, rules, extensions, config)
    }

    /// Creates a JSON-RPC server with custom [`RpcExtensions`].
    ///
    /// The server holds the published head and recent blocks of its own, not shared with `reader`,
    /// once its head task runs. See [`Self::start_head_task`].
    ///
    /// # Panics
    ///
    /// Panics if the chain IDs differ or the limits violate [`RpcBuilder::build`]'s requirements.
    pub fn with_extensions(reader: Reader, rules: R, extensions: X, config: RpcConfig) -> Self {
        Self::builder(reader, rules, extensions, config).build()
    }

    /// Underlying [`Reader`]. While the head task runs, it answers at the head the server holds.
    pub fn reader(&self) -> &Reader {
        &self.inner.reader
    }

    /// Tells the server of a block that this process has just published, so that it need not wait
    /// for the Store to report it, or read it back.
    ///
    /// `sequence` is the Store write that committed the block's `HEAD` row, or a later one. All of
    /// the block's rows, and all blocks before it, must be committed by then. When this returns,
    /// requests answer at the block, and WebSocket clients are being told. Safe to call for a block
    /// that the server already has.
    ///
    /// A block becomes the head in memory only once the server knows the first available block, from
    /// the Store or from block 0. Until then requests look the head up in the Store, and WebSocket
    /// clients may hear of the block only when the Store reports it.
    ///
    /// Without the head task, WebSocket clients hear only of blocks notified in order without gaps.
    pub fn notify_block(&self, block: &PreparedBlock, sequence: u64) {
        let inner = &self.inner;
        match Block::prepared(block) {
            Ok(block) => {
                let block = Loaded::Whole(Arc::new(block));
                head::install(&inner.reader, &inner.feed, sequence, block);
            }
            // Only a wrong row encoding gets here. The block is still in the Store.
            Err(err) => {
                tracing::error!(%err, number = block.number(), "a prepared block is malformed");
            }
        }
    }

    /// Starts the task that holds the published head and recent blocks in memory, and feeds
    /// WebSocket `newHeads` and `logs` subscriptions.
    ///
    /// Without it, every request looks up the head in the Store first. Does nothing if the task
    /// already runs. [`Self::bind`] calls this. Call it yourself when you mount [`Self::router`],
    /// and wait for [`Self::ready`] before you serve. The task stops when the last clone of the
    /// server is dropped.
    ///
    /// # Panics
    ///
    /// Panics if called outside a Tokio runtime.
    pub fn start_head_task(&self) {
        let inner = &self.inner;
        let mut task = inner.head_task.lock();
        if task.as_ref().is_some_and(|task| !task.is_finished()) {
            return;
        }
        let follower = Follower::new(
            inner.reader.clone(),
            Arc::clone(&inner.feed),
            inner.config.head_poll_interval,
        );
        *task = Some(tokio::spawn(follower.run()).abort_handle());
    }
}

pub(crate) struct Inner<R: ExecutionRules, X: RpcExtensions> {
    pub(crate) reader: Reader,
    pub(crate) rules: Arc<R>,
    pub(crate) extensions: Arc<X>,
    pub(crate) config: RpcConfig,
    pub(crate) filters: Filters,
    pub(crate) limiter: RateLimiter,
    pub(crate) in_flight: Arc<PerClient>,
    pub(crate) connections: Arc<PerClient>,
    pub(crate) websockets: Arc<PerClient>,
    pub(crate) notifications: Notifications,
    pub(crate) health_cache: Mutex<Option<(Instant, Option<u64>)>>,
    /// Runs when a request has no address of its client.
    pub(crate) no_address: Once,
    pub(crate) custom_methods: HashMap<&'static str, RegisteredMethod<R, X>>,
    simulations: SimPool,
    simulating: Arc<ClientCalls>,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) feed: Arc<Feed>,
    head_task: Mutex<Option<AbortHandle>>,
}

impl<R: ExecutionRules, X: RpcExtensions> Drop for Inner<R, X> {
    fn drop(&mut self) {
        if let Some(task) = self.head_task.get_mut().take() {
            task.abort();
        }
    }
}

pub(crate) const fn fallback_bytes(id_len: usize) -> usize {
    FALLBACK_ERROR_OVERHEAD.saturating_add(id_len)
}

pub(crate) fn error_response(id: &str, error: &RpcError) -> String {
    let error = serde_json::to_string(error)
        .unwrap_or_else(|_| r#"{"code":-32603,"message":"internal error"}"#.into());
    format!(r#"{{"jsonrpc":"2.0","id":{id},"error":{error}}}"#)
}

#[derive(Debug)]
pub(crate) struct Slot {
    budget: Arc<Budget>,
    reserved: Arc<AtomicUsize>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let leftover = self.reserved.swap(0, Ordering::AcqRel);
        if leftover > 0 {
            self.budget.give_back(leftover);
        }
    }
}

/// Held from the first simulation read until the last worker exits.
struct Admission {
    permit: Option<ClientPermit>,
    _counted: CallGuard,
}

#[derive(Clone, Debug)]
pub(crate) struct Request {
    pub(crate) client: Option<ClientKey>,
    pub(crate) deadline: Instant,
    pub(crate) budget: Arc<Budget>,
    /// Store requests made for this request so far.
    pub(crate) store_requests: Arc<AtomicU64>,
    id: Option<Arc<str>>,
    fallback: usize,
    reserved: Arc<AtomicUsize>,
    /// See [`Inner::snapshot`]. Shared by the clones of one request, but not by those of a batch.
    snapshot: Arc<OnceCell<Option<Snapshot>>>,
}

#[derive(Debug)]
pub(crate) struct Payload(pub(crate) String);

impl Request {
    async fn within_deadline<T>(&self, work: impl Future<Output = RpcResult<T>>) -> RpcResult<T> {
        tokio::time::timeout_at(self.deadline.into(), work)
            .await
            .map_err(|_| RpcError::timed_out())?
    }

    pub(crate) fn new(client: Option<ClientKey>, deadline: Instant, budget: Arc<Budget>) -> Self {
        Self {
            client,
            deadline,
            budget,
            store_requests: Arc::default(),
            id: None,
            fallback: 0,
            reserved: Arc::new(AtomicUsize::new(0)),
            snapshot: Arc::default(),
        }
    }

    pub(crate) fn reserve(&self, id: Option<Arc<str>>) -> Result<(Self, Slot), Exhausted> {
        let fallback = id.as_deref().map_or(0, |id| fallback_bytes(id.len()));
        if fallback > 0 {
            self.budget.take(fallback)?;
        }
        let reserved = Arc::new(AtomicUsize::new(fallback));
        let slot = Slot {
            budget: Arc::clone(&self.budget),
            reserved: Arc::clone(&reserved),
        };
        let req = Self {
            id,
            fallback,
            reserved,
            snapshot: Arc::default(),
            store_requests: Arc::default(),
            ..self.clone()
        };
        Ok((req, slot))
    }

    fn id_str(&self) -> &str {
        self.id.as_deref().unwrap_or("null")
    }

    pub(crate) const fn is_notification(&self) -> bool {
        self.id.is_none()
    }

    pub(crate) fn remaining(&self) -> usize {
        self.budget
            .remaining()
            .saturating_add(self.reserved.load(Ordering::Acquire))
    }

    /// How many elements of `bytes` each, with a comma, fit in the reply as a list.
    pub(crate) fn room_for(&self, bytes: usize) -> usize {
        let envelope = self.prefix().len().saturating_add("[]}".len());
        self.remaining().saturating_sub(envelope) / bytes
    }

    pub(crate) fn reverted(&self, output: &Bytes) -> RpcError {
        if self.is_notification() {
            return RpcError::new(EXECUTION_REVERTED, "execution reverted");
        }
        let min_reason = revert_reason_min_bytes(output);
        let reason_extra = if min_reason > 0 {
            min_reason.saturating_add(2)
        } else {
            0
        };
        let needed = REVERT_RESPONSE_OVERHEAD
            .saturating_add(self.id_str().len())
            .saturating_add(output.len().saturating_mul(2))
            .saturating_add(reason_extra);
        if let Err(err) = self.reserve_total(needed) {
            return err;
        }
        RpcError::reverted(output)
    }

    pub(crate) fn revert_message(&self, output: &Bytes) -> RpcResult<String> {
        if self.is_notification() {
            return Ok("execution reverted".to_owned());
        }
        let min_reason = revert_reason_min_bytes(output);
        if min_reason > 0 {
            let needed = self
                .prefix()
                .len()
                .saturating_add(min_reason)
                .saturating_add(20);
            self.reserve_total(needed)?;
        }
        Ok(revert_message(output))
    }

    fn prefix(&self) -> String {
        format!(r#"{{"jsonrpc":"2.0","id":{},"result":"#, self.id_str())
    }

    pub(crate) fn reserve_for_result(&self, result_bytes: usize) -> RpcResult<()> {
        if self.is_notification() {
            return Ok(());
        }
        let needed = self
            .prefix()
            .len()
            .saturating_add(result_bytes)
            .saturating_add(1);
        self.reserve_total(needed)
    }

    pub(crate) fn reserve_for_error(&self, error: &RpcError) -> RpcResult<()> {
        if self.is_notification() {
            return Ok(());
        }
        let prefix_len = format!(r#"{{"jsonrpc":"2.0","id":{},"error":"#, self.id_str()).len();
        let error_len = serde_json::to_vec(error).map_err(RpcError::internal)?.len();
        let needed = prefix_len.saturating_add(error_len).saturating_add(1);
        self.reserve_total(needed)
    }

    pub(crate) fn error_fits_reserved(&self, error: &RpcError) -> bool {
        if self.is_notification() {
            return true;
        }
        let Ok(error_len) = serde_json::to_vec(error).map(|v| v.len()) else {
            return false;
        };
        let prefix_len = format!(r#"{{"jsonrpc":"2.0","id":{},"error":"#, self.id_str()).len();
        let needed = prefix_len.saturating_add(error_len).saturating_add(1);
        needed <= self.reserved.load(Ordering::Acquire)
    }

    fn reserve_total(&self, needed: usize) -> RpcResult<()> {
        let current = self.reserved.load(Ordering::Acquire);
        let extra = needed.saturating_sub(current);
        if extra > 0 {
            self.budget.take(extra)?;
            self.reserved.fetch_add(extra, Ordering::AcqRel);
        }
        Ok(())
    }

    pub(crate) fn result<T: Serialize + ?Sized>(&self, value: &T) -> RpcResult<Payload> {
        let credit = self.reserved.swap(0, Ordering::AcqRel);
        match self
            .budget
            .encode_with_credit(&self.prefix(), value, "}", credit)
        {
            Ok((text, leftover)) => {
                if leftover > 0 {
                    self.reserved.fetch_add(leftover, Ordering::AcqRel);
                }
                Ok(Payload(text))
            }
            Err(err) => {
                if credit > 0 {
                    self.reserved.fetch_add(credit, Ordering::AcqRel);
                }
                Err(err)
            }
        }
    }

    /// Encodes the answer `error`. If the budget has no room for it, the answer is the error for
    /// that, which is returned too.
    pub(crate) fn error(&self, error: &RpcError) -> (String, Option<RpcError>) {
        let credit = self.reserved.swap(0, Ordering::AcqRel);
        let prefix = format!(r#"{{"jsonrpc":"2.0","id":{},"error":"#, self.id_str());
        match self.budget.encode_with_credit(&prefix, error, "}", credit) {
            Ok((text, leftover)) => {
                if leftover > 0 {
                    self.reserved.fetch_add(leftover, Ordering::AcqRel);
                }
                (text, None)
            }
            Err(fallback_err) => {
                let text = error_response(self.id_str(), &fallback_err);
                if let Some(shortfall) = text.len().checked_sub(credit) {
                    if shortfall > 0 {
                        let _ = self.budget.take(shortfall);
                    }
                } else {
                    let leftover = credit.saturating_sub(text.len());
                    if leftover > 0 {
                        self.reserved.fetch_add(leftover, Ordering::AcqRel);
                    }
                }
                (text, Some(fallback_err))
            }
        }
    }

    pub(crate) fn discard_payload(&self, len: usize) {
        let current = self.reserved.load(Ordering::Acquire);
        let restore = self.fallback.saturating_sub(current).min(len);
        if restore > 0 {
            self.reserved.fetch_add(restore, Ordering::AcqRel);
        }
        let excess = len.saturating_sub(restore);
        if excess > 0 {
            self.budget.give_back(excess);
        }
    }

    pub(crate) fn elements(&self) -> RpcResult<Elements> {
        let credit = self.reserved.swap(0, Ordering::AcqRel);
        let mut out = self.prefix();
        out.push('[');
        let extra = out.len().saturating_sub(credit);
        if extra > 0 {
            if let Err(cause) = self.budget.take(extra) {
                if credit > 0 {
                    self.reserved.fetch_add(credit, Ordering::AcqRel);
                }
                return Err(cause.into());
            }
        }
        Ok(Elements {
            budget: Arc::clone(&self.budget),
            reserved: Arc::clone(&self.reserved),
            credit,
            out,
            empty: true,
        })
    }
}

#[derive(Debug)]
pub(crate) struct Elements {
    budget: Arc<Budget>,
    reserved: Arc<AtomicUsize>,
    credit: usize,
    out: String,
    empty: bool,
}

impl Elements {
    pub(crate) fn push<T: Serialize + ?Sized>(&mut self, value: &T) -> RpcResult<()> {
        let separator = if self.empty { "" } else { "," };
        let unused_credit = self.credit.saturating_sub(self.out.len());
        let (encoded, _) = self
            .budget
            .encode_with_credit(separator, value, "", unused_credit)?;
        self.out.push_str(&encoded);
        self.empty = false;
        Ok(())
    }

    pub(crate) fn remaining(&self) -> usize {
        self.budget
            .remaining()
            .saturating_add(self.credit.saturating_sub(self.out.len()))
    }

    pub(crate) fn finish(mut self) -> RpcResult<Payload> {
        let unused_credit = self.credit.saturating_sub(self.out.len());
        let extra = 2usize.saturating_sub(unused_credit);
        if extra > 0 {
            self.budget.take(extra)?;
        }
        let mut out = std::mem::take(&mut self.out);
        out.push_str("]}");
        let leftover = self.credit.saturating_sub(out.len());
        self.credit = 0;
        if leftover > 0 {
            self.reserved.fetch_add(leftover, Ordering::AcqRel);
        }
        Ok(Payload(out))
    }
}

impl Drop for Elements {
    fn drop(&mut self) {
        let excess = self.out.len().saturating_sub(self.credit);
        if excess > 0 {
            self.budget.give_back(excess);
        }
        if self.credit > 0 {
            self.reserved.fetch_add(self.credit, Ordering::AcqRel);
        }
    }
}

impl<R: ExecutionRules, X: RpcExtensions> Inner<R, X> {
    pub(crate) fn with_methods(
        reader: Reader,
        rules: R,
        extensions: X,
        mut config: RpcConfig,
        custom_methods: HashMap<&'static str, RegisteredMethod<R, X>>,
    ) -> Self {
        assert!(
            config.max_response_bytes >= fallback_bytes("null".len()),
            "max_response_bytes must fit a refusal with a null ID"
        );
        assert!(
            config.max_simulations > 0,
            "max_simulations must be positive"
        );
        assert!(
            config.max_simulations_per_client > 0,
            "max_simulations_per_client must be positive"
        );
        let min_per_client_inflight = config
            .max_response_bytes
            .saturating_add(config.max_request_bytes.saturating_mul(2));
        config.max_simulation_threads = config.max_simulation_threads.max(config.max_simulations);
        let log_bytes = config.max_response_bytes - MIN_ARRAY_ENVELOPE;
        let reader = reader
            .with_log_limits(config.max_log_results, log_bytes)
            .with_read_timeout(config.request_timeout)
            .with_memory(config.recent_block_bytes);
        let metrics = Arc::new(Metrics::new(custom_methods.keys().copied()));
        Self {
            reader,
            rules: Arc::new(rules),
            extensions: Arc::new(extensions),
            filters: Filters::new(
                config.max_filters,
                config.max_filters_per_client,
                config.filter_timeout,
            ),
            limiter: RateLimiter::new(config.rate_limit_per_sec),
            in_flight: PerClient::in_flight(config.max_inflight_bytes, min_per_client_inflight),
            connections: PerClient::new(
                if config.trust_forwarded_for {
                    usize::MAX
                } else {
                    config.max_connections_per_client
                },
                config.max_connections,
            ),
            websockets: PerClient::new(config.max_websockets_per_client, config.max_websockets),
            notifications: Notifications::default(),
            health_cache: Mutex::new(None),
            no_address: Once::new(),
            custom_methods,
            simulations: SimPool::new(
                config.max_simulations,
                config.max_simulation_threads,
                config.max_simulation_queue,
            ),
            simulating: ClientCalls::new(
                config.max_simulations_per_client,
                config.client_share(config.max_simulation_queue),
                config.client_share(config.max_simulations),
            ),
            metrics,
            feed: Arc::default(),
            head_task: Mutex::new(None),
            config,
        }
    }

    pub(crate) fn method_cost(&self, method: &str) -> u32 {
        self.custom_methods
            .get(method)
            .map_or_else(|| weight(method), |entry| entry.cost)
    }

    pub(crate) fn serves(&self, method: &str) -> bool {
        let namespace = method.split_once('_').map_or(method, |(ns, _)| ns);
        !NAMESPACES.contains(&namespace) || self.config.namespaces.contains(namespace)
    }

    pub(crate) fn check_filter(&self, filter: &Filter) -> RpcResult<()> {
        filters::check_size(
            filter,
            self.config.max_filter_addresses,
            self.config.max_filter_topics,
        )
    }

    /// The snapshot that all reads of `request` go through. The first call fixes its head. `None` if
    /// no block was published then.
    pub(crate) async fn snapshot(&self, request: &Request) -> RpcResult<Option<Snapshot>> {
        let snapshot = request
            .snapshot
            .get_or_try_init(|| self.new_snapshot(request));
        Ok(snapshot.await?.clone())
    }

    /// A snapshot at the newest head. Counts its Store requests for `request`, but does not fix the
    /// head of it.
    pub(crate) async fn new_snapshot(&self, request: &Request) -> RpcResult<Option<Snapshot>> {
        let requests = Arc::clone(&request.store_requests);
        Ok(self.reader.snapshot_counted(requests).await?)
    }

    /// Finds the block `id` names at `snapshot`, without reading it. A number above the head finds
    /// nothing. One before the first available block fails when the block or its state is read. A hash
    /// may turn out not to be that of the published block.
    pub(crate) async fn locate(
        &self,
        snapshot: &Snapshot,
        id: BlockId,
    ) -> RpcResult<Option<BlockRef>> {
        match id {
            BlockId::Hash(hash) => Ok(snapshot.find_block(hash.block_hash).await?),
            BlockId::Number(tag) => {
                let number = height(snapshot, tag);
                Ok((number <= snapshot.head().number).then(|| number.into()))
            }
        }
    }

    /// Opens the state after block `id` without reading the block.
    pub(crate) async fn state_at(
        &self,
        request: &Request,
        id: BlockId,
    ) -> RpcResult<(u64, HistoricalDatabase)> {
        let not_found = || unknown_block(id);
        let snapshot = self.snapshot(request).await?.ok_or_else(not_found)?;
        let at = self.locate(&snapshot, id).await?.ok_or_else(not_found)?;
        if !snapshot.is_published(at).await? {
            return Err(not_found());
        }
        Ok((at.number(), snapshot.at(at.number())?))
    }

    /// Wait before fetching a block to replay or the state for a call.
    async fn admit(&self, request: &Request) -> RpcResult<Admission> {
        let counted = self.metrics.call();
        let permit = request
            .within_deadline(self.simulating.acquire(request.client))
            .await?;
        Ok(Admission {
            permit,
            _counted: counted,
        })
    }

    /// Runs an admitted job with what `prepare` reads.
    async fn simulate<C, T>(
        &self,
        request: &Request,
        admission: Admission,
        prepare: impl Future<Output = RpcResult<C>>,
        job: impl FnOnce(&Request, C, Seat) -> RpcResult<T> + Send + 'static,
    ) -> RpcResult<T>
    where
        C: Send + 'static,
        T: Send + 'static,
    {
        let ready = request.within_deadline(prepare).await?;
        let share = admission.permit.as_ref().map(ClientPermit::share);
        let (deadline, request) = (request.deadline, request.clone());
        let job = move |seat| {
            // Held until the thread is done, even if nobody waits for the result any more.
            let _held = admission;
            job(&request, ready, seat)
        };
        self.simulations.run(None, share, deadline, job).await
    }
}

/// Number of the block that `tag` names at `snapshot`. A number names itself, and may be above the
/// head or before the first available block.
pub(crate) fn height(snapshot: &Snapshot, tag: BlockNumberOrTag) -> u64 {
    match tag {
        BlockNumberOrTag::Number(number) => number,
        BlockNumberOrTag::Earliest => snapshot.head().first,
        BlockNumberOrTag::Latest
        | BlockNumberOrTag::Safe
        | BlockNumberOrTag::Finalized
        | BlockNumberOrTag::Pending => snapshot.head().number,
    }
}

pub(crate) fn unknown_block(id: BlockId) -> RpcError {
    RpcError::server(match id {
        BlockId::Hash(hash) => format!("block {} not found", hash.block_hash),
        BlockId::Number(BlockNumberOrTag::Number(number)) => format!("block {number} not found"),
        BlockId::Number(_) => "block not found".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ChainIdentity, ForkSchedule, StandardEvmRules};
    use exoware_sdk::StoreClient;

    /// A server whose Store does not answer.
    pub(super) fn server(config: RpcConfig) -> RpcServer<StandardEvmRules> {
        let store = StoreClient::new("http://127.0.0.1:1").unprefixed();
        let reader = Reader::from_store(store, ChainIdentity::new(1, B256::ZERO));
        RpcServer::new(
            reader,
            StandardEvmRules::new(1, ForkSchedule::osaka()),
            config,
        )
    }

    /// Eight threads for each CPU slot, at most 256. One client may have a quarter of the threads,
    /// and the same part of the queue and of the line for a CPU slot, but one place in each.
    #[test]
    fn the_limits_on_simulations_follow_the_cpu_limit() {
        let limits = |cpus| {
            let config = RpcConfig::default().with_simulations(cpus, None);
            (
                config.max_simulation_threads,
                config.max_simulation_queue,
                config.max_simulations_per_client,
                config.client_share(config.max_simulation_queue),
                config.client_share(config.max_simulations),
            )
        };
        assert_eq!(limits(2), (16, 2, 4, 1, 1));
        assert_eq!(limits(4), (32, 4, 8, 1, 1));
        assert_eq!(limits(8), (64, 8, 16, 2, 2));
        assert_eq!(limits(32), (256, 32, 64, 8, 8));
        assert_eq!(limits(64), (256, 64, 64, 16, 16));

        // A client that may fill the threads may fill the rest too.
        let config = RpcConfig {
            max_simulations_per_client: 100,
            ..RpcConfig::default().with_simulations(4, Some(10))
        };
        assert_eq!(config.max_simulation_threads, 10);
        assert_eq!(config.client_share(4), 4);

        // Every CPU slot has a thread, and one client gets a quarter of these.
        let config = RpcConfig::default().with_simulations(16, Some(4));
        assert_eq!(config.max_simulation_threads, 16);
        assert_eq!(config.max_simulations_per_client, 4);
        assert_eq!(config.client_share(16), 4);
    }

    /// A small global budget takes precedence over the default per-client allowance.
    #[tokio::test]
    async fn configured_limits_are_not_raised() {
        let max = 1024 * 1024;
        let server = server(RpcConfig {
            max_inflight_bytes: max,
            max_response_bytes: 256,
            client_version: "x".repeat(256),
            max_websockets: 0,
            max_simulation_queue: 0,
            ..RpcConfig::default()
        });
        assert!(server.inner.in_flight.hold(None, max).is_ok());
        assert!(server.inner.in_flight.hold(None, max + 1).is_err());
        assert!(server.inner.websockets.hold(None, 1).is_err());
        assert_eq!(server.inner.config.max_simulation_queue, 0);

        // The version string fits only if the server raises the response limit.
        let request = br#"{"jsonrpc":"2.0","id":1,"method":"web3_clientVersion"}"#;
        let reply = server.handle(request).await.unwrap();
        assert!(reply.len() <= 256);
        let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply["error"]["code"], -32005);
    }

    /// A simulation needs a thread to use a CPU slot.
    #[tokio::test]
    async fn every_cpu_slot_has_a_thread() {
        let server = server(RpcConfig {
            max_simulations: 64,
            max_simulation_threads: 16,
            ..RpcConfig::default()
        });
        assert_eq!(server.inner.config.max_simulation_threads, 64);
    }
}
