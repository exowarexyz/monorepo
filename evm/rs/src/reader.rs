//! Publication-gated, chain-verified EVM history reader backed by an Exoware Store.
//!
//! Every read verifies `META/chain` against the configured [`ChainIdentity`] and
//! [`FORMAT_VERSION`].
//!
//! A request first learns the published head, then makes every read as a `Snapshot` at that head:
//!
//! ```text
//! request      head           read 1           read 2           ...
//!              block 500,     blocks <= 500    blocks <= 500
//!              write 105      replica >= 105   replica >= 105
//! ```
//!
//! Rows of block 501 are above every range, so a block that is half written or published meanwhile
//! is invisible. Published rows never change, so all reads agree.
//!
//! The head comes from memory while a server's head task runs, and from the Store otherwise. The
//! reads after it are the same.
//!
//! # The first available block
//!
//! A chain can start from the state after some block `S`. The lowest `HEAD` row is then that of block
//! `S + 1`, and nothing is ever published below it. It is found together with the first head, and
//! remembered:
//!
//! ```text
//! block        0 ........ S | S + 1 ........ head | head + 1 ...
//! has a HEAD   no           | yes                 | not yet
//! a query      BeforeFirst  | is answered         | finds nothing, or NotAvailable
//! ```
//!
//! The state rows of the start are below `S + 1`, so a range that reads state below it would find them
//! and return the values after `S` for any earlier block. `Snapshot::has` refuses such a query. Only a
//! replay of block `S + 1` reads the state after `S`, with `Snapshot::at_parent`.

use crate::{
    blocks::Rows,
    execution::call::{CallMemory, CallReads},
    head::{Head, Memory},
    logs::{self, LogMemory, DEFAULT_LOG_MEMORY_BYTES},
    metrics::Lookups,
    schema::{self, Key, Malformed, FORMAT_VERSION},
    state::HistoricalDatabase,
    store::{ConnectError, Store, StoreConfig},
    types::{ChainIdentity, HeaderRecord},
};
use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_rpc_types_eth::{Filter, Log};
use evm2::evm::AccountInfo;
use exoware_sdk::{
    limits::{MAX_GET_MANY_KEYS, MAX_RANGE_MANY_RANGES},
    ClientError, PrefixedStoreClient, RangeManyRange, RangeMode,
};
use foldhash::{HashMap, HashMapExt as _};
use futures::{stream, TryStreamExt as _};
use lru::LruCache;
use parking_lot::Mutex;
use std::{
    net::IpAddr,
    num::NonZeroUsize,
    sync::{atomic::AtomicU64, Arc},
    time::Duration,
};
use tokio::time::Instant;

/// Default bytes of contract code that one [`Reader`] keeps in memory.
pub const DEFAULT_CODE_CACHE_BYTES: usize = 256 * 1024 * 1024;
const HASH_CACHE_CAP: NonZeroUsize = NonZeroUsize::MIN.saturating_add(16_383);
/// Keys that are always read in one request. See [`Snapshot::stream_keys`].
const SPLIT_KEYS: usize = 64;

/// Result of checking the Store's `META/chain` marker against the expected [`ChainIdentity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainMatch {
    /// The Store holds the expected chain.
    Matched,
    /// The Store has no chain marker yet (uninitialized).
    Uninitialized,
}

/// Errors returned by [`Reader`] and [`HistoricalDatabase`].
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    /// The Store (under this key prefix) holds another chain.
    #[error(
        "the store holds chain {found_chain} (genesis {found_genesis}), \
         not chain {chain} (genesis {genesis}); use an empty store or another key prefix"
    )]
    ChainMismatch {
        /// Expected EIP-155 chain ID.
        chain: u64,
        /// Expected genesis fingerprint.
        genesis: B256,
        /// Chain ID found in the Store.
        found_chain: u64,
        /// Genesis fingerprint found in the Store.
        found_genesis: B256,
    },
    /// The Store (under this key prefix) holds rows of another format version.
    #[error(
        "the store holds rows of format version {found}, but this build supports only version \
         {supported}"
    )]
    VersionMismatch {
        /// Format version found in the Store.
        found: u8,
        /// [`FORMAT_VERSION`] of this build.
        supported: u8,
    },
    /// The requested block is above the published cursor (or nothing is published yet).
    #[error(
        "state not available for block {block}{}",
        published.map_or_else(String::new, |p| format!(" (published up to {p})"))
    )]
    NotAvailable {
        /// Requested block height.
        block: u64,
        /// Highest published block observed, if any.
        published: Option<u64>,
    },
    /// The requested block, or the state after it, is from before the first block that the Store
    /// has. The chain was started from a later state.
    #[error(
        "pruned history unavailable: block {block} is before the first available block {first}"
    )]
    BeforeFirst {
        /// Requested block height.
        block: u64,
        /// Lowest published block.
        first: u64,
    },
    /// Log query matched more results than allowed.
    #[error("query returns more than {max} logs")]
    TooManyResults {
        /// Configured result cap.
        max: usize,
    },
    /// Log query matched more bytes than allowed, or needs more memory than it may ever hold.
    #[error("query returns more than {max} bytes of logs; narrow the block range or the filter")]
    TooManyBytes {
        /// Configured byte cap.
        max: usize,
    },
    /// Log query read [`MAX_LOG_CANDIDATES`](crate::MAX_LOG_CANDIDATES) logs, and there are more.
    #[error(
        "query has to read more than {max} logs to filter them; narrow the block range or the filter"
    )]
    QueryTooBroad {
        /// Most logs a query may read.
        max: usize,
    },
    /// Other log queries hold the memory that this one needs. It may succeed later.
    #[error("server busy: too many log bytes in flight (limit {max}); retry")]
    InFlight {
        /// Bytes that all log queries together may hold, or those of one client if its own
        /// queries hold them.
        max: usize,
    },
    /// Referenced contract bytecode is missing from the Store.
    #[error("code {0} is missing from history")]
    MissingCode(B256),
    /// A row returned by the Store failed schema decoding or integrity verification.
    #[error("malformed store row: {0}")]
    Malformed(#[from] Malformed),
    /// Underlying Exoware Store client error.
    #[error("exoware store: {0}")]
    Store(#[from] ClientError),
    /// Store URL rejected by [`Reader::check_transport`].
    #[error("store URL is not acceptable: {0}")]
    Transport(String),
}

impl ReadError {
    /// Whether the failure is a query-limit rejection where narrowing the query may succeed.
    pub const fn is_limit(&self) -> bool {
        matches!(
            self,
            Self::TooManyResults { .. } | Self::TooManyBytes { .. } | Self::QueryTooBroad { .. }
        )
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct LogLimits {
    pub(crate) results: usize,
    pub(crate) bytes: usize,
}

/// Contract code by hash, up to a number of bytes. What was not used for longest leaves first.
#[derive(Debug)]
struct CodeCache {
    codes: LruCache<B256, Bytes>,
    used: usize,
    limit: usize,
}

impl CodeCache {
    /// About what an entry takes besides its code.
    const ENTRY: usize = 128;

    fn new(limit: usize) -> Self {
        Self {
            codes: LruCache::unbounded(),
            used: 0,
            limit,
        }
    }

    fn size(code: &Bytes) -> usize {
        Self::ENTRY + code.len()
    }

    /// Adds code, unless it alone is over the limit. `code` must not be part of a larger buffer.
    fn put(&mut self, hash: B256, code: Bytes) {
        let size = Self::size(&code);
        if size > self.limit {
            return;
        }
        self.used += size;
        if let Some(old) = self.codes.put(hash, code) {
            self.used -= Self::size(&old);
        }
        while self.used > self.limit {
            let Some((_, oldest)) = self.codes.pop_lru() else {
                return;
            };
            self.used -= Self::size(&oldest);
        }
    }
}

#[derive(Debug)]
struct Caches {
    code: Mutex<CodeCache>,
    block_hashes: Mutex<LruCache<u64, B256>>,
    calls: CallMemory,
    code_lookups: Lookups,
    state_lookups: Lookups,
}

impl Caches {
    fn new(code_bytes: usize) -> Self {
        Self {
            code: Mutex::new(CodeCache::new(code_bytes)),
            block_hashes: Mutex::new(LruCache::new(HASH_CACHE_CAP)),
            calls: CallMemory::default(),
            code_lookups: Lookups::default(),
            state_lookups: Lookups::default(),
        }
    }
}

/// Read handle over an Exoware Store containing EVM history.
///
/// Cheap to clone. Clones share the read concurrency semaphore, the log memory budget, the caches
/// of bytecode and block hashes, what simulated calls learned, and the lowest sequence at which
/// they look up the head.
///
/// Each call answers from one snapshot at the head it finds first, which costs one Store request.
/// Two calls may see two heads. Use [`Self::at_latest`] or [`Self::at`] to read more state at one.
#[derive(Clone, Debug)]
pub struct Reader {
    store: Store,
    chain: ChainIdentity,
    pub(crate) log_limits: LogLimits,
    log_memory: LogMemory,
    caches: Arc<Caches>,
    memory: Arc<Memory>,
}

impl Reader {
    /// Connects to a Store described by `config`, bound to `chain`.
    ///
    /// Nothing is sent on the network until the first read.
    ///
    /// A read that fails before its first answer is made again. A replica that has not caught up with
    /// the head is asked within milliseconds, for up to 235 ms. After any other failure that may pass,
    /// the read is made up to twice more, 100 and 200 ms later, or when the Store asks for it. The
    /// Store client itself never tries again, so write with another one.
    pub fn connect(config: &StoreConfig, chain: ChainIdentity) -> Result<Self, ConnectError> {
        Ok(Self::from_internal_store(Store::connect(config)?, chain))
    }

    /// Creates a reader over an existing [`PrefixedStoreClient`], bound to `chain`.
    ///
    /// Useful when an application shares one [`exoware_sdk::StoreClient`] across EVM and other
    /// namespaces (such as SQL or QMDB).
    ///
    /// The client keeps its own transport and retry settings. With the SDK's standard ones, a read
    /// refused by a replica that has not caught up with the head waits a whole second. Set
    /// `initial_backoff` and `max_backoff` in [`exoware_sdk::RetryConfig`] to a few milliseconds,
    /// and allow more attempts, if reads go to replicas that can lag.
    pub fn from_store(store: PrefixedStoreClient, chain: ChainIdentity) -> Self {
        Self::from_internal_store(Store::from_prefixed(store), chain)
    }

    fn from_internal_store(store: Store, chain: ChainIdentity) -> Self {
        let log_limits = LogLimits {
            results: logs::MAX_LOG_RESULTS,
            bytes: logs::MAX_LOG_BYTES,
        };
        Self {
            store,
            chain,
            log_limits,
            log_memory: LogMemory::new(DEFAULT_LOG_MEMORY_BYTES),
            caches: Arc::new(Caches::new(DEFAULT_CODE_CACHE_BYTES)),
            memory: Arc::new(Memory::new(0)),
        }
    }

    /// Gives this handle a memory of its own for the head and up to `bytes` of recent blocks.
    pub(crate) fn with_memory(mut self, bytes: usize) -> Self {
        self.memory = Arc::new(Memory::new(bytes));
        self
    }

    pub(crate) const fn memory(&self) -> &Arc<Memory> {
        &self.memory
    }

    /// Expected chain identity for this reader.
    pub const fn chain(&self) -> ChainIdentity {
        self.chain
    }

    /// Underlying namespaced Store client.
    pub const fn prefixed_store(&self) -> &PrefixedStoreClient {
        self.store.prefixed()
    }

    /// Requires later lookups of the head to see the Store write `sequence`, for example after
    /// committing a block, so that the next call answers at that block.
    ///
    /// Does not move a head that a server holds in memory. Use
    /// [`RpcServer::notify_block`](crate::RpcServer::notify_block) for that.
    pub fn advance_min_sequence(&self, sequence: u64) {
        self.store.raise_floor(sequence);
    }

    /// Caps concurrent Store reads in flight across this handle and subsequent clones.
    ///
    /// A log query that needs many rows makes up to four reads at once, but at most an eighth of
    /// these, or one.
    #[must_use]
    pub fn with_read_concurrency(mut self, reads: usize) -> Self {
        self.store.limit_reads(reads);
        self
    }

    /// Sets the end-to-end deadline for each Store read.
    #[must_use]
    pub const fn with_read_timeout(mut self, timeout: Duration) -> Self {
        self.store.set_read_timeout(timeout);
        self
    }

    /// Sets how many bytes the log queries of this handle and later clones may hold together, in
    /// logs that match and in lists of logs that may. A query that does not get what it needs fails
    /// with [`ReadError::InFlight`].
    ///
    /// The queries of one client of an [`RpcServer`](crate::RpcServer) hold at most half of it
    /// together, and a client over that half gets the same error. So one query of a client must
    /// fit the half, or it fails with [`ReadError::TooManyBytes`] each time. The default is enough
    /// for any query within the default limits of a server.
    #[must_use]
    pub fn with_log_memory(mut self, bytes: usize) -> Self {
        self.log_memory = LogMemory::new(bytes);
        self
    }

    /// Sets how many bytes of contract code this handle and later clones keep in memory, apart from
    /// other handles. Code is kept by its hash, so contracts with the same code share it. `0` keeps
    /// none. The default is [`DEFAULT_CODE_CACHE_BYTES`].
    ///
    /// Starts with empty caches, so call it before the first read.
    #[must_use]
    pub fn with_code_cache(mut self, bytes: usize) -> Self {
        self.caches = Arc::new(Caches::new(bytes));
        self
    }

    /// Caps the result count and estimated JSON byte size of a single [`Self::get_logs`] call.
    #[must_use]
    pub const fn with_log_limits(mut self, results: usize, bytes: usize) -> Self {
        self.log_limits = LogLimits { results, bytes };
        self
    }

    /// Bytes that log queries hold now. See [`Self::with_log_memory`].
    #[must_use]
    pub fn log_memory_used(&self) -> usize {
        self.log_memory.used()
    }

    /// How the simulated calls and replays of this handle and its clones got their state so far.
    #[must_use]
    pub fn call_reads(&self) -> CallReads {
        self.caches.calls.reads()
    }

    pub(crate) fn calls(&self) -> &CallMemory {
        &self.caches.calls
    }

    /// Uses of contract code.
    pub(crate) fn code_lookups(&self) -> &Lookups {
        &self.caches.code_lookups
    }

    /// Uses of accounts and slots at the head.
    pub(crate) fn state_lookups(&self) -> &Lookups {
        &self.caches.state_lookups
    }

    pub(crate) const fn store(&self) -> &Store {
        &self.store
    }

    pub(crate) const fn log_memory(&self) -> &LogMemory {
        &self.log_memory
    }

    /// Refuses plain `http://` Store URLs unless every resolved IP is loopback/private/link-local
    /// or `allow_insecure` is set.
    pub async fn check_transport(
        config: &StoreConfig,
        allow_insecure: bool,
    ) -> Result<(), ReadError> {
        for url in std::iter::once(&config.url).chain(&config.write_url) {
            check_url(url, allow_insecure).await?;
        }
        Ok(())
    }

    pub(crate) fn verify_chain_marker(
        &self,
        marker: Option<&[u8]>,
    ) -> Result<ChainMatch, ReadError> {
        check_chain_marker(self.chain, marker)
    }

    /// Reads and verifies `META/chain` against [`Self::chain`].
    pub async fn check_chain(&self) -> Result<ChainMatch, ReadError> {
        let marker = self.store.get(&schema::meta_chain()).await?;
        self.verify_chain_marker(marker.as_deref())
    }

    /// Returns the [`ChainIdentity`] stored in `META/chain`, if present.
    pub async fn chain_marker(&self) -> Result<Option<ChainIdentity>, ReadError> {
        self.store
            .get(&schema::meta_chain())
            .await?
            .as_deref()
            .map(decode_chain_marker)
            .transpose()
    }

    /// Reads the newest published block, and the sequence it was read at. Reads the lowest one with
    /// it, unless that is known.
    pub(crate) async fn look_up_head(&self) -> Result<(u64, Option<Head>), ReadError> {
        let (start, end) = (schema::head(0), schema::head(u64::MAX));
        let mut ranges = vec![last_row_range(start.clone(), end.clone())];
        if self.memory.first().is_none() {
            ranges.push(first_row_range(start, end));
        }
        let (sequence, rows) = self.ranges(&ranges).await?;
        // A later lookup must not find an older head.
        self.store.raise_floor(sequence);
        let mut rows = rows.into_iter().flatten().flatten();
        let Some((key, value)) = rows.next() else {
            return Ok((sequence, None));
        };
        let number = schema::decode_head_height(&key)?;
        let lowest = match rows.next() {
            Some((key, _)) => schema::decode_head_height(&key)?,
            None => number,
        };
        let head = Head {
            number,
            first: self.memory.learn_first(lowest),
            hash: schema::decode_hash(&value, "block hash")?,
            sequence,
            header: None,
            state: Arc::default(),
        };
        self.cache_hash(head.number, head.hash);
        Ok((sequence, Some(head)))
    }

    /// Fixes the head for one request. `None` if no block is published.
    ///
    /// A request calls this once, and makes every read through the snapshot.
    pub(crate) async fn snapshot(&self) -> Result<Option<Snapshot>, ReadError> {
        self.snapshot_counted(Arc::default()).await
    }

    /// Like [`Self::snapshot`]. Counts the Store requests that this makes, and those made through the
    /// snapshot, in `requests`.
    pub(crate) async fn snapshot_counted(
        &self,
        requests: Arc<AtomicU64>,
    ) -> Result<Option<Snapshot>, ReadError> {
        let mut reader = self.clone();
        reader.store.count_in(requests);
        let head = match self.memory.head() {
            Some(head) => Some(head),
            None => {
                let (_, found) = reader.look_up_head().await?;
                self.memory.settle(found)
            }
        };
        Ok(head.map(|head| Snapshot::pin(reader, head)))
    }

    /// Like [`Self::snapshot`], but fails if no block is published, and names `block` as the one
    /// that is missing.
    pub(crate) async fn snapshot_for(&self, block: u64) -> Result<Snapshot, ReadError> {
        self.snapshot().await?.ok_or(ReadError::NotAvailable {
            block,
            published: None,
        })
    }

    /// Like [`Self::snapshot`], but fails unless `block` is published.
    pub(crate) async fn snapshot_with(&self, block: u64) -> Result<Snapshot, ReadError> {
        let snapshot = self.snapshot_for(block).await?;
        snapshot.require(block)?;
        Ok(snapshot)
    }

    /// Remembers the hash of a published block.
    pub(crate) fn cache_hash(&self, number: u64, hash: B256) {
        self.caches.block_hashes.lock().put(number, hash);
    }

    pub(crate) fn cached_code(&self, hash: &B256) -> Option<Bytes> {
        self.caches.code.lock().codes.get(hash).cloned()
    }

    /// Keeps code, which must not be part of a larger buffer.
    pub(crate) fn cache_code(&self, hash: B256, code: Bytes) {
        self.caches.code.lock().put(hash, code);
    }

    /// Returns the highest published `(height, block_hash)`.
    pub async fn published_tip(&self) -> Result<Option<(u64, B256)>, ReadError> {
        let snapshot = self.snapshot().await?;
        Ok(snapshot.map(|snapshot| (snapshot.head.number, snapshot.head.hash)))
    }

    /// Highest published block height, or `None` if uninitialized or no block is published yet.
    pub async fn cursor(&self) -> Result<Option<u64>, ReadError> {
        Ok(self.published_tip().await?.map(|(number, _)| number))
    }

    /// Reads `ranges` together with the chain marker. Returns the rows of each range, or `None` if
    /// there is no marker, and the sequence of the last request.
    async fn ranges(
        &self,
        ranges: &[RangeManyRange],
    ) -> Result<(u64, Option<Vec<Rows>>), ReadError> {
        let deadline = self.store.read_deadline();
        let mut sequence = 0;
        let mut results = Vec::with_capacity(ranges.len());
        for chunk in ranges.chunks(MAX_RANGE_MANY_RANGES - 1) {
            let mut batch = Vec::with_capacity(chunk.len() + 1);
            batch.push(chain_marker_range());
            batch.extend_from_slice(chunk);
            let (at, mut rows) = self.store.range_many_until(&batch, deadline).await?;
            if rows.len() != batch.len() {
                return Err(Malformed(format!(
                    "range_many returned {} ranges for {} requested",
                    rows.len(),
                    batch.len()
                ))
                .into());
            }
            sequence = at;
            let marker = rows.remove(0).into_iter().next().map(|(_, value)| value);
            if self.verify_chain_marker(marker.as_deref())? == ChainMatch::Uninitialized {
                return Ok((sequence, None));
            }
            results.append(&mut rows);
        }
        Ok((sequence, Some(results)))
    }

    /// Fails with [`ReadError::NotAvailable`] if `block` is above the published cursor, and with
    /// [`ReadError::BeforeFirst`] if it is below the first available block.
    pub async fn ensure_published(&self, block: u64) -> Result<(), ReadError> {
        self.snapshot_with(block).await.map(drop)
    }

    /// Canonical hash of block `number`, or `None` if it is above the published cursor. Fails with
    /// [`ReadError::BeforeFirst`] if it is below the first available block.
    pub async fn block_hash(&self, number: u64) -> Result<Option<B256>, ReadError> {
        match self.snapshot().await? {
            Some(snapshot) => snapshot.block_hash(number).await,
            None => Ok(None),
        }
    }

    /// Batched [`Self::block_hash`]. Leaves out the numbers above the published cursor.
    pub async fn block_hashes(&self, numbers: &[u64]) -> Result<HashMap<u64, B256>, ReadError> {
        match self.snapshot().await? {
            Some(snapshot) => snapshot.block_hashes(numbers).await,
            None => Ok(HashMap::new()),
        }
    }

    /// Logs in `from..=to` matching `filter`'s addresses and topics, in chain order.
    ///
    /// Fails with [`ReadError::NotAvailable`] if `to` is above the published cursor, and with
    /// [`ReadError::BeforeFirst`] if `from` is below the first available block.
    pub async fn get_logs(
        &self,
        filter: &Filter,
        from: u64,
        to: u64,
    ) -> Result<Vec<Log>, ReadError> {
        let snapshot = self.snapshot_with(to).await?;
        let found = logs::get_logs(&snapshot, filter, from, to, None).await?;
        Ok(found.into_logs())
    }

    /// Opens an `evm2` [`HistoricalDatabase`] at the post-state of published block `block`.
    ///
    /// Fails with [`ReadError::NotAvailable`] if `block` is above the published cursor, and with
    /// [`ReadError::BeforeFirst`] if it is below the first available block. So do the methods below that
    /// read one value at a block.
    pub async fn at(&self, block: u64) -> Result<HistoricalDatabase, ReadError> {
        self.snapshot_with(block).await?.at(block)
    }

    /// Resolves `latest` once and returns both its [`HeaderRecord`] and a [`HistoricalDatabase`]
    /// pinned to that exact height.
    ///
    /// Every read through the returned [`HistoricalDatabase`] sees only state at or below that
    /// height even if newer blocks become published before the call finishes.
    pub async fn at_latest(&self) -> Result<Option<(HeaderRecord, HistoricalDatabase)>, ReadError> {
        let Some(snapshot) = self.snapshot().await? else {
            return Ok(None);
        };
        let header = snapshot.head_header().await?;
        Ok(Some((header, snapshot.at(snapshot.head.number)?)))
    }

    /// Account state at published block `block`.
    pub async fn account_at(
        &self,
        address: Address,
        block: u64,
    ) -> Result<Option<AccountInfo>, ReadError> {
        self.at(block).await?.account(address).await
    }

    /// `eth_getBalance` at published block `block`.
    pub async fn balance_at(&self, address: Address, block: u64) -> Result<U256, ReadError> {
        Ok(self
            .account_at(address, block)
            .await?
            .map_or(U256::ZERO, |account| account.balance))
    }

    /// `eth_getTransactionCount` at published block `block`.
    pub async fn nonce_at(&self, address: Address, block: u64) -> Result<u64, ReadError> {
        Ok(self
            .account_at(address, block)
            .await?
            .map_or(0, |account| account.nonce))
    }

    /// `eth_getCode` at published block `block`.
    pub async fn code_at(&self, address: Address, block: u64) -> Result<Bytes, ReadError> {
        self.at(block).await?.code(address).await
    }

    /// `eth_getStorageAt` at published block `block`.
    pub async fn storage_at(
        &self,
        address: Address,
        slot: U256,
        block: u64,
    ) -> Result<U256, ReadError> {
        self.at(block).await?.storage(address, slot).await
    }

    /// Batched storage read of `slots` of `address` at published block `block`.
    pub async fn storage_many_at(
        &self,
        address: Address,
        slots: &[U256],
        block: u64,
    ) -> Result<Vec<U256>, ReadError> {
        self.at(block).await?.storage_many(address, slots).await
    }
}

/// Reads of one request, all at one published head.
///
/// Every Store read requires a replica that has seen the head's write, whatever other requests do
/// meanwhile. No read returns anything of a block above the head, from the Store or from memory.
#[derive(Clone, Debug)]
pub(crate) struct Snapshot {
    /// Its Store handle is pinned.
    reader: Reader,
    head: Arc<Head>,
}

impl Snapshot {
    /// Counts its requests from zero.
    pub(crate) fn new(reader: &Reader, head: Arc<Head>) -> Self {
        let mut reader = reader.clone();
        reader.store.count_in(Arc::default());
        Self::pin(reader, head)
    }

    fn pin(mut reader: Reader, head: Arc<Head>) -> Self {
        reader.store.pin(head.sequence);
        Self { reader, head }
    }

    /// The pinned reader.
    pub(crate) const fn reader(&self) -> &Reader {
        &self.reader
    }

    pub(crate) fn head(&self) -> &Head {
        &self.head
    }

    /// Number of Store requests made through this snapshot and its clones, and of those counted with
    /// them. See [`Reader::snapshot_counted`].
    pub(crate) fn requests(&self) -> u64 {
        self.reader.store.requests()
    }

    /// Whether block `number` is published. Fails if it is before the first available block, because
    /// the chain has it, but the Store does not.
    pub(crate) fn has(&self, number: u64) -> Result<bool, ReadError> {
        let first = self.head.first;
        if number < first {
            return Err(ReadError::BeforeFirst {
                block: number,
                first,
            });
        }
        Ok(number <= self.head.number)
    }

    /// Fails unless `block` is published.
    pub(crate) fn require(&self, block: u64) -> Result<(), ReadError> {
        if self.has(block)? {
            return Ok(());
        }
        Err(ReadError::NotAvailable {
            block,
            published: Some(self.head.number),
        })
    }

    /// State after `block`, which must be published.
    pub(crate) fn at(&self, block: u64) -> Result<HistoricalDatabase, ReadError> {
        self.require(block)?;
        Ok(HistoricalDatabase::new(self.clone(), block))
    }

    /// State after `parent`, to replay the block after it. That block must be published, or be the next
    /// one after the head. The state before the first available block is the one the chain was started
    /// from.
    pub(crate) fn at_parent(&self, parent: u64) -> Result<HistoricalDatabase, ReadError> {
        if !self.has(parent.saturating_add(1))? {
            self.require(parent)?;
        }
        Ok(HistoricalDatabase::new(self.clone(), parent))
    }

    /// The error if a reply has no chain marker. It was written before the head, so every replica
    /// that may answer has it.
    pub(crate) fn unmarked(&self) -> ReadError {
        ReadError::NotAvailable {
            block: self.head.number,
            published: None,
        }
    }

    /// Reads `ranges` in one request, or none if there are none, and returns the rows of each. The
    /// caller must bound them by the head.
    pub(crate) async fn ranges(&self, ranges: &[RangeManyRange]) -> Result<Vec<Rows>, ReadError> {
        let (_, rows) = self.reader.ranges(ranges).await?;
        rows.ok_or_else(|| self.unmarked())
    }

    /// Reads `ranges` in one request, and passes each row to `take` as it arrives, with the index of
    /// its range. The rows of one range are in order. The caller must bound them by the head.
    ///
    /// A range is complete only if this returns `Ok`. An error of `take` ends the read, which may
    /// be before the chain marker is seen.
    pub(crate) async fn stream_ranges(
        &self,
        ranges: &[RangeManyRange],
        deadline: Instant,
        mut take: impl FnMut(usize, Key, bytes::Bytes) -> Result<(), ReadError>,
    ) -> Result<(), ReadError> {
        let mut all = vec![chain_marker_range()];
        all.extend_from_slice(ranges);
        let mut marker = ChainMatch::Uninitialized;
        let store = &self.reader.store;
        store
            .stream_ranges(&all, deadline, |range, rows| {
                for (key, value) in rows {
                    match range.checked_sub(1) {
                        Some(range) => take(range, key, value)?,
                        None => marker = self.reader.verify_chain_marker(Some(&value))?,
                    }
                }
                Ok(())
            })
            .await?;
        self.require_marker(marker)
    }

    /// Reads `keys`, and passes the value of each to `take` as it arrives, in any order. The first
    /// error, of a request or of `take`, ends all requests, which may be before a chain marker is seen.
    ///
    /// The Store reads the keys of one request a few at a time, so many keys are split evenly among
    /// requests that run at once:
    ///
    /// ```text
    ///  64 keys    1 request
    ///  65 keys    2 requests, of 33 and 32
    /// 800 keys    4 requests of 200, or fewer if the query may not have as many
    /// ```
    ///
    /// Each waits for its own permit and needs no other to finish, so queries cannot block each other.
    pub(crate) async fn stream_keys(
        &self,
        keys: &[Key],
        deadline: Instant,
        take: impl FnMut(Key, Option<bytes::Bytes>) -> Result<(), ReadError>,
    ) -> Result<(), ReadError> {
        let share = self.reader.store.share();
        let requests = keys.len().div_ceil(SPLIT_KEYS).clamp(1, share);
        let size = keys.len().div_ceil(requests);
        let size = size.clamp(1, MAX_GET_MANY_KEYS - 1);
        // All requests run in the task of the caller, so the lock is always free.
        let take = &Mutex::new(take);
        stream::iter(keys.chunks(size).map(Ok))
            .try_for_each_concurrent(share, |keys| {
                self.stream_request(keys, deadline, |key, value| (*take.lock())(key, value))
            })
            .await
    }

    /// Reads `keys` in one request.
    async fn stream_request(
        &self,
        keys: &[Key],
        deadline: Instant,
        mut take: impl FnMut(Key, Option<bytes::Bytes>) -> Result<(), ReadError>,
    ) -> Result<(), ReadError> {
        let chain_key = schema::meta_chain();
        let mut all = vec![chain_key.clone()];
        all.extend_from_slice(keys);
        let mut marker = ChainMatch::Uninitialized;
        let store = &self.reader.store;
        store
            .stream_keys(&all, deadline, |key, value| {
                if key != chain_key {
                    return take(key, value);
                }
                marker = self.reader.verify_chain_marker(value.as_deref())?;
                Ok(())
            })
            .await?;
        self.require_marker(marker)
    }

    fn require_marker(&self, marker: ChainMatch) -> Result<(), ReadError> {
        match marker {
            ChainMatch::Matched => Ok(()),
            ChainMatch::Uninitialized => Err(self.unmarked()),
        }
    }

    /// Hash of block `number` from memory, or `None` if it is not there or not published.
    pub(crate) fn held_hash(&self, number: u64) -> Option<B256> {
        if number >= self.head.number {
            return (number == self.head.number).then_some(self.head.hash);
        }
        let cached = self.reader.caches.block_hashes.lock().get(&number).copied();
        cached.or_else(|| Some(self.recent(number)?.hash()))
    }

    /// Decodes a `HEAD` row, and remembers its hash.
    pub(crate) fn keep_hash(
        &self,
        (key, value): &(Key, bytes::Bytes),
    ) -> Result<(u64, B256), Malformed> {
        let number = schema::decode_head_height(key)?;
        let hash = schema::decode_hash(value, "block hash")?;
        self.reader.cache_hash(number, hash);
        Ok((number, hash))
    }

    /// Hash of block `number`, if it is published. Fails if it is before the first available block.
    pub(crate) async fn block_hash(&self, number: u64) -> Result<Option<B256>, ReadError> {
        Ok(self.block_hashes(&[number]).await?.remove(&number))
    }

    /// Hashes of those of `numbers` that are published. Fails if one is before the first available
    /// block.
    pub(crate) async fn block_hashes(
        &self,
        numbers: &[u64],
    ) -> Result<HashMap<u64, B256>, ReadError> {
        const FETCH_CHUNK: usize = 256;
        let mut found = HashMap::with_capacity(numbers.len());
        let mut missing = Vec::new();
        for &number in numbers {
            if !self.has(number)? {
                continue;
            }
            match self.held_hash(number) {
                Some(hash) => drop(found.insert(number, hash)),
                None => missing.push(number),
            }
        }
        missing.sort_unstable();
        missing.dedup();
        let chain_key = schema::meta_chain();
        for chunk in missing.chunks(FETCH_CHUNK) {
            let mut keys: Vec<Key> = Vec::with_capacity(chunk.len() + 1);
            keys.push(chain_key.clone());
            keys.extend(chunk.iter().map(|&number| schema::head(number)));
            let mut rows = self.reader.store.get_many(&keys).await?;
            let marker = rows.remove(&chain_key);
            if self.reader.verify_chain_marker(marker.as_deref())? == ChainMatch::Uninitialized {
                return Err(self.unmarked());
            }
            for row in rows {
                let (number, hash) = self.keep_hash(&row)?;
                found.insert(number, hash);
            }
        }
        Ok(found)
    }
}

fn decode_chain_marker(marker: &[u8]) -> Result<ChainIdentity, ReadError> {
    let found = schema::decode_version(marker)?;
    if found != FORMAT_VERSION {
        return Err(ReadError::VersionMismatch {
            found,
            supported: FORMAT_VERSION,
        });
    }
    Ok(schema::decode_chain(marker)?)
}

/// Checks that a `META/chain` value, if there is one, names `chain` and this build's format.
pub(crate) fn check_chain_marker(
    chain: ChainIdentity,
    marker: Option<&[u8]>,
) -> Result<ChainMatch, ReadError> {
    let Some(marker) = marker else {
        return Ok(ChainMatch::Uninitialized);
    };
    let found = decode_chain_marker(marker)?;
    if found != chain {
        return Err(ReadError::ChainMismatch {
            chain: chain.chain_id,
            genesis: chain.genesis,
            found_chain: found.chain_id,
            found_genesis: found.genesis,
        });
    }
    Ok(ChainMatch::Matched)
}

/// Range that returns only the row with the highest key in `start..=end`.
pub(crate) const fn last_row_range(start: Key, end: Key) -> RangeManyRange {
    RangeManyRange {
        start,
        end,
        limit: 1,
        mode: RangeMode::Reverse,
    }
}

/// Range that returns only the row with the lowest key in `start..=end`.
const fn first_row_range(start: Key, end: Key) -> RangeManyRange {
    RangeManyRange {
        start,
        end,
        limit: 1,
        mode: RangeMode::Forward,
    }
}

/// Spans that a range over many blocks is split into. The Store reads one range from its start to its
/// end, but several ranges of one request at once.
pub(crate) const SPANS: u64 = 8;

/// Splits blocks `from..=to` into at most `most` spans of the same number of blocks, except that the
/// last may be shorter. Returns the first and the last block of each, in order.
pub(crate) fn spans(from: u64, to: u64, most: u64) -> impl Iterator<Item = (u64, u64)> {
    // Blocks of a span after its first.
    let more = (to - from) / most;
    (0..most).map_while(move |n| {
        let start = from.checked_add(n.checked_mul(more)?.checked_add(n)?)?;
        let end = start.saturating_add(more).min(to);
        (start <= to).then_some((start, end))
    })
}

pub(crate) fn chain_marker_range() -> RangeManyRange {
    point_range(schema::meta_chain())
}

/// Range that returns only the row at `key`.
pub(crate) fn point_range(key: Key) -> RangeManyRange {
    first_row_range(key.clone(), key)
}

fn parse_url(raw: &str) -> Option<(String, String, u16)> {
    let parsed = url::Url::parse(raw).ok()?;
    let scheme = parsed.scheme().to_owned();
    let host = match parsed.host()? {
        url::Host::Domain(domain) => domain.to_owned(),
        url::Host::Ipv4(v4) => v4.to_string(),
        url::Host::Ipv6(v6) => v6.to_string(),
    };
    let port = parsed.port_or_known_default()?;
    Some((scheme, host, port))
}

const fn is_local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

async fn check_url(url: &str, allow_insecure: bool) -> Result<(), ReadError> {
    let refuse = |why: String| Err(ReadError::Transport(why));
    let not_http = || refuse("it is not an http:// or https:// URL".into());
    let Some((scheme, host, port)) = parse_url(url) else {
        return not_http();
    };
    if scheme.eq_ignore_ascii_case("https") {
        return Ok(());
    }
    if !scheme.eq_ignore_ascii_case("http") {
        return not_http();
    }
    if allow_insecure {
        tracing::warn!(host, "store is reached over plain http (allow_insecure)");
        return Ok(());
    }
    let addresses: Vec<IpAddr> = match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(resolved) => resolved.map(|address| address.ip()).collect(),
        Err(err) => {
            return refuse(format!(
                "plain http host does not resolve ({err}), so it cannot be shown to be local; use https or allow_insecure"
            ));
        }
    };
    if addresses.is_empty() || !addresses.iter().all(|ip| is_local(*ip)) {
        return refuse(
            "plain http points outside loopback/private networks; use https or allow_insecure"
                .into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_cover_every_block_once() {
        let split = |from, to, most| spans(from, to, most).collect::<Vec<_>>();
        assert_eq!(split(5, 5, 8), [(5, 5)]);
        assert_eq!(split(5, 7, 8), [(5, 5), (6, 6), (7, 7)]);
        assert_eq!(split(5, 14, 3), [(5, 8), (9, 12), (13, 14)]);
        assert_eq!(split(5, 14, 1), [(5, 14)]);
        assert_eq!(split(0, u64::MAX, 1), [(0, u64::MAX)]);
        let half = u64::MAX / 2;
        assert_eq!(split(0, u64::MAX, 2), [(0, half), (half + 1, u64::MAX)]);
        let last = u64::MAX - 1;
        assert_eq!(
            split(last, u64::MAX, 8),
            [(last, last), (u64::MAX, u64::MAX)]
        );
    }

    #[test]
    fn the_code_cache_is_bounded_by_bytes() {
        let code = |len: usize| Bytes::from(vec![0; len]);
        let hash = B256::repeat_byte;
        // Room for two codes of 1,000 bytes.
        let mut cache = CodeCache::new(2 * (1_000 + CodeCache::ENTRY));
        cache.put(hash(1), code(1_000));
        cache.put(hash(2), code(1_000));
        cache.put(hash(2), code(1_000));
        assert!(cache.codes.get(&hash(1)).is_some());
        cache.put(hash(3), code(1_000));
        assert_eq!(cache.used, cache.limit);
        let held = [1, 2, 3].map(|n| cache.codes.contains(&hash(n)));
        assert_eq!(held, [true, false, true]);

        // One that does not fit pushes nothing out. One that just fits pushes out the rest.
        cache.put(hash(4), code(2_000 + CodeCache::ENTRY + 1));
        assert_eq!(cache.codes.len(), 2);
        cache.put(hash(5), code(2_000 + CodeCache::ENTRY));
        assert_eq!(cache.codes.len(), 1);
        assert_eq!(cache.used, cache.limit);

        let mut none = CodeCache::new(0);
        none.put(hash(1), code(0));
        assert!(none.codes.is_empty());
    }
}
