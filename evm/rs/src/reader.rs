//! Publication-gated, chain-verified EVM history reader backed by an Exoware Store.
//!
//! Every read verifies `META/chain` against the configured [`ChainIdentity`] and
//! [`FORMAT_VERSION`], and gates visibility on `HEAD` publication markers. Rows written during an
//! incomplete split write above the published height are invisible to block, hash, transaction,
//! log, and state queries.

use crate::{
    logs::{self, BytePool, LogReservation, DEFAULT_LOG_MEMORY_BYTES},
    schema::{self, Key, Malformed, FORMAT_VERSION},
    state::HistoricalDatabase,
    store::{ConnectError, Store, StoreConfig},
    types::{BlockRecord, ChainIdentity, TxLocation},
};
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_rpc_types_eth::{Filter, Log};
use evm2::evm::AccountInfo;
use exoware_sdk::{
    limits::MAX_RANGE_MANY_RANGES, ClientError, PrefixedStoreClient, RangeManyRange, RangeMode,
};
use foldhash::{HashMap, HashMapExt as _};
use lru::LruCache;
use parking_lot::Mutex;
use std::{
    net::IpAddr,
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

const CURSOR_UNKNOWN: u64 = u64::MAX;
const CODE_CACHE_CAP: NonZeroUsize = NonZeroUsize::MIN.saturating_add(2_047);
const HASH_CACHE_CAP: NonZeroUsize = NonZeroUsize::MIN.saturating_add(16_383);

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
    /// Log query matched more results than allowed.
    #[error("query returns more than {max} logs")]
    TooManyResults {
        /// Configured result cap.
        max: usize,
    },
    /// Log query exceeded the response byte cap.
    #[error("query returns more than {max} bytes of logs; narrow the block range or the filter")]
    TooManyBytes {
        /// Configured byte cap.
        max: usize,
    },
    /// External shared response/batch budget rejected the query.
    #[error("response exceeds {max} bytes; narrow the request")]
    ResponseLimit {
        /// External byte cap.
        max: usize,
    },
    /// No log index narrowed the query under [`MAX_LOG_CANDIDATES`](crate::MAX_LOG_CANDIDATES).
    #[error(
        "query has to read more than {max} logs to filter them; narrow the block range or the filter"
    )]
    QueryTooBroad {
        /// Candidate pointer cap.
        max: usize,
    },
    /// Shared log memory pool is transiently full across concurrent queries.
    #[error("{0}")]
    InFlight(String),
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
            Self::TooManyResults { .. }
                | Self::TooManyBytes { .. }
                | Self::ResponseLimit { .. }
                | Self::QueryTooBroad { .. }
        )
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct LogLimits {
    pub(crate) results: usize,
    pub(crate) bytes: usize,
}

#[derive(Debug)]
struct Caches {
    code: Mutex<LruCache<B256, Bytes>>,
    block_hashes: Mutex<LruCache<u64, B256>>,
}

impl Default for Caches {
    fn default() -> Self {
        Self {
            code: Mutex::new(LruCache::new(CODE_CACHE_CAP)),
            block_hashes: Mutex::new(LruCache::new(HASH_CACHE_CAP)),
        }
    }
}

/// Read handle over an Exoware Store containing EVM history.
///
/// Cheap to clone; clones share the read concurrency semaphore, shared log memory budget,
/// monotonic `ReadSession`, and immutable bytecode/block-hash caches.
#[derive(Clone, Debug)]
pub struct Reader {
    store: Store,
    chain: ChainIdentity,
    pub(crate) log_limits: LogLimits,
    log_memory: Arc<BytePool>,
    known_cursor: Arc<AtomicU64>,
    caches: Arc<Caches>,
}

impl Reader {
    /// Connects to a Store described by `config`, bound to `chain`.
    ///
    /// Uses a streaming transport that enforces the shared log memory pool at the Connect frame
    /// layer. Nothing is sent on the network until the first read.
    pub fn connect(config: &StoreConfig, chain: ChainIdentity) -> Result<Self, ConnectError> {
        Ok(Self::from_internal_store(Store::connect(config)?, chain))
    }

    /// Creates a reader over an existing [`PrefixedStoreClient`], bound to `chain`.
    ///
    /// Useful when an application shares one [`exoware_sdk::StoreClient`] across EVM and other
    /// namespaces (such as SQL or QMDB).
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
            log_memory: BytePool::new(DEFAULT_LOG_MEMORY_BYTES),
            known_cursor: Arc::new(AtomicU64::new(CURSOR_UNKNOWN)),
            caches: Arc::new(Caches::default()),
        }
    }

    /// Expected chain identity for this reader.
    pub const fn chain(&self) -> ChainIdentity {
        self.chain
    }

    /// Underlying namespaced Store client.
    pub const fn prefixed_store(&self) -> &PrefixedStoreClient {
        self.store.prefixed()
    }

    /// Advances the minimum Store sequence number observed by future reads (for example, after
    /// committing a local write batch so subsequent reads immediately see that commit).
    pub fn advance_min_sequence(&self, sequence: u64) {
        self.store.advance_min_sequence(sequence);
    }

    /// Caps concurrent Store reads in flight across this handle and subsequent clones.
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

    /// Sets the shared cap on buffered wire frames and decoded logs across concurrent log queries.
    #[must_use]
    pub fn with_log_memory(mut self, bytes: usize) -> Self {
        self.log_memory = BytePool::new(bytes.max(1));
        self
    }

    /// Caps the result count and estimated JSON byte size of a single [`Self::get_logs`] call.
    #[must_use]
    pub const fn with_log_limits(mut self, results: usize, bytes: usize) -> Self {
        self.log_limits = LogLimits { results, bytes };
        self
    }

    /// Bytes currently reserved in the shared log memory pool.
    #[must_use]
    pub fn log_memory_used(&self) -> usize {
        self.log_memory.used()
    }

    /// Peak bytes simultaneously reserved in the shared log memory pool.
    #[must_use]
    pub fn log_memory_high_water(&self) -> usize {
        self.log_memory.high_water()
    }

    /// Actual buffered and decoded log bytes currently live across concurrent log queries.
    #[must_use]
    pub fn log_live_bytes(&self) -> usize {
        self.log_memory.live()
    }

    /// Peak actual buffered and decoded log bytes observed simultaneously.
    #[must_use]
    pub fn log_peak_live_bytes(&self) -> usize {
        self.log_memory.peak_live()
    }

    /// Resets [`Self::log_peak_live_bytes`] to the current live byte count.
    pub fn reset_log_peak_live_bytes(&self) {
        self.log_memory.reset_peak_live();
    }

    pub(crate) const fn store(&self) -> &Store {
        &self.store
    }

    pub(crate) const fn log_memory(&self) -> &Arc<BytePool> {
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

    fn reset_cached_state(&self) {
        self.known_cursor.store(CURSOR_UNKNOWN, Ordering::Release);
        self.caches.block_hashes.lock().clear();
        self.caches.code.lock().clear();
        self.store.reset_session();
    }

    pub(crate) fn verify_chain_marker(
        &self,
        marker: Option<&[u8]>,
    ) -> Result<ChainMatch, ReadError> {
        let found = check_chain_marker(self.chain, marker);
        if !matches!(found, Ok(ChainMatch::Matched)) {
            self.reset_cached_state();
        }
        found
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

    async fn row<T>(
        &self,
        key: Key,
        decode: impl FnOnce(&[u8]) -> Result<T, Malformed>,
    ) -> Result<Option<T>, ReadError> {
        let chain_key = schema::meta_chain();
        let mut rows = self
            .store
            .get_many(&[chain_key.clone(), key.clone()])
            .await?;
        if self.verify_chain_marker(rows.remove(&chain_key).as_deref())?
            == ChainMatch::Uninitialized
        {
            return Ok(None);
        }
        Ok(rows.remove(&key).as_deref().map(decode).transpose()?)
    }

    /// Row with the highest key in `first..=last`, if any.
    async fn last_row(
        &self,
        first: Key,
        last: Key,
    ) -> Result<Option<(Key, bytes::Bytes)>, ReadError> {
        let batches = self
            .range_many_checked(&[last_row_range(first, last)])
            .await?;
        Ok(batches.into_iter().flatten().flatten().next())
    }

    pub(crate) fn note_cursor(&self, number: u64) {
        let _ = self
            .known_cursor
            .try_update(Ordering::AcqRel, Ordering::Acquire, |prev| {
                (prev == CURSOR_UNKNOWN || number > prev).then_some(number)
            });
    }

    pub(crate) fn cached_code(&self, hash: &B256) -> Option<Bytes> {
        self.caches.code.lock().get(hash).cloned()
    }

    pub(crate) fn cache_code(&self, hash: B256, code: Bytes) {
        self.caches.code.lock().put(hash, code);
    }

    /// Returns the highest published `(height, block_hash)` by reading `META/chain` and the
    /// highest `HEAD` key in a single `RangeMany` snapshot.
    pub async fn published_tip(&self) -> Result<Option<(u64, B256)>, ReadError> {
        let Some((key, value)) = self
            .last_row(schema::head(0), schema::head(u64::MAX))
            .await?
        else {
            return Ok(None);
        };
        let number = schema::decode_head_height(&key)?;
        let hash = schema::decode_hash(&value, "block hash")?;
        self.note_cursor(number);
        self.caches.block_hashes.lock().put(number, hash);
        Ok(Some((number, hash)))
    }

    /// Highest published block height, or `None` if uninitialized or no block is published yet.
    pub async fn cursor(&self) -> Result<Option<u64>, ReadError> {
        Ok(self.published_tip().await?.map(|(number, _)| number))
    }

    pub(crate) async fn range_many_checked(
        &self,
        ranges: &[RangeManyRange],
    ) -> Result<Option<Vec<Vec<(Key, bytes::Bytes)>>>, ReadError> {
        if ranges.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let deadline = self.store.read_deadline();
        let chain_range = chain_marker_range();
        let max_data = MAX_RANGE_MANY_RANGES.saturating_sub(1).max(1);
        let mut results = Vec::with_capacity(ranges.len());
        for chunk in ranges.chunks(max_data) {
            let mut batch = Vec::with_capacity(chunk.len().saturating_add(1));
            batch.push(chain_range.clone());
            batch.extend_from_slice(chunk);
            let mut rows = self.store.range_many_until(&batch, deadline).await?;
            if rows.len() != batch.len() {
                return Err(Malformed(format!(
                    "range_many returned {} ranges for {} requested",
                    rows.len(),
                    batch.len()
                ))
                .into());
            }
            let marker_rows = rows.remove(0);
            let marker = marker_rows.into_iter().next().map(|(_, value)| value);
            if self.verify_chain_marker(marker.as_deref())? == ChainMatch::Uninitialized {
                return Ok(None);
            }
            results.append(&mut rows);
        }
        Ok(Some(results))
    }

    /// Fails with [`ReadError::NotAvailable`] unless `block` is at or below the published cursor.
    pub async fn ensure_published(&self, block: u64) -> Result<(), ReadError> {
        let seen = self.known_cursor.load(Ordering::Acquire);
        if seen != CURSOR_UNKNOWN && block <= seen {
            return match self.check_chain().await? {
                ChainMatch::Matched => Ok(()),
                ChainMatch::Uninitialized => Err(ReadError::NotAvailable {
                    block,
                    published: None,
                }),
            };
        }
        match self.cursor().await? {
            Some(cursor) if block <= cursor => Ok(()),
            published => Err(ReadError::NotAvailable { block, published }),
        }
    }

    /// Canonical hash of published block `number`, if published.
    pub async fn block_hash(&self, number: u64) -> Result<Option<B256>, ReadError> {
        if let Some(hash) = self.caches.block_hashes.lock().get(&number).copied() {
            return Ok(Some(hash));
        }
        let found = self
            .row(schema::head(number), |hash| {
                schema::decode_hash(hash, "block hash")
            })
            .await?;
        if let Some(hash) = found {
            self.note_cursor(number);
            self.caches.block_hashes.lock().put(number, hash);
        }
        Ok(found)
    }

    /// Batched lookup of canonical hashes for `numbers`.
    pub async fn block_hashes(&self, numbers: &[u64]) -> Result<HashMap<u64, B256>, ReadError> {
        const FETCH_CHUNK: usize = 256;
        let mut found = HashMap::with_capacity(numbers.len());
        let mut missing = Vec::new();
        {
            let mut cache = self.caches.block_hashes.lock();
            for &number in numbers {
                if found.contains_key(&number) {
                    continue;
                }
                if let Some(&hash) = cache.get(&number) {
                    found.insert(number, hash);
                } else {
                    missing.push(number);
                }
            }
        }
        missing.sort_unstable();
        missing.dedup();
        let chain_key = schema::meta_chain();
        for chunk in missing.chunks(FETCH_CHUNK) {
            let mut keys: Vec<Key> = Vec::with_capacity(chunk.len().saturating_add(1));
            keys.push(chain_key.clone());
            keys.extend(chunk.iter().map(|&number| schema::head(number)));
            let mut rows = self.store.get_many(&keys).await?;
            if self.verify_chain_marker(rows.remove(&chain_key).as_deref())?
                == ChainMatch::Uninitialized
            {
                return Ok(HashMap::new());
            }
            let mut decoded = Vec::with_capacity(rows.len());
            for (key, value) in rows {
                let number = schema::decode_head_height(&key)?;
                let hash = schema::decode_hash(&value, "block hash")?;
                decoded.push((number, hash));
            }
            let mut cache = self.caches.block_hashes.lock();
            for (number, hash) in decoded {
                self.note_cursor(number);
                cache.put(number, hash);
                found.insert(number, hash);
            }
        }
        Ok(found)
    }

    /// Reads published block `number`, verifying `META/chain`, `HEAD(number)`, and header
    /// hash integrity. Returns `None` if block `number` has not been published yet.
    pub async fn block_by_number(&self, number: u64) -> Result<Option<BlockRecord>, ReadError> {
        let chain_key = schema::meta_chain();
        let marker = schema::head(number);
        let first_key = schema::block_part(number, 0);
        let mut initial = self
            .store
            .get_many(&[chain_key.clone(), marker.clone(), first_key.clone()])
            .await?;
        if self.verify_chain_marker(initial.remove(&chain_key).as_deref())?
            == ChainMatch::Uninitialized
        {
            return Ok(None);
        }
        let Some(indexed) = initial.remove(&marker) else {
            return Ok(None);
        };
        let canonical = schema::decode_hash(&indexed, "block hash")?;
        self.note_cursor(number);
        self.caches.block_hashes.lock().put(number, canonical);
        let Some(part0) = initial.remove(&first_key) else {
            return Err(Malformed(format!("block {number} is missing part 0")).into());
        };
        let block = if part0.len() < schema::BLOCK_PART_BYTES {
            BlockRecord::decode_rlp(&part0)
                .map_err(|err| Malformed(format!("block {number} does not decode: {err}")))?
        } else {
            let (next, last) = (
                schema::block_part(number, 1),
                schema::block_part(number, u16::MAX),
            );
            let Some(mut batches) = self
                .range_many_checked(&[RangeManyRange {
                    start: next,
                    end: last,
                    limit: usize::from(u16::MAX),
                    mode: RangeMode::Forward,
                }])
                .await?
            else {
                return Ok(None);
            };
            let rows = batches.pop().unwrap_or_default();
            let total = part0.len().saturating_add(
                rows.iter()
                    .map(|(_, part)| part.len())
                    .fold(0usize, usize::saturating_add),
            );
            let mut encoded = Vec::with_capacity(total);
            encoded.extend_from_slice(&part0);
            for (part, (key, value)) in (1u16..).zip(&rows) {
                if *key != schema::block_part(number, part) {
                    return Err(Malformed(format!("block {number} is missing part {part}")).into());
                }
                encoded.extend_from_slice(value);
            }
            BlockRecord::decode_rlp(&encoded)
                .map_err(|err| Malformed(format!("block {number} does not decode: {err}")))?
        };
        verify_block(&block, number, canonical)?;
        Ok(Some(block))
    }

    /// Number of the published block with Ethereum hash `hash`, if published.
    ///
    /// Checks `HEAD(number) == hash` so an unpublished block from an incomplete split write is
    /// never visible by hash.
    pub async fn block_number_by_hash(&self, hash: B256) -> Result<Option<u64>, ReadError> {
        let Some((key, value)) = self
            .last_row(
                schema::block_hash(hash, 0),
                schema::block_hash(hash, u64::MAX),
            )
            .await?
        else {
            return Ok(None);
        };
        let number = schema::decode_block_hash(&key, &value)?;
        let Some(canonical) = self
            .row(schema::head(number), |bytes| {
                schema::decode_hash(bytes, "block hash")
            })
            .await?
        else {
            return Ok(None);
        };
        if canonical != hash {
            return Ok(None);
        }
        self.note_cursor(number);
        self.caches.block_hashes.lock().put(number, canonical);
        Ok(Some(number))
    }

    /// Published block with Ethereum hash `hash`, verified to hash to `hash`.
    pub async fn block_by_hash(&self, hash: B256) -> Result<Option<BlockRecord>, ReadError> {
        let Some(number) = self.block_number_by_hash(hash).await? else {
            return Ok(None);
        };
        let Some(block) = self.block_by_number(number).await? else {
            return Ok(None);
        };
        if block.hash != hash {
            return Err(Malformed(format!(
                "the store lists block {number} for hash {hash}, which is {}",
                block.hash
            ))
            .into());
        }
        Ok(Some(block))
    }

    /// Location of transaction `hash` if its enclosing block is published.
    ///
    /// Checks `HEAD(location.height)` so transactions from an incomplete split write are
    /// invisible until publication.
    pub async fn transaction_location(&self, hash: B256) -> Result<Option<TxLocation>, ReadError> {
        let Some((key, value)) = self
            .last_row(
                schema::transaction(hash, 0),
                schema::transaction(hash, u64::MAX),
            )
            .await?
        else {
            return Ok(None);
        };
        let location = schema::decode_transaction(&key, &value)?;
        let canonical = self
            .row(schema::head(location.height), |bytes| {
                schema::decode_hash(bytes, "block hash")
            })
            .await?;
        Ok(canonical.map(|canonical_hash| {
            self.note_cursor(location.height);
            self.caches
                .block_hashes
                .lock()
                .put(location.height, canonical_hash);
            location
        }))
    }

    /// Resolves transaction `hash` to its published `(BlockRecord, tx_index)`, verifying that
    /// the raw transaction at `tx_index` hashes to `hash`.
    pub async fn transaction_by_hash(
        &self,
        hash: B256,
    ) -> Result<Option<(BlockRecord, usize)>, ReadError> {
        let Some(location) = self.transaction_location(hash).await? else {
            return Ok(None);
        };
        let Some(block) = self.block_by_number(location.height).await? else {
            return Ok(None);
        };
        let index = usize::try_from(location.index)
            .map_err(|_| Malformed(format!("tx index {} overflows usize", location.index)))?;
        let matches = block
            .transactions
            .get(index)
            .is_some_and(|raw| keccak256(raw) == hash);
        Ok(matches.then_some((block, index)))
    }

    /// Logs in `from..=to` matching `filter`'s addresses and topics, in chain order.
    ///
    /// Fails with [`ReadError::NotAvailable`] if `to` is above the published cursor.
    pub async fn get_logs(
        &self,
        filter: &Filter,
        from: u64,
        to: u64,
    ) -> Result<Vec<Log>, ReadError> {
        logs::get_logs(self, filter, from, to, None).await
    }

    /// Like [`Self::get_logs`], also reserving each matching log's estimated JSON bytes through
    /// `reservation` before decoding.
    pub async fn get_logs_reserved(
        &self,
        filter: &Filter,
        from: u64,
        to: u64,
        reservation: &dyn LogReservation,
    ) -> Result<Vec<Log>, ReadError> {
        logs::get_logs(self, filter, from, to, Some(reservation)).await
    }

    /// Zero-allocation check for whether matching logs in `from..=to` exceed `max_results` or
    /// `max_bytes`.
    pub async fn logs_exceed_limits(
        &self,
        filter: &Filter,
        from: u64,
        to: u64,
        max_results: usize,
        max_bytes: usize,
    ) -> Result<bool, ReadError> {
        logs::logs_exceed_limits(self, filter, from, to, max_results, max_bytes).await
    }

    /// Opens an `evm2` [`HistoricalDatabase`] at the post-state of published block `block`.
    ///
    /// Fails with [`ReadError::NotAvailable`] if `block` is above the published cursor.
    pub async fn at(&self, block: u64) -> Result<HistoricalDatabase, ReadError> {
        self.ensure_published(block).await?;
        Ok(HistoricalDatabase::new(self.clone(), block))
    }

    /// Opens a [`HistoricalDatabase`] at `block` without re-checking the cursor (for callers
    /// that already verified `block` is published in the same request).
    pub(crate) fn at_verified(&self, block: u64) -> HistoricalDatabase {
        HistoricalDatabase::new(self.clone(), block)
    }

    /// Resolves `latest` once and returns both its [`BlockRecord`] and a [`HistoricalDatabase`]
    /// pinned to that exact height.
    ///
    /// Every read through the returned [`HistoricalDatabase`] sees only state at or below that
    /// height even if newer blocks become published before the call finishes.
    pub async fn at_latest(&self) -> Result<Option<(BlockRecord, HistoricalDatabase)>, ReadError> {
        let Some((height, _)) = self.published_tip().await? else {
            return Ok(None);
        };
        let Some(block) = self.block_by_number(height).await? else {
            return Ok(None);
        };
        Ok(Some((block, self.at_verified(height))))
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

pub(crate) fn chain_marker_range() -> RangeManyRange {
    let key = schema::meta_chain();
    RangeManyRange {
        start: key.clone(),
        end: key,
        limit: 1,
        mode: RangeMode::Forward,
    }
}

fn verify_block(block: &BlockRecord, number: u64, canonical: B256) -> Result<(), Malformed> {
    if block.number() != number {
        return Err(Malformed(format!(
            "block {number} holds block {}",
            block.number()
        )));
    }
    let sealed = block.header.hash_slow();
    if sealed != block.hash || block.hash != canonical {
        return Err(Malformed(format!(
            "block {number} does not match its hash: header hashes to {sealed}, record says {}, store lists {canonical}",
            block.hash
        )));
    }
    block.check_lists()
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
