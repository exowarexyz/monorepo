//! Composable EVM history writer that stages deterministic rows into caller-owned
//! [`StoreWriteBatch`]es.
//!
//! The writer follows Exoware's batch-composition pattern: applications own their queue or
//! journal, batching, retries, and Store commits, and can combine EVM rows with SQL metadata,
//! QMDB ranges, or custom application rows in the same [`StoreWriteBatch`].
//!
//! # Starting and resuming a chain
//!
//! A writer exists only after a check of the `META/chain` marker, so it cannot add rows to a
//! prefix that holds another chain or format version:
//!
//! ```text
//! marker found        Writer::create             Writer::open
//! none                stages the marker          WriteError::Uninitialized
//! same chain          resumes                    resumes
//! other chain         ReadError::ChainMismatch   ReadError::ChainMismatch
//! other version       ReadError::VersionMismatch ReadError::VersionMismatch
//! ```
//!
//! A [`ReadError`], including a failed read of the marker, arrives inside [`WriteError::Read`].
//!
//! The check is a read, not a lock, and a lagging Store replica can miss a marker committed
//! moments ago. Do not start two chains under one prefix at about the same time.
//!
//! # Split writes and publication
//!
//! A block's data rows are invisible to readers until its `HEAD` publication marker is written:
//!
//! ```no_run
//! # use exoware_evm::{
//! #     BlockRecord, ChainIdentity, PreparedBlock, StandardEvmRules, StateDiff, Writer,
//! # };
//! # use exoware_sdk::{PrefixedStoreClient, StoreClient, StoreWriteBatch};
//! # async fn example(
//! #     client: &StoreClient,
//! #     space: PrefixedStoreClient,
//! #     chain: ChainIdentity,
//! #     block: BlockRecord,
//! #     diff: StateDiff,
//! #     rules: StandardEvmRules,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! let evm = Writer::open(space, chain).await?;
//! let block = PreparedBlock::ethereum(&block, &diff, &rules)?;
//!
//! // Stage block data rows (may be split across multiple commits alongside app rows).
//! let mut data = StoreWriteBatch::new();
//! evm.stage_block(&block, &mut data)?;
//! data.commit(client).await?;
//!
//! // Advance the published height only once every block through this height is complete.
//! let mut publication = StoreWriteBatch::new();
//! evm.stage_head(block.number(), block.hash(), &mut publication)?;
//! publication.commit(client).await?;
//! # Ok(())
//! # }
//! ```
//!
//! When everything fits in one atomic write, call [`Writer::stage_block_atomic`] to stage both
//! the block data and its `HEAD` marker in the same batch.
//!
//! Every key and value is a deterministic function of the finalized block, its state diff, and the
//! chain's rules, so interrupting a split write and retrying with all of them unchanged produces
//! identical rows with no duplicate logs or state corruption.

use crate::{
    prepared::PreparedBlock,
    reader::{check_chain_marker, ChainMatch, ReadError},
    schema::{self, Account},
    store::Store,
    types::{ChainIdentity, GenesisAccount},
};
use alloy_primitives::{keccak256, Address, B256, KECCAK256_EMPTY, U256};
use bytes::Bytes;
use commonware_codec::Encode as _;
use exoware_sdk::{ClientError, PrefixedStoreClient, StoreWriteBatch};
use std::collections::BTreeMap;

/// Errors returned while opening a [`Writer`] or staging rows into a [`StoreWriteBatch`].
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// The chain marker could not be read, or the Store holds another chain or format version.
    #[error(transparent)]
    Read(#[from] ReadError),
    /// The Store (under this key prefix) holds no chain. Start one with [`Writer::create`].
    #[error("the store holds no chain under this key prefix")]
    Uninitialized,
    /// Published heights must be contiguous and ascending.
    #[error("cannot publish block {next} right after block {previous}")]
    NotContiguous {
        /// Height before the break.
        previous: u64,
        /// Height that should have been `previous + 1`.
        next: u64,
    },
    /// Key encoding or batch push failed (for example, key length exceeded 254 bytes under the prefix).
    #[error("store batch staging failed: {0}")]
    Store(#[from] ClientError),
}

/// Composable EVM history writer bound to a Store namespace and [`ChainIdentity`].
///
/// Cheap to clone; holds only the [`PrefixedStoreClient`] namespace and [`ChainIdentity`].
#[derive(Clone, Debug)]
pub struct Writer {
    store: PrefixedStoreClient,
    chain: ChainIdentity,
}

impl Writer {
    /// Starts `chain` under `store`'s namespace.
    ///
    /// Reads `META/chain`. If there is none, stages it into `batch`. Commit `batch` before any
    /// other row of this writer, or stage those rows into it too, so that no row is ever in the
    /// Store without the marker. If the marker already names `chain`, for example because an
    /// earlier start was interrupted, nothing is staged.
    ///
    /// Fails without touching `batch` if the namespace holds another chain or format version.
    pub async fn create(
        store: PrefixedStoreClient,
        chain: ChainIdentity,
        batch: &mut StoreWriteBatch,
    ) -> Result<Self, WriteError> {
        let (writer, found) = Self::check(store, chain).await?;
        if found == ChainMatch::Uninitialized {
            batch.push(
                &writer.store,
                &schema::meta_chain(),
                schema::chain_value(chain),
            )?;
        }
        Ok(writer)
    }

    /// Resumes `chain`, which must already have been started under `store`'s namespace.
    ///
    /// Fails if the namespace holds no chain, another chain, or another format version.
    pub async fn open(
        store: PrefixedStoreClient,
        chain: ChainIdentity,
    ) -> Result<Self, WriteError> {
        match Self::check(store, chain).await? {
            (writer, ChainMatch::Matched) => Ok(writer),
            (_, ChainMatch::Uninitialized) => Err(WriteError::Uninitialized),
        }
    }

    async fn check(
        store: PrefixedStoreClient,
        chain: ChainIdentity,
    ) -> Result<(Self, ChainMatch), WriteError> {
        // `STORAGE` keys are the longest. If they fit under the prefix, staging a block cannot
        // fail after part of it is in the caller's batch.
        store.encode_store_key(&schema::storage(Address::ZERO, U256::ZERO, 0))?;

        let marker = Store::from_prefixed(store.clone())
            .get(&schema::meta_chain())
            .await
            .map_err(ReadError::from)?;
        let found = check_chain_marker(chain, marker.as_deref())?;
        Ok((Self { store, chain }, found))
    }

    /// The namespaced Store client this writer encodes keys under.
    pub const fn store(&self) -> &PrefixedStoreClient {
        &self.store
    }

    /// The chain this writer stages rows for.
    pub const fn chain(&self) -> ChainIdentity {
        self.chain
    }

    /// Stages the genesis allocation as block-0 `ACCOUNT`, `CODE`, and non-zero `STORAGE` rows.
    ///
    /// `alloc` must be the whole state before the first block that is written. What it lacks reads
    /// as zero, without an error.
    ///
    /// Readers see none of it until the first block is published, so a large allocation can span
    /// multiple Store writes.
    pub fn stage_genesis(
        &self,
        alloc: &BTreeMap<Address, GenesisAccount>,
        batch: &mut StoreWriteBatch,
    ) -> Result<(), WriteError> {
        for (&address, account) in alloc {
            let code_hash = if account.code.is_empty() {
                KECCAK256_EMPTY
            } else {
                keccak256(&account.code)
            };
            batch.push(
                &self.store,
                &schema::account(address, 0),
                Account::new(account.nonce, account.balance, code_hash).encode(),
            )?;
            if !account.code.is_empty() {
                batch.push(
                    &self.store,
                    &schema::code(code_hash),
                    account.code.0.clone(),
                )?;
            }
            for (&slot, &value) in &account.storage {
                if !value.is_zero() {
                    batch.push(
                        &self.store,
                        &schema::storage(address, slot, 0),
                        schema::storage_value(&value),
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Stages all data and index rows of `block` into `batch` without staging its `HEAD`
    /// publication marker.
    ///
    /// Staged rows include the block's header (`HEADER`), transactions (`TXS`), transaction hashes
    /// and withdrawals (`ITEM`), fee totals (`EXEC`), and receipts (`RECEIPTS`), lookups by block and
    /// transaction hash (`BLOCK_HASH`, `TX`), logs by contract and lists of them by topic
    /// (`LOG_ADDRESS`, `LOG_TOPIC`), versioned accounts and storage (`ACCOUNT`, `STORAGE`, with empty
    /// tombstones for deletions/zeros, and `ACCOUNT_CLEAR`), and deployed bytecodes (`CODE`).
    ///
    /// Readers will not observe the block, its transactions, its logs, or its state until
    /// [`Self::stage_head`] is committed for `block.number()`.
    pub fn stage_block(
        &self,
        block: &PreparedBlock,
        batch: &mut StoreWriteBatch,
    ) -> Result<(), WriteError> {
        batch.reserve(block.rows().len());
        for (key, value) in block.rows() {
            batch.push(&self.store, key, value.clone())?;
        }
        Ok(())
    }

    /// Stages the `HEAD` publication marker for `height` -> `hash`.
    ///
    /// Every block from the first one to the newest must have its own `HEAD` row committed once its
    /// data rows are complete. The first one is block 0, or the one after the state that the chain
    /// starts from. Readers remember it, so never publish a block below it later. When publishing
    /// multiple staged blocks in one atomic commit, use [`Self::stage_head_range`] so every height in
    /// the range receives its marker together.
    pub fn stage_head(
        &self,
        height: u64,
        hash: B256,
        batch: &mut StoreWriteBatch,
    ) -> Result<(), WriteError> {
        batch.push(
            &self.store,
            &schema::head(height),
            Bytes::copy_from_slice(hash.as_slice()),
        )?;
        Ok(())
    }

    /// Atomically stages `HEAD` publication markers for a contiguous range of heights in one
    /// batch (for example after committing split data writes for heights `h..=h+k`).
    ///
    /// Returns [`WriteError::NotContiguous`] if `blocks` is not strictly increasing by `1` per
    /// entry (without mutating `batch`).
    pub fn stage_head_range(
        &self,
        blocks: &[(u64, B256)],
        batch: &mut StoreWriteBatch,
    ) -> Result<(), WriteError> {
        for pair in blocks.windows(2) {
            let (previous, next) = (pair[0].0, pair[1].0);
            if previous.checked_add(1) != Some(next) {
                return Err(WriteError::NotContiguous { previous, next });
            }
        }
        for &(height, hash) in blocks {
            self.stage_head(height, hash, batch)?;
        }
        Ok(())
    }

    /// Convenience helper that stages both `block`'s data rows and its `HEAD` marker in one
    /// batch (with `HEAD` last).
    pub fn stage_block_atomic(
        &self,
        block: &PreparedBlock,
        batch: &mut StoreWriteBatch,
    ) -> Result<(), WriteError> {
        self.stage_block(block, batch)?;
        self.stage_head(block.number(), block.hash(), batch)
    }
}
