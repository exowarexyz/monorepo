//! Composable EVM history writer that stages deterministic rows into caller-owned
//! [`StoreWriteBatch`]es.
//!
//! The writer follows Exoware's batch-composition pattern: applications own their queue or
//! journal, batching, retries, and Store commits, and can combine EVM rows with SQL metadata,
//! QMDB ranges, or custom application rows in the same [`StoreWriteBatch`].
//!
//! # Split writes and publication
//!
//! A block's data rows are invisible to readers until its `CANONICAL` publication marker is
//! written:
//!
//! ```no_run
//! # use exoware_evm::{BlockRecord, ChainIdentity, Writer};
//! # use exoware_sdk::{PrefixedStoreClient, StoreClient, StoreWriteBatch};
//! # async fn example(
//! #     client: &StoreClient,
//! #     space: PrefixedStoreClient,
//! #     chain: ChainIdentity,
//! #     block: BlockRecord,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! let evm = Writer::new(space, chain);
//!
//! // Stage block data rows (may be split across multiple commits alongside app rows).
//! let mut data = StoreWriteBatch::new();
//! evm.stage_block(&block, &mut data)?;
//! data.commit(client).await?;
//!
//! // Advance the published height only once every block through this height is complete.
//! let mut publication = StoreWriteBatch::new();
//! evm.stage_canonical(block.number(), block.hash, &mut publication)?;
//! publication.commit(client).await?;
//! # Ok(())
//! # }
//! ```
//!
//! When everything fits in one atomic write, call [`Writer::stage_block_atomic`] to stage both
//! the block data and its `CANONICAL` marker in the same batch.
//!
//! Every key and value is a deterministic function of the finalized block, so interrupting a
//! split write and retrying produces identical rows with no duplicate logs or state corruption.

use crate::{
    schema::{self, LogContext, Malformed, Position},
    types::{BlockRecord, ChainIdentity, GenesisAccount},
};
use alloy_consensus::TxEnvelope;
use alloy_eips::eip2718::Decodable2718 as _;
use alloy_primitives::{keccak256, Address, B256, KECCAK256_EMPTY};
use bytes::Bytes;
use exoware_sdk::{ClientError, PrefixedStoreClient, StoreWriteBatch};
use std::collections::BTreeMap;

/// Errors returned while validating or staging EVM rows into a [`StoreWriteBatch`].
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// Block record failed structural or hash validation before staging.
    #[error("malformed block record: {0}")]
    Malformed(#[from] Malformed),
    /// The block's header hash does not match `block.hash`.
    #[error("block {number} header hashes to {computed}, but record claims {claimed}")]
    HashMismatch {
        /// Block height.
        number: u64,
        /// Hash computed from the header.
        computed: B256,
        /// Hash stored in `block.hash`.
        claimed: B256,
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
    /// Creates a writer that stages EVM rows under `store`'s namespace for `chain`.
    pub const fn new(store: PrefixedStoreClient, chain: ChainIdentity) -> Self {
        Self { store, chain }
    }

    /// The namespaced Store client this writer encodes keys under.
    pub const fn store(&self) -> &PrefixedStoreClient {
        &self.store
    }

    /// The chain identity written by [`Self::stage_chain_marker`].
    pub const fn chain(&self) -> ChainIdentity {
        self.chain
    }

    /// Stages the genesis allocation as block-0 `ACCOUNT`, `CODE`, and non-zero `STORAGE` rows
    /// without staging the `META/chain` marker.
    ///
    /// Use this together with [`Self::stage_chain_marker`] when a large genesis allocation must
    /// span multiple Store writes before becoming visible.
    pub fn stage_genesis_alloc(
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
                schema::account_fields(account.nonce, code_hash, &account.balance),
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

    /// Stages the `META/chain` identity marker.
    ///
    /// Readers treat the Store as uninitialized until this row is committed. Stage it after (or
    /// in the same atomic batch as) [`Self::stage_genesis_alloc`].
    pub fn stage_chain_marker(&self, batch: &mut StoreWriteBatch) -> Result<(), WriteError> {
        batch.push(
            &self.store,
            &schema::meta_chain(),
            schema::chain_value(self.chain.chain_id, self.chain.genesis),
        )?;
        Ok(())
    }

    /// Stages the genesis allocation followed by the `META/chain` marker in one batch.
    pub fn stage_genesis(
        &self,
        alloc: &BTreeMap<Address, GenesisAccount>,
        batch: &mut StoreWriteBatch,
    ) -> Result<(), WriteError> {
        self.stage_genesis_alloc(alloc, batch)?;
        self.stage_chain_marker(batch)
    }

    /// Stages all data and index rows for `block` into `batch` without staging its `CANONICAL`
    /// publication marker.
    ///
    /// Staged rows include transaction lookups (`TX`), denormalized logs (`LOG`), address and
    /// topic log indexes (`LOG_ADDRESS`, `LOG_TOPIC`), versioned accounts and storage (`ACCOUNT`,
    /// `STORAGE`, with empty tombstones for deletions/zeros), deployed bytecodes (`CODE`),
    /// chunked block payloads (`BLOCK`), and block hash lookup (`BLOCK_HASH`).
    ///
    /// Readers will not observe `block`, its transactions, its logs, or its state until
    /// [`Self::stage_canonical`] is committed for `block.number()`.
    pub fn stage_block(
        &self,
        block: &BlockRecord,
        batch: &mut StoreWriteBatch,
    ) -> Result<(), WriteError> {
        let number = block.number();
        validate_block(block)?;

        // Validate and materialize every row before mutating `batch` so a validation error
        // never leaves partial entries behind in a caller's shared batch.
        let mut entries: Vec<(schema::Key, Bytes)> = Vec::new();
        let mut log_index = 0u32;
        for (tx_index, (raw, receipt)) in
            (0u32..).zip(block.transactions.iter().zip(&block.receipts))
        {
            let mut slice = raw.as_ref();
            let envelope = TxEnvelope::decode_2718(&mut slice).map_err(|err| {
                Malformed(format!(
                    "block {number} tx {tx_index} failed EIP-2718 decoding: {err}"
                ))
            })?;
            if !slice.is_empty() {
                return Err(Malformed(format!(
                    "block {number} tx {tx_index} has {} trailing bytes",
                    slice.len()
                ))
                .into());
            }
            if matches!(
                &envelope,
                TxEnvelope::Eip4844(signed) if signed.tx().as_with_sidecar().is_some()
            ) {
                return Err(Malformed(format!(
                    "block {number} tx {tx_index} uses pooled EIP-4844 encoding with sidecar; expected canonical mined EIP-2718 bytes"
                ))
                .into());
            }
            let tx_hash = *envelope.tx_hash();
            if keccak256(raw) != tx_hash {
                return Err(Malformed(format!(
                    "block {number} tx {tx_index} raw bytes hash {} does not match canonical tx hash {tx_hash}",
                    keccak256(raw)
                ))
                .into());
            }
            entries.push((
                schema::transaction(tx_hash),
                schema::location_value(number, tx_index),
            ));
            let context = LogContext {
                block_hash: block.hash,
                timestamp: block.header.timestamp,
                tx_hash,
                tx_index,
            };
            for log in receipt.logs() {
                let position = Position {
                    number,
                    index: log_index,
                };
                entries.push((schema::log(position), schema::log_value(&context, log)?));
                entries.push((schema::log_address(log.address, position), Bytes::new()));
                for (slot, topic) in (0u8..).zip(log.topics()) {
                    entries.push((schema::log_topic(slot, *topic, position), Bytes::new()));
                }
                log_index = log_index
                    .checked_add(1)
                    .ok_or_else(|| Malformed(format!("block {number} has more than 2^32 logs")))?;
            }
        }

        let mut final_exists: BTreeMap<Address, bool> = BTreeMap::new();
        let mut saw_clear: BTreeMap<Address, ()> = BTreeMap::new();
        for account in &block.diff.accounts {
            entries.push((
                schema::account(account.address, number),
                schema::account_value(account),
            ));
            if !account.exists {
                saw_clear.insert(account.address, ());
            }
            final_exists.insert(account.address, account.exists);
        }
        for &address in &block.diff.cleared_storage {
            saw_clear.insert(address, ());
        }
        for address in saw_clear.into_keys() {
            // If the account exists at block end, clear only slots from prior blocks (`< number`)
            // so newly written storage in this block remains visible.
            let strict_before = final_exists.get(&address).copied().unwrap_or(true);
            entries.push((
                schema::account_clear(address, number),
                schema::account_clear_value(strict_before),
            ));
        }
        for slot in &block.diff.storage {
            entries.push((
                schema::storage(slot.address, slot.slot, number),
                schema::storage_value(&slot.value),
            ));
        }
        for code in &block.diff.code {
            let actual = keccak256(&code.code);
            if actual != code.hash {
                return Err(Malformed(format!(
                    "block {number} code hash mismatch: declared {}, actual {actual}",
                    code.hash
                ))
                .into());
            }
            entries.push((schema::code(code.hash), code.code.0.clone()));
        }

        let encoded = Bytes::from(block.encode_rlp());
        if encoded.len().div_ceil(schema::BLOCK_PART_BYTES) > usize::from(u16::MAX) {
            return Err(Malformed(format!(
                "block {number} encodes to {} bytes, exceeding maximum parts",
                encoded.len()
            ))
            .into());
        }
        for (part, slice) in (0u16..).zip(encoded.chunks(schema::BLOCK_PART_BYTES)) {
            entries.push((schema::block_part(number, part), encoded.slice_ref(slice)));
        }
        entries.push((schema::block_hash(block.hash), schema::number_value(number)));

        for (key, value) in entries {
            batch.push(&self.store, &key, value)?;
        }
        Ok(())
    }

    /// Stages the `CANONICAL` publication marker for `height` -> `hash`.
    ///
    /// Every published block `0..=H` must have its own `CANONICAL(height)` row committed once its
    /// data rows are complete. When publishing multiple staged blocks in one atomic commit, use
    /// [`Self::stage_canonical_range`] so every height in the range receives its marker together.
    pub fn stage_canonical(
        &self,
        height: u64,
        hash: B256,
        batch: &mut StoreWriteBatch,
    ) -> Result<(), WriteError> {
        batch.push(
            &self.store,
            &schema::canonical(height),
            Bytes::copy_from_slice(hash.as_slice()),
        )?;
        Ok(())
    }

    /// Atomically stages `CANONICAL` publication markers for a contiguous range of heights in one
    /// batch (for example after committing split data writes for heights `h..=h+k`).
    ///
    /// Returns [`WriteError::Malformed`] if `blocks` is not strictly increasing by `1` per entry
    /// (without mutating `batch`).
    pub fn stage_canonical_range(
        &self,
        blocks: &[(u64, B256)],
        batch: &mut StoreWriteBatch,
    ) -> Result<(), WriteError> {
        for pair in blocks.windows(2) {
            if pair[1].0 != pair[0].0.saturating_add(1) {
                return Err(Malformed(format!(
                    "canonical range heights must be contiguous ascending: {} followed by {}",
                    pair[0].0, pair[1].0
                ))
                .into());
            }
        }
        for &(height, hash) in blocks {
            self.stage_canonical(height, hash, batch)?;
        }
        Ok(())
    }

    /// Convenience helper that stages both `block`'s data rows and its `CANONICAL` marker in one
    /// batch (with `CANONICAL` last).
    pub fn stage_block_atomic(
        &self,
        block: &BlockRecord,
        batch: &mut StoreWriteBatch,
    ) -> Result<(), WriteError> {
        self.stage_block(block, batch)?;
        self.stage_canonical(block.number(), block.hash, batch)
    }
}

/// Validates that `block`'s parallel lists line up and its recorded hash matches its header.
pub(crate) fn validate_block(block: &BlockRecord) -> Result<(), WriteError> {
    check_lists(block)?;
    if !block.withdrawals.is_empty() && block.header.withdrawals_root.is_none() {
        return Err(Malformed(format!(
            "block {} contains {} withdrawals but header.withdrawals_root is None",
            block.number(),
            block.withdrawals.len()
        ))
        .into());
    }
    let computed = block.header.hash_slow();
    if computed != block.hash {
        return Err(WriteError::HashMismatch {
            number: block.number(),
            computed,
            claimed: block.hash,
        });
    }
    Ok(())
}

/// Checks that a block's parallel transaction, sender, and receipt lists have the same length.
pub(crate) fn check_lists(block: &BlockRecord) -> Result<(), Malformed> {
    let count = block.transactions.len();
    if block.senders.len() == count && block.receipts.len() == count {
        return Ok(());
    }
    Err(Malformed(format!(
        "block {} has {count} transactions, {} senders and {} receipts",
        block.number(),
        block.senders.len(),
        block.receipts.len()
    )))
}
