//! Validated blocks, encoded as the rows a [`Writer`](crate::Writer) stages.

use crate::{
    execution::ExecutionRules,
    rows::{
        self, AddressLog, AddressLogs, BlobGas, Exec, Receipt, ReceiptChunk, TopicGroup, TopicLogs,
        Tx, TxChunk, TxFee, TxHashes, Withdrawals, BLOCK_CHUNK_BYTES, LOG_CHUNK_BYTES,
    },
    schema::{self, Account, Key, Malformed, MAX_TOPICS},
    types::{BlockRecord, HeaderRecord, StateDiff},
};
use alloy_consensus::{
    proofs::calculate_withdrawals_root, Eip658Value, Header, Transaction as _, TxEnvelope,
    Typed2718 as _,
};
use alloy_eips::{eip2718::Decodable2718 as _, eip4895::Withdrawal};
use alloy_primitives::{keccak256, Address, Bloom, Log, TxKind, B256};
use bytes::Bytes;
use commonware_codec::{DecodeExt as _, Encode as _};
use exoware_sdk::limits::MAX_VALUE_LEN;
use std::collections::{BTreeMap, BTreeSet};

/// Why a block cannot be stored.
#[derive(Debug, thiserror::Error)]
pub enum PrepareError {
    /// The block breaks a rule of its format, or does not fit the row format.
    #[error("malformed block: {0}")]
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
}

/// Metadata extracted from one raw EIP-2718 transaction by a [`ChainCodec`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedTxMeta {
    /// EIP-2718 transaction type byte (`0x00..=0x04` or custom e.g. `0x7a`).
    pub tx_type: u8,
    /// Canonical transaction hash (`keccak256(raw)`).
    pub tx_hash: B256,
    /// Call target or contract creation.
    pub kind: TxKind,
    /// Sender nonce used for `CREATE` address derivation when `kind == TxKind::Create`.
    pub nonce: u64,
    /// Effective gas price paid in this block.
    pub effective_gas_price: u128,
    /// Max fee per gas (used to decide whether to include the tx in fee-history sampling).
    pub max_fee_per_gas: u128,
    /// Optional `(blob_gas_used, blob_gas_price)` for blob-carrying transactions.
    pub blob_gas: Option<(u64, u128)>,
}

/// Chain-specific transaction metadata decoder used by [`PreparedBlock::with_codec`].
///
/// [`EthereumCodec`] implements standard Ethereum EIP-2718 (`0x00..=0x04`). Chains with custom
/// transaction types (such as `0x7a` Post-Quantum / Native AA envelopes) implement this trait so
/// [`PreparedBlock::with_codec`] can index them into Format v0 rows with zero wire-format changes.
pub trait ChainCodec: Send + Sync + 'static {
    /// Extracts receipt/index metadata from one raw EIP-2718 transaction in `header`.
    fn decode_tx_meta<R: ExecutionRules>(
        &self,
        raw: &[u8],
        header: &Header,
        rules: &R,
    ) -> Result<DecodedTxMeta, Malformed>;
}

/// Default [`ChainCodec`] supporting standard Ethereum EIP-2718 envelopes (`0x00..=0x04`).
#[derive(Clone, Copy, Debug, Default)]
pub struct EthereumCodec;

impl ChainCodec for EthereumCodec {
    fn decode_tx_meta<R: ExecutionRules>(
        &self,
        raw: &[u8],
        header: &Header,
        rules: &R,
    ) -> Result<DecodedTxMeta, Malformed> {
        let tx = ethereum_tx(raw).map_err(Malformed)?;
        Ok(DecodedTxMeta {
            tx_type: tx.ty(),
            tx_hash: *tx.tx_hash(),
            kind: tx.kind(),
            nonce: tx.nonce(),
            effective_gas_price: rules.effective_gas_price(&tx, header),
            max_fee_per_gas: tx.max_fee_per_gas(),
            blob_gas: tx
                .blob_gas_used()
                .map(|used| (used, rules.blob_base_fee(header))),
        })
    }
}

/// Receipt input for [`PreparedBlock::with_codec`], supporting arbitrary EIP-2718 `tx_type: u8`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomReceiptInput {
    /// EIP-2718 transaction type byte (must match `DecodedTxMeta::tx_type`).
    pub tx_type: u8,
    /// Post-Byzantium success status or pre-Byzantium state root.
    pub status: Eip658Value,
    /// Cumulative gas used in the block after this transaction.
    pub cumulative_gas_used: u64,
    /// Logs emitted by this transaction.
    pub logs: Vec<Log>,
    /// Receipt logs bloom (must be either `Bloom::ZERO` or exact `logs_bloom(&logs)`).
    pub logs_bloom: Bloom,
}

/// Block input for [`PreparedBlock::with_codec`], allowing chains with custom EIP-2718
/// transaction types (such as `0x7a`) to stage Format v0 rows without wrapping receipts in
/// `alloy_consensus::ReceiptEnvelope`.
#[derive(Clone, Debug)]
pub struct CustomBlockInput<'a> {
    /// Consensus block header.
    pub header: &'a Header,
    /// Block hash (`header.hash_slow()`).
    pub hash: B256,
    /// Raw EIP-2718 encoded transactions.
    pub transactions: &'a [alloy_primitives::Bytes],
    /// Pre-recovered senders parallel to `transactions`.
    pub senders: &'a [Address],
    /// Execution receipts parallel to `transactions`.
    pub receipts: &'a [CustomReceiptInput],
    /// EIP-4895 withdrawals.
    pub withdrawals: &'a [Withdrawal],
}

/// A block that passed its chain's checks, encoded as Store rows.
///
/// This is the only input a [`Writer`](crate::Writer) takes blocks in. Each constructor owns the
/// rules of one block format, so staging a prepared block checks nothing again. The rows are a
/// deterministic function of the input.
#[derive(Clone, Debug)]
pub struct PreparedBlock {
    number: u64,
    hash: B256,
    rows: Vec<(Key, Bytes)>,
}

impl PreparedBlock {
    /// Prepares an Ethereum block and the state changes it made.
    ///
    /// Gas prices, blob prices, and blob limits are computed with the chain's `rules` and stored.
    /// Readers serve the stored values, so `rules` must not change for blocks already stored.
    ///
    /// Checks that:
    /// - the header hashes to `block.hash`
    /// - there is one sender and one receipt per transaction, and the receipt has its type
    /// - each receipt bloom is all zero or exactly that of its logs
    /// - the withdrawals match the header's withdrawals root, and are empty without one
    /// - each transaction is the exact EIP-2718 encoding found in a mined block, without a blob
    ///   sidecar
    /// - each bytecode in `diff` hashes to its code hash
    /// - no transaction is in the block twice, and `diff` has one entry for an account and one for
    ///   a slot, so that no key is written twice with different values
    /// - `diff` is empty for block 0, whose state is the allocation of
    ///   [`Writer::stage_genesis`](crate::Writer::stage_genesis)
    /// - every row fits the Store's value limit
    ///
    /// Everything else is trusted. In particular, transactions and receipts are not compared with
    /// their roots in the header.
    pub fn ethereum<R: ExecutionRules>(
        block: &BlockRecord,
        diff: &StateDiff,
        rules: &R,
    ) -> Result<Self, PrepareError> {
        let number = block.number();
        block.check_lists()?;
        let computed = block.header.hash_slow();
        if computed != block.hash {
            return Err(PrepareError::HashMismatch {
                number,
                computed,
                claimed: block.hash,
            });
        }

        let committed = block.header.withdrawals_root;
        if committed.is_some() || !block.withdrawals.is_empty() {
            let computed = calculate_withdrawals_root(&block.withdrawals);
            if committed != Some(computed) {
                return Err(Malformed(format!(
                    "block {number} withdrawals hash to root {computed}, but the header commits \
                     to {committed:?}"
                ))
                .into());
            }
        }

        let header = &block.header;
        let base_fee = header.base_fee_per_gas.unwrap_or_default();
        let mut receipts = Vec::with_capacity(block.receipts.len());
        let mut fees = Vec::with_capacity(block.receipts.len());
        let mut hashes = BTreeSet::new();
        for (index, raw) in block.transactions.iter().enumerate() {
            let invalid = |err| Malformed(format!("block {number} tx {index} {err}"));
            let tx = ethereum_tx(raw).map_err(invalid)?;
            if !hashes.insert(*tx.tx_hash()) {
                return Err(invalid("is in the block twice".into()).into());
            }
            let (sender, receipt) = (block.senders[index], &block.receipts[index]);
            let receipt = Receipt::new(rules, header, &tx, sender, receipt)
                .map_err(|Malformed(err)| invalid(err))?;
            fees.push(TxFee {
                tip: receipt.gas_price.saturating_sub(base_fee.into()),
                gas_used: block.gas_used(index).unwrap_or_default(),
                sampled: tx.max_fee_per_gas() != 0,
            });
            receipts.push(receipt);
        }
        let exec = Exec {
            gas_used: header.gas_used,
            gas_limit: header.gas_limit,
            base_fee,
            blob_gas_used: header.blob_gas_used.unwrap_or_default(),
            blob_gas_limit: rules.blob_gas_limit(header),
            blob_base_fee: rules.blob_base_fee(header),
            txs: fees,
        };

        for code in &diff.code {
            let actual = keccak256(&code.code);
            if actual != code.hash {
                return Err(Malformed(format!(
                    "block {number} code hash mismatch: declared {}, actual {actual}",
                    code.hash
                ))
                .into());
            }
        }

        // Two entries for one key would be two rows with that key. Which of them the Store keeps
        // would depend on the order of its writes.
        let mut accounts = BTreeSet::new();
        let mut twice = diff.accounts.iter();
        if let Some(twice) = twice.find(|account| !accounts.insert(account.address)) {
            let address = twice.address;
            return Err(Malformed(format!(
                "block {number} has two entries for account {address}"
            ))
            .into());
        }
        let mut slots = BTreeSet::new();
        let mut twice = diff.storage.iter();
        if let Some(twice) = twice.find(|slot| !slots.insert((slot.address, slot.slot))) {
            let (address, slot) = (twice.address, twice.slot);
            return Err(Malformed(format!(
                "block {number} has two entries for slot {slot} of {address}"
            ))
            .into());
        }
        if number == 0 && *diff != StateDiff::default() {
            let err = "block 0 has a state diff, but its state is the genesis allocation";
            return Err(Malformed(err.into()).into());
        }
        Ok(Self::encode(block, diff, receipts, &exec)?)
    }

    /// Prepares a block whose transactions may include custom EIP-2718 types (such as `0x7a`
    /// Post-Quantum / Native AA) decoded by `codec`.
    ///
    /// Enforces the exact same Format v0 storage invariants as [`Self::ethereum`] (header hash,
    /// withdrawals root, unique transaction hashes, matching receipt types and blooms, code hash
    /// integrity, deduplicated account/storage diffs, empty block-0 diff, header RLP round-trip,
    /// and `MAX_VALUE_LEN`), producing 100% Format v0 compatible Store rows.
    pub fn with_codec<R: ExecutionRules, C: ChainCodec>(
        block: &CustomBlockInput<'_>,
        diff: &StateDiff,
        rules: &R,
        codec: &C,
    ) -> Result<Self, PrepareError> {
        let number = block.header.number;
        if block.transactions.len() != block.senders.len()
            || block.transactions.len() != block.receipts.len()
        {
            return Err(Malformed(format!(
                "block {number} list lengths differ: {} txs, {} senders, {} receipts",
                block.transactions.len(),
                block.senders.len(),
                block.receipts.len()
            ))
            .into());
        }
        let computed = block.header.hash_slow();
        if computed != block.hash {
            return Err(PrepareError::HashMismatch {
                number,
                computed,
                claimed: block.hash,
            });
        }

        let committed = block.header.withdrawals_root;
        if committed.is_some() || !block.withdrawals.is_empty() {
            let computed = calculate_withdrawals_root(block.withdrawals);
            if committed != Some(computed) {
                return Err(Malformed(format!(
                    "block {number} withdrawals hash to root {computed}, but the header commits \
                     to {committed:?}"
                ))
                .into());
            }
        }

        let header = block.header;
        let base_fee = header.base_fee_per_gas.unwrap_or_default();
        let mut receipts = Vec::with_capacity(block.receipts.len());
        let mut fees = Vec::with_capacity(block.receipts.len());
        let mut hashes = BTreeSet::new();
        let mut prev_cumulative = 0u64;

        for (index, raw) in block.transactions.iter().enumerate() {
            let invalid = |err| Malformed(format!("block {number} tx {index} {err}"));
            if raw.is_empty() {
                return Err(invalid("has empty raw transaction bytes".into()).into());
            }
            let meta = codec
                .decode_tx_meta(raw, header, rules)
                .map_err(|Malformed(err)| invalid(err))?;
            // Independently verify the outer EIP-2718 discriminator byte matches `meta.tx_type`:
            // untagged legacy RLP lists begin with `>= 0xc0` (type `0x00`), while typed EIP-2718
            // envelopes begin with their type byte in `0x01..=0x7f`.
            let first = raw[0];
            if first >= 0xc0 {
                if meta.tx_type != 0 {
                    return Err(invalid(format!(
                        "legacy RLP bytes (0x{first:02x}) decoded as non-legacy type 0x{:02x}",
                        meta.tx_type
                    ))
                    .into());
                }
            } else if first <= 0x7f {
                if first == 0 || first != meta.tx_type {
                    return Err(invalid(format!(
                        "outer EIP-2718 type byte 0x{first:02x} does not match decoded type 0x{:02x}",
                        meta.tx_type
                    ))
                    .into());
                }
            } else {
                return Err(invalid(format!(
                    "invalid EIP-2718 leading byte 0x{first:02x} (expected 0x01..=0x7f or >= 0xc0)"
                ))
                .into());
            }
            let actual_hash = keccak256(raw);
            if meta.tx_hash != actual_hash {
                return Err(invalid(format!(
                    "decoded tx_hash {} does not match keccak256(raw) {actual_hash}",
                    meta.tx_hash
                ))
                .into());
            }
            if !hashes.insert(meta.tx_hash) {
                return Err(invalid("is in the block twice".into()).into());
            }
            let r_in = &block.receipts[index];
            if meta.tx_type != r_in.tx_type {
                return Err(invalid(format!(
                    "type 0x{:02x} has a receipt of type 0x{:02x}",
                    meta.tx_type, r_in.tx_type
                ))
                .into());
            }
            let gas_used = r_in
                .cumulative_gas_used
                .checked_sub(prev_cumulative)
                .ok_or_else(|| invalid("cumulative gas decreased".into()))?;
            prev_cumulative = r_in.cumulative_gas_used;

            let receipt = Receipt::from_custom(
                meta.tx_type,
                r_in.status,
                r_in.cumulative_gas_used,
                r_in.logs.clone(),
                r_in.logs_bloom,
                meta.tx_hash,
                block.senders[index],
                meta.kind,
                meta.nonce,
                meta.effective_gas_price,
                meta.blob_gas.map(|(used, price)| BlobGas { used, price }),
            )
            .map_err(|Malformed(err)| invalid(err))?;
            fees.push(TxFee {
                tip: receipt.gas_price.saturating_sub(base_fee.into()),
                gas_used,
                sampled: meta.max_fee_per_gas != 0,
            });
            receipts.push(receipt);
        }

        let exec = Exec {
            gas_used: header.gas_used,
            gas_limit: header.gas_limit,
            base_fee,
            blob_gas_used: header.blob_gas_used.unwrap_or_default(),
            blob_gas_limit: rules.blob_gas_limit(header),
            blob_base_fee: rules.blob_base_fee(header),
            txs: fees,
        };

        for code in &diff.code {
            let actual = keccak256(&code.code);
            if actual != code.hash {
                return Err(Malformed(format!(
                    "block {number} code hash mismatch: declared {}, actual {actual}",
                    code.hash
                ))
                .into());
            }
        }
        let mut accounts = BTreeSet::new();
        if let Some(twice) = diff.accounts.iter().find(|a| !accounts.insert(a.address)) {
            return Err(Malformed(format!(
                "block {number} has two entries for account {}",
                twice.address
            ))
            .into());
        }
        let mut slots = BTreeSet::new();
        if let Some(twice) = diff
            .storage
            .iter()
            .find(|s| !slots.insert((s.address, s.slot)))
        {
            return Err(Malformed(format!(
                "block {number} has two entries for slot {} of {}",
                twice.slot, twice.address
            ))
            .into());
        }
        if number == 0 && *diff != StateDiff::default() {
            let err = "block 0 has a state diff, but its state is the genesis allocation";
            return Err(Malformed(err.into()).into());
        }

        // Materialize a temporary BlockRecord shell for `Self::encode` (receipts are already
        // encoded in `receipts` above; `encode` only reads header, hash, size, transactions,
        // senders, and withdrawals from `block`).
        let mut record = BlockRecord::new(
            block.header.clone(),
            block.transactions.to_vec(),
            block.senders.to_vec(),
            Vec::new(),
        );
        record.withdrawals = block.withdrawals.to_vec();
        Ok(Self::encode(&record, diff, receipts, &exec)?)
    }

    /// Encodes the rows of a checked block. Fails only if the block does not fit the row format.
    ///
    /// `receipts` are those of `block` in stored form.
    fn encode(
        block: &BlockRecord,
        diff: &StateDiff,
        receipts: Vec<Receipt>,
        exec: &Exec,
    ) -> Result<Self, Malformed> {
        let number = block.number();
        let mut rows = Vec::new();

        // Transaction lookups.
        for (index, receipt) in (0u32..).zip(&receipts) {
            rows.push((
                schema::transaction(receipt.tx_hash, number),
                schema::transaction_value(index),
            ));
        }
        encode_logs(block, &receipts, &mut rows)?;

        // State. Every deletion also gets an `ACCOUNT_CLEAR` row, because slot reads rely on it
        // alone to hide the slots of a deleted account.
        let mut exists = BTreeMap::new();
        let mut cleared: BTreeSet<Address> = diff.cleared_storage.iter().copied().collect();
        for account in &diff.accounts {
            let value = if account.exists {
                Account::new(account.nonce, account.balance, account.code_hash).encode()
            } else {
                cleared.insert(account.address);
                Bytes::new()
            };
            rows.push((schema::account(account.address, number), value));
            exists.insert(account.address, account.exists);
        }
        for address in cleared {
            // If the account exists at block end, clear only slots from prior blocks (`< number`)
            // so newly written storage in this block remains visible.
            let strict_before = exists.get(&address).copied().unwrap_or(true);
            rows.push((
                schema::account_clear(address, number),
                schema::account_clear_value(strict_before),
            ));
        }
        for slot in &diff.storage {
            rows.push((
                schema::storage(slot.address, slot.slot, number),
                schema::storage_value(&slot.value),
            ));
        }
        for code in &diff.code {
            rows.push((schema::code(code.hash), code.code.0.clone()));
        }

        // Header and hash lookup. RLP cannot express every combination of optional header fields,
        // and one it cannot would be unreadable.
        let header = HeaderRecord::from(block);
        let value = header.encode();
        if HeaderRecord::decode(value.clone()).ok().as_ref() != Some(&header) {
            return Err(Malformed(format!(
                "block {number} header does not decode from its own encoding"
            )));
        }
        rows.push((schema::header(number), value));
        rows.push((schema::block_hash(block.hash, number), Bytes::new()));

        // Body.
        if !receipts.is_empty() {
            let hashes = receipts.iter().map(|receipt| receipt.tx_hash).collect();
            rows.push((schema::tx_hashes(number), TxHashes(hashes).encode()));
        }
        if block.header.withdrawals_root.is_some() {
            let withdrawals = Withdrawals(block.withdrawals.clone());
            rows.push((schema::withdrawals(number), withdrawals.encode()));
        }
        let txs = block.transactions.iter().zip(&block.senders);
        let txs = txs.map(|(raw, &sender)| Tx {
            sender,
            raw: raw.clone(),
        });
        for (first, txs) in rows::chunk(txs.collect(), BLOCK_CHUNK_BYTES) {
            rows.push((schema::txs(number, first), TxChunk(txs).encode()));
        }

        // Execution results.
        rows.push((schema::exec(number), exec.encode()));
        let (mut first_log, mut gas_before) = (0u32, 0u64);
        for (first, receipts) in rows::chunk(receipts, BLOCK_CHUNK_BYTES) {
            let chunk = ReceiptChunk {
                block_hash: block.hash,
                timestamp: block.header.timestamp,
                first_log,
                gas_before,
                receipts,
            };
            rows.push((schema::receipts(number, first), chunk.encode()));
            for receipt in chunk.receipts {
                // Cannot overflow, because every log above has an index in a `u32`.
                first_log += receipt.inner.logs.len() as u32;
                gas_before = receipt.inner.cumulative_gas_used;
            }
        }

        for (key, value) in &rows {
            if value.len() > MAX_VALUE_LEN {
                return Err(Malformed(format!(
                    "block {number} has a {}-byte row in family {:#04x}, over the limit of \
                     {MAX_VALUE_LEN}",
                    value.len(),
                    key[0]
                )));
            }
        }
        Ok(Self {
            number,
            hash: block.hash,
            rows,
        })
    }

    /// Block height.
    pub const fn number(&self) -> u64 {
        self.number
    }

    /// Block hash.
    pub const fn hash(&self) -> B256 {
        self.hash
    }

    pub(crate) fn rows(&self) -> &[(Key, Bytes)] {
        &self.rows
    }
}

/// Encodes the `LOG_ADDRESS` and `LOG_TOPIC` rows of a block with `receipts`.
fn encode_logs(
    block: &BlockRecord,
    receipts: &[Receipt],
    rows: &mut Vec<(Key, Bytes)>,
) -> Result<(), Malformed> {
    let number = block.number();
    let mut contracts: BTreeMap<Address, Vec<AddressLog>> = BTreeMap::new();
    let mut indexes = 0u32..=u32::MAX;
    for (tx_index, receipt) in (0u32..).zip(receipts) {
        for log in &receipt.inner.logs {
            let index = indexes
                .next()
                .ok_or_else(|| Malformed(format!("block {number} has more than 2^32 logs")))?;
            let topics = log.topics().len();
            if topics > MAX_TOPICS {
                return Err(Malformed(format!(
                    "block {number} log {index} has {topics} topics"
                )));
            }
            contracts.entry(log.address).or_default().push(AddressLog {
                index,
                tx_index,
                tx_hash: receipt.tx_hash,
                data: log.data.clone(),
            });
        }
    }

    // Contracts are in order, and so are the rows of each. So every topic gets its groups in order.
    let mut topics: BTreeMap<(u8, B256), TopicLogs> = BTreeMap::new();
    for (address, logs) in contracts {
        for (_, logs) in rows::chunk(logs, LOG_CHUNK_BYTES) {
            let first = logs[0].index;
            for log in &logs {
                for (position, topic) in (0u8..).zip(log.data.topics()) {
                    let TopicLogs(groups) = topics.entry((position, *topic)).or_default();
                    match groups.last_mut() {
                        Some(group) if (group.address, group.first) == (address, first) => {
                            group.logs.push(log.index);
                        }
                        _ => groups.push(TopicGroup {
                            address,
                            first,
                            logs: vec![log.index],
                        }),
                    }
                }
            }
            let row = AddressLogs {
                block_hash: block.hash,
                timestamp: block.header.timestamp,
                logs,
            };
            rows.push((schema::log_address(address, number, first), row.encode()));
        }
    }
    for ((position, topic), logs) in topics {
        rows.push((schema::log_topic(position, topic, number), logs.encode()));
    }
    Ok(())
}

/// Decodes a mined transaction encoded in exactly `raw`.
fn ethereum_tx(raw: &[u8]) -> Result<TxEnvelope, String> {
    let envelope = TxEnvelope::decode_2718_exact(raw)
        .map_err(|err| format!("failed EIP-2718 decoding: {err}"))?;
    if matches!(
        &envelope,
        TxEnvelope::Eip4844(signed) if signed.tx().as_with_sidecar().is_some()
    ) {
        return Err("uses pooled EIP-4844 encoding with sidecar".into());
    }
    let hash = keccak256(raw);
    if hash != *envelope.tx_hash() {
        return Err(format!(
            "raw bytes hash to {hash}, but its transaction hash is {}",
            envelope.tx_hash()
        ));
    }
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        execution::{ExecutionError, ForkSchedule, StandardEvmRules},
        types::{AccountDiff, CodeDiff, StorageDiff},
    };
    use alloy_consensus::{
        constants::EMPTY_WITHDRAWALS, Eip658Value, Header, Receipt, ReceiptEnvelope,
        SignableTransaction as _, TxEip1559, TxEip4844, TxEip4844WithSidecar,
    };
    use alloy_eips::{
        eip2718::Encodable2718 as _, eip4844::BlobTransactionSidecar, eip4895::Withdrawal,
    };
    use alloy_primitives::{bytes, Bloom, Log, Signature, U256};
    use evm2::{env::BlockEnv, evm::DynDatabase, BaseEvmTypes, Evm, SpecId};

    const WITHDRAWAL: Withdrawal = Withdrawal {
        index: 1,
        validator_index: 2,
        address: Address::repeat_byte(3),
        amount: 4,
    };

    fn prepare(block: &BlockRecord, diff: &StateDiff) -> Result<PreparedBlock, PrepareError> {
        let rules = StandardEvmRules::new(1, ForkSchedule::osaka());
        PreparedBlock::ethereum(block, diff, &rules)
    }

    /// Rules of a chain that sets its own prices and blob limit.
    struct Priced(StandardEvmRules);

    impl ExecutionRules for Priced {
        type Types = BaseEvmTypes;

        fn chain_id(&self) -> u64 {
            self.0.chain_id()
        }

        fn spec_at(&self, number: u64, timestamp: u64) -> Result<SpecId, ExecutionError> {
            self.0.spec_at(number, timestamp)
        }

        fn block_env(&self, header: &Header) -> BlockEnv<BaseEvmTypes> {
            self.0.block_env(header)
        }

        fn build_evm<'a>(
            &self,
            spec: SpecId,
            block: BlockEnv<BaseEvmTypes>,
            database: impl DynDatabase + 'a,
            call_mode: bool,
        ) -> Evm<'a, BaseEvmTypes> {
            self.0.build_evm(spec, block, database, call_mode)
        }

        fn configure_evm(
            &self,
            evm: &mut Evm<'static, BaseEvmTypes>,
            spec: SpecId,
            block: BlockEnv<BaseEvmTypes>,
            call_mode: bool,
        ) {
            self.0.configure_evm(evm, spec, block, call_mode);
        }

        fn effective_gas_price(&self, _: &TxEnvelope, _: &Header) -> u128 {
            150
        }

        fn blob_base_fee(&self, _: &Header) -> u128 {
            9
        }

        fn blob_gas_limit(&self, _: &Header) -> u64 {
            77
        }
    }

    fn raw_tx(tx: impl Into<TxEnvelope>) -> alloy_primitives::Bytes {
        tx.into().encoded_2718().into()
    }

    fn receipt(logs: Vec<Log>) -> ReceiptEnvelope {
        let receipt = Receipt {
            status: Eip658Value::Eip658(true),
            cumulative_gas_used: 21_000,
            logs,
        };
        ReceiptEnvelope::Eip1559(receipt.with_bloom())
    }

    /// A valid block with one transaction, one withdrawal, and one deployed contract.
    fn valid() -> (BlockRecord, StateDiff) {
        let header = Header {
            number: 7,
            base_fee_per_gas: Some(1),
            withdrawals_root: Some(calculate_withdrawals_root(&[WITHDRAWAL])),
            ..Header::default()
        };
        let tx = TxEip1559::default().into_signed(Signature::test_signature());
        let block = BlockRecord::new(
            header,
            vec![raw_tx(tx)],
            vec![Address::ZERO],
            vec![receipt(vec![])],
        )
        .with_withdrawals(vec![WITHDRAWAL]);
        let code = bytes!("6000");
        let diff = StateDiff {
            code: vec![CodeDiff {
                hash: keccak256(&code),
                code,
            }],
            ..StateDiff::default()
        };
        (block, diff)
    }

    fn set_withdrawals_root(block: &mut BlockRecord, root: Option<B256>) {
        block.header.withdrawals_root = root;
        block.hash = block.header.hash_slow();
    }

    /// Applies `change` to a valid block and returns why it is malformed.
    fn malformed(change: impl FnOnce(&mut BlockRecord, &mut StateDiff)) -> String {
        let (mut block, mut diff) = valid();
        change(&mut block, &mut diff);
        match prepare(&block, &diff) {
            Err(PrepareError::Malformed(Malformed(reason))) => reason,
            other => panic!("expected a malformed block, got {other:?}"),
        }
    }

    #[test]
    fn valid_block_is_prepared() {
        let (block, diff) = valid();
        let prepared = prepare(&block, &diff).unwrap();
        assert_eq!((prepared.number(), prepared.hash()), (7, block.hash));
    }

    #[test]
    fn prices_come_from_the_rules() {
        // A blob transaction in a block with a base fee of 1.
        let (mut block, diff) = valid();
        block.transactions[0] =
            raw_tx(TxEip4844::default().into_signed(Signature::test_signature()));
        block.receipts[0] =
            ReceiptEnvelope::Eip4844(block.receipts[0].clone().into_receipt().with_bloom());
        let rules = Priced(StandardEvmRules::new(1, ForkSchedule::osaka()));
        let prepared = PreparedBlock::ethereum(&block, &diff, &rules).unwrap();
        let row = |family| {
            let mut rows = prepared.rows().iter().filter(|(key, _)| key[0] == family);
            rows.next().unwrap().1.clone()
        };

        let exec = Exec::decode(row(0x07)).unwrap();
        assert_eq!((exec.blob_base_fee, exec.blob_gas_limit), (9, 77));
        assert_eq!(exec.txs[0].tip, 149);
        let receipt = &ReceiptChunk::decode(row(0x08)).unwrap().receipts[0];
        assert_eq!(receipt.gas_price, 150);
        assert_eq!(receipt.blob.map(|blob| blob.price), Some(9));
    }

    #[test]
    fn header_must_hash_to_the_claimed_hash() {
        let (mut block, diff) = valid();
        let sealed = block.hash;
        block.hash = B256::repeat_byte(9);
        assert!(matches!(
            prepare(&block, &diff),
            Err(PrepareError::HashMismatch { number: 7, computed, claimed })
                if computed == sealed && claimed == B256::repeat_byte(9)
        ));
    }

    #[test]
    fn withdrawals_must_match_the_header() {
        let changed = Withdrawal {
            amount: 5,
            ..WITHDRAWAL
        };
        let root = calculate_withdrawals_root(&[WITHDRAWAL]);
        for (committed, withdrawals, accepted) in [
            (Some(root), vec![WITHDRAWAL], true),
            (Some(EMPTY_WITHDRAWALS), vec![], true),
            (None, vec![], true),
            (Some(root), vec![changed], false),
            // Committed by the header, but missing.
            (Some(root), vec![], false),
            // Present, but not committed by the header.
            (Some(EMPTY_WITHDRAWALS), vec![WITHDRAWAL], false),
            (None, vec![WITHDRAWAL], false),
        ] {
            let (mut block, diff) = valid();
            set_withdrawals_root(&mut block, committed);
            block.withdrawals = withdrawals;
            match prepare(&block, &diff) {
                Ok(_) => assert!(accepted, "accepted {committed:?}"),
                Err(PrepareError::Malformed(Malformed(reason))) => {
                    assert!(!accepted, "rejected {committed:?}");
                    assert!(reason.contains("withdrawals"), "{reason}");
                }
                Err(other) => panic!("unexpected error: {other}"),
            }
        }
    }

    #[test]
    fn lists_must_have_equal_lengths() {
        for reason in [
            malformed(|block, _| block.senders.clear()),
            malformed(|block, _| block.receipts.clear()),
            malformed(|block, _| block.transactions.clear()),
        ] {
            assert!(reason.contains("transactions"), "{reason}");
        }
    }

    #[test]
    fn transactions_must_be_exact_mined_encodings() {
        let decoding = "tx 0 failed EIP-2718 decoding";
        let garbage = malformed(|block, _| block.transactions[0] = bytes!("ffffff"));
        assert!(garbage.contains(decoding), "{garbage}");
        let trailing = malformed(|block, _| {
            let mut raw = block.transactions[0].to_vec();
            raw.push(0);
            block.transactions[0] = raw.into();
        });
        assert!(trailing.contains(decoding), "{trailing}");

        // The pooled form of a blob transaction decodes, but does not hash to its transaction
        // hash. The mined form is accepted.
        let signature = Signature::test_signature();
        let mined = raw_tx(TxEip4844::default().into_signed(signature));
        let pooled = TxEip4844WithSidecar::from_tx_and_sidecar(
            TxEip4844::default(),
            BlobTransactionSidecar::default(),
        );
        let pooled = raw_tx(pooled.into_signed(signature));
        assert!(TxEnvelope::decode_2718_exact(&pooled).is_ok());
        let sidecar = malformed(|block, _| block.transactions[0] = pooled);
        assert!(sidecar.contains("sidecar"), "{sidecar}");
        let (mut block, diff) = valid();
        block.transactions[0] = mined;
        let ReceiptEnvelope::Eip1559(receipt) = block.receipts[0].clone() else {
            unreachable!()
        };
        block.receipts[0] = ReceiptEnvelope::Eip4844(receipt);
        assert!(prepare(&block, &diff).is_ok());
    }

    #[test]
    fn receipts_must_have_the_type_of_their_transaction() {
        let reason = malformed(|block, _| {
            let receipt = block.receipts[0].clone().into_receipt();
            block.receipts[0] = ReceiptEnvelope::Legacy(receipt.with_bloom());
        });
        assert!(reason.contains("tx 0 type"), "{reason}");
    }

    #[test]
    fn receipt_blooms_must_be_exact_or_zero() {
        let log = Log::new_unchecked(Address::ZERO, vec![B256::ZERO], bytes!(""));
        let with_bloom = |bloom: Bloom| {
            let mut receipt = receipt(vec![log.clone()]);
            receipt.as_receipt_with_bloom_mut().unwrap().logs_bloom = bloom;
            receipt
        };
        let exact = *receipt(vec![log.clone()]).logs_bloom();
        let zero_bloom = |block: &BlockRecord| {
            let prepared = prepare(block, &StateDiff::default()).unwrap();
            let mut receipts = prepared.rows().iter().filter(|(key, _)| key[0] == 0x08);
            let (_, value) = receipts.next().unwrap();
            ReceiptChunk::decode(value.clone()).unwrap().receipts[0].zero_bloom
        };
        for (bloom, flagged) in [(exact, false), (Bloom::ZERO, true)] {
            let (mut block, _) = valid();
            block.receipts[0] = with_bloom(bloom);
            assert_eq!(zero_bloom(&block), flagged);
        }
        // Without logs, the zero bloom is the exact one.
        assert!(!zero_bloom(&valid().0));
        // Covers the log, but has more bits than its bloom.
        let reason = malformed(|block, _| {
            block.receipts[0] = with_bloom(Bloom::repeat_byte(0xff));
        });
        assert!(reason.contains("bloom"), "{reason}");
        // Bits without a log.
        let reason = malformed(|block, _| {
            block.receipts[0]
                .as_receipt_with_bloom_mut()
                .unwrap()
                .logs_bloom = exact;
        });
        assert!(reason.contains("bloom"), "{reason}");
    }

    #[test]
    fn headers_must_survive_their_encoding() {
        // RLP omits the missing base fee, so the withdrawals root would be read in its place.
        let reason = malformed(|block, _| {
            block.header.base_fee_per_gas = None;
            block.hash = block.header.hash_slow();
        });
        assert!(reason.contains("does not decode"), "{reason}");
    }

    #[test]
    fn rows_must_fit_the_value_limit() {
        // The code row is exactly its bytes, so it can sit on the limit.
        for (len, accepted) in [(MAX_VALUE_LEN, true), (MAX_VALUE_LEN + 1, false)] {
            let (block, mut diff) = valid();
            let code = alloy_primitives::Bytes::from(vec![0; len]);
            diff.code[0] = CodeDiff {
                hash: keccak256(&code),
                code,
            };
            assert_eq!(prepare(&block, &diff).is_ok(), accepted, "{len}");
        }
        // Each log fits a row of its own, but their receipt does not.
        let log = Log::new_unchecked(Address::ZERO, vec![], vec![0; MAX_VALUE_LEN / 2].into());
        let reason = malformed(|block, _| block.receipts[0] = receipt(vec![log.clone(), log]));
        assert!(reason.contains("family 0x08"), "{reason}");
    }

    /// A block has a hash list only with transactions, and a withdrawals list only with a root.
    #[test]
    fn lists_are_stored_only_when_the_block_has_them() {
        let items = |block: &BlockRecord| {
            let prepared = prepare(block, &StateDiff::default()).unwrap();
            let items = prepared.rows().iter().filter(|(key, _)| key[0] == 0x06);
            items
                .map(|(key, value)| (key[1], value.to_vec()))
                .collect::<Vec<_>>()
        };
        let empty = |header| BlockRecord::new(header, vec![], vec![], vec![]);
        assert!(items(&empty(Header::default())).is_empty());
        let header = Header {
            base_fee_per_gas: Some(1),
            withdrawals_root: Some(EMPTY_WITHDRAWALS),
            ..Header::default()
        };
        assert_eq!(items(&empty(header)), [(2, vec![0])]);
        let kinds: Vec<_> = items(&valid().0)
            .into_iter()
            .map(|(kind, _)| kind)
            .collect();
        assert_eq!(kinds, [1, 2]);
    }

    #[test]
    fn preparing_twice_gives_the_same_rows() {
        let (block, diff) = valid();
        let rows = |()| prepare(&block, &diff).unwrap().rows().to_vec();
        assert_eq!(rows(()), rows(()));
    }

    #[test]
    fn code_must_hash_to_its_code_hash() {
        let reason = malformed(|_, diff| diff.code[0].hash = B256::repeat_byte(9));
        assert!(reason.contains("code hash mismatch"), "{reason}");
    }

    /// No key gets two values. The same address twice in `cleared_storage` is one row.
    #[test]
    fn keys_are_written_once() {
        let account = |balance: u64| AccountDiff {
            address: Address::ZERO,
            exists: true,
            balance: U256::from(balance),
            nonce: 0,
            code_hash: B256::ZERO,
        };
        let reason = malformed(|_, diff| diff.accounts = vec![account(1), account(2)]);
        assert!(reason.contains("two entries for account"), "{reason}");

        let slot = |value: u64| StorageDiff {
            address: Address::ZERO,
            slot: U256::from(1),
            value: U256::from(value),
        };
        let reason = malformed(|_, diff| diff.storage = vec![slot(1), slot(2)]);
        assert!(reason.contains("two entries for slot"), "{reason}");

        let reason = malformed(|block, _| {
            block.transactions.push(block.transactions[0].clone());
            block.senders.push(block.senders[0]);
            block.receipts.push(block.receipts[0].clone());
        });
        assert!(reason.contains("tx 1 is in the block twice"), "{reason}");

        let (block, mut diff) = valid();
        diff.cleared_storage = vec![Address::ZERO; 2];
        let prepared = prepare(&block, &diff).unwrap();
        let mut keys: Vec<_> = prepared.rows().iter().map(|(key, _)| key).collect();
        let rows = keys.len();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), rows);
    }

    /// The state of block 0 is the genesis allocation, so the block has no state diff.
    #[test]
    fn block_zero_has_no_state_diff() {
        let first = |diff: &StateDiff| {
            let header = Header {
                base_fee_per_gas: Some(1),
                ..Header::default()
            };
            let block = BlockRecord::new(header, vec![], vec![], vec![]);
            prepare(&block, diff)
        };
        assert!(first(&StateDiff::default()).is_ok());
        let (_, code) = valid();
        let cleared = StateDiff {
            cleared_storage: vec![Address::ZERO],
            ..StateDiff::default()
        };
        for diff in [code, cleared] {
            let Err(PrepareError::Malformed(Malformed(reason))) = first(&diff) else {
                panic!("expected a malformed block");
            };
            assert!(reason.contains("block 0 has a state diff"), "{reason}");
        }
    }

    /// The state rows of a block, written out by hand.
    #[test]
    fn state_rows_are_written_as_the_diff_says() {
        let [live, deleted, recreated, cleared] = [1, 2, 3, 4].map(Address::repeat_byte);
        let (block, mut diff) = valid();
        let code_hash = diff.code[0].hash;
        let account = |address, exists, balance: u64, code_hash| AccountDiff {
            address,
            exists,
            balance: U256::from(balance),
            nonce: 1,
            code_hash,
        };
        diff.accounts = vec![
            account(live, true, 0x0102, code_hash),
            account(deleted, false, 9, code_hash),
            account(recreated, true, 0, B256::ZERO),
        ];
        diff.cleared_storage = vec![recreated, cleared];
        let slot = |slot: u64, value: u64| StorageDiff {
            address: live,
            slot: U256::from(slot),
            value: U256::from(value),
        };
        diff.storage = vec![slot(5, 0x0100), slot(6, 0)];
        let prepared = prepare(&block, &diff).unwrap();
        let mut found: Vec<_> = prepared.rows().iter().collect();
        found.retain(|(key, _)| (0x0b..=0x0e).contains(&key[0]));
        found.sort();

        let number = 7u64.to_be_bytes();
        let key = |tag: u8, address: Address, slot: Option<u8>| {
            let mut key = [&[tag][..], address.as_slice()].concat();
            if let Some(slot) = slot {
                key.extend([0; 31]);
                key.push(slot);
            }
            key.extend(number);
            key
        };
        // Flags, nonce, the balance with its length, the code hash if any, and no extension.
        let contract = [&[1, 1, 2, 1, 2][..], code_hash.as_slice(), &[0]].concat();
        let expected = [
            (key(0x0b, live, None), contract),
            (key(0x0b, deleted, None), vec![]),
            (key(0x0b, recreated, None), vec![0, 1, 0, 0]),
            (key(0x0c, live, Some(5)), vec![1, 0]),
            (key(0x0c, live, Some(6)), vec![]),
            // Slots of the deleted account up to this block are gone. Those of the others up to the
            // block before it.
            (key(0x0d, deleted, None), vec![]),
            (key(0x0d, recreated, None), vec![1]),
            (key(0x0d, cleared, None), vec![1]),
            ([&[0x0e][..], code_hash.as_slice()].concat(), vec![0x60, 0]),
        ];
        let found = found.into_iter().map(|(key, value)| (&key[..], &value[..]));
        let expected = expected.iter().map(|(key, value)| (&key[..], &value[..]));
        assert_eq!(found.collect::<Vec<_>>(), expected.collect::<Vec<_>>());
    }

    /// Transactions and receipts whose entries have 8,192 bytes in all share a row. One byte more
    /// starts another row.
    #[test]
    fn blocks_are_cut_at_the_target() {
        // A transaction whose entry has `size` bytes: the sender, two bytes of length, and itself.
        let tx = |nonce, size: usize| {
            let sized = |input: usize| {
                let input = vec![0; input].into();
                let tx = TxEip1559 {
                    nonce,
                    input,
                    ..TxEip1559::default()
                };
                raw_tx(tx.into_signed(Signature::test_signature()))
            };
            let raw = sized(size - 22 - (sized(1_000).len() - 1_000));
            assert_eq!(20 + 2 + raw.len(), size);
            raw
        };
        // A receipt whose entry has `size` bytes. All but the data of its log take 104: flags, type,
        // status, three bytes of gas, the hash, two addresses, the price, the count of logs, the
        // address of the log, its count of topics, two bytes of length, and the extension.
        let sized = |size: usize| {
            let data = vec![0; size - 104].into();
            receipt(vec![Log::new_unchecked(Address::ZERO, vec![], data)])
        };
        let keys = |block: &BlockRecord, tag: u8| {
            let prepared = prepare(block, &StateDiff::default()).unwrap();
            let rows = prepared.rows().iter().filter(|(key, _)| key[0] == tag);
            rows.map(|(key, value)| (key[9..].to_vec(), value.len()))
                .collect::<Vec<_>>()
        };
        let (mut block, _) = valid();
        block.senders = vec![Address::ZERO; 2];

        block.receipts = vec![receipt(vec![]); 2];
        block.transactions = vec![tx(0, 4_096), tx(1, 4_096)];
        assert_eq!(keys(&block, 5), [(vec![0, 0, 0, 0], 1 + 8_192)]);
        block.transactions[1] = tx(1, 4_097);
        let (first, second) = (vec![0, 0, 0, 0], vec![0, 0, 0, 1]);
        assert_eq!(
            keys(&block, 5),
            [(first.clone(), 1 + 4_096), (second.clone(), 1 + 4_097)]
        );

        // A row of receipts starts with the block hash, the time, the first log index, and the gas
        // used before it, which takes two bytes more in the second row.
        let small = |nonce| {
            let tx = TxEip1559 {
                nonce,
                ..TxEip1559::default()
            };
            raw_tx(tx.into_signed(Signature::test_signature()))
        };
        block.transactions = vec![small(0), small(1)];
        block.receipts = vec![sized(4_096), sized(4_096)];
        assert_eq!(keys(&block, 8), [(first.clone(), 42 + 1 + 8_192)]);
        block.receipts[1] = sized(4_097);
        assert_eq!(
            keys(&block, 8),
            [(first, 42 + 1 + 4_096), (second, 44 + 1 + 4_097)]
        );
    }

    /// The rows of logs, written out by hand. Contract `b` has more logs than one row holds.
    #[test]
    fn logs_are_grouped_by_contract_and_topic() {
        let [a, b, c] = [0x0a, 0x0b, 0x0c].map(Address::repeat_byte);
        let [x, y] = [0x01, 0x02].map(B256::repeat_byte);
        let log = |address, topics: &[B256], data| {
            Log::new_unchecked(address, topics.to_vec(), vec![0xda; data].into())
        };
        // A log takes 36 bytes, or 37 with 128 bytes of data or more, 32 for each topic, and the
        // data. The first two logs of `b` fill a row to the byte. The next is over the target alone.
        // The two logs of `c` are one byte over it together.
        let logs = vec![
            log(b, &[x], 4_096 - 69 - 100),
            log(a, &[x, y], 0),
            log(b, &[x, x], 0),
            log(b, &[], 5_000),
            log(b, &[y, x], 1),
            log(c, &[], 2_000 - 37),
            log(c, &[], 2_097 - 37),
        ];
        let (mut block, diff) = valid();
        block.receipts[0] = receipt(logs.clone());
        let prepared = prepare(&block, &diff).unwrap();
        let family = |tag| {
            let rows = prepared.rows().iter().filter(move |(key, _)| key[0] == tag);
            rows.map(|(key, value)| (key.to_vec(), value.to_vec()))
                .collect::<Vec<_>>()
        };

        let number = 7u64.to_be_bytes();
        let hash = keccak256(&block.transactions[0]);
        let row = |address: Address, indexes: &[u8]| {
            let first = [0, 0, 0, indexes[0]];
            let key = [&[9][..], address.as_slice(), &number, &first].concat();
            let mut value = block.hash.to_vec();
            value.extend([0; 8]);
            value.push(indexes.len() as u8);
            for &index in indexes {
                let log = &logs[usize::from(index)];
                value.extend([index, 0]);
                value.extend(hash);
                value.push(log.topics().len() as u8);
                value.extend(log.topics().concat());
                let len = log.data.data.len();
                if len < 128 {
                    value.push(len as u8);
                } else {
                    value.extend([len as u8 | 0x80, (len >> 7) as u8]);
                }
                value.extend(&log.data.data);
            }
            (key, value)
        };
        let expected = [
            row(a, &[1]),
            row(b, &[0, 2]),
            row(b, &[3]),
            row(b, &[4]),
            row(c, &[5]),
            row(c, &[6]),
        ];
        assert_eq!(expected[1].1.len(), 32 + 8 + 1 + 4_096);
        assert_eq!(family(9), expected);

        // Each group is a contract, the first log of its row, and the logs as differences.
        let list = |position, topic: B256, groups: &[(Address, &[u8])]| {
            let key = [&[10, position][..], topic.as_slice(), &number].concat();
            let mut value = vec![groups.len() as u8];
            for (address, group) in groups {
                value.extend(address);
                value.extend(*group);
            }
            (key, value)
        };
        let expected = [
            list(0, x, &[(a, &[1, 1, 0]), (b, &[0, 2, 0, 2])]),
            list(0, y, &[(b, &[4, 1, 0])]),
            list(1, x, &[(b, &[0, 1, 2]), (b, &[4, 1, 0])]),
            list(1, y, &[(a, &[1, 1, 0])]),
        ];
        assert_eq!(family(10), expected);
    }

    #[test]
    fn logs_must_fit_the_row_format() {
        let log = Log::new_unchecked(Address::ZERO, vec![B256::ZERO; 5], bytes!(""));
        let reason = malformed(|block, _| block.receipts[0] = receipt(vec![log]));
        assert!(reason.contains("5 topics"), "{reason}");
    }
}
