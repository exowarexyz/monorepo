//! Chain-agnostic EVM block, state-diff, genesis, and chain-identity types.
//!
//! Every Ethereum JSON-RPC object served by this crate is derived from a [`BlockRecord`]:
//! the consensus header, raw EIP-2718 transactions paired with their recovered senders, and typed
//! receipts. Historical state is indexed from the block's [`StateDiff`].

use crate::schema::Malformed;
use alloy_consensus::{Header, ReceiptEnvelope};
use alloy_eips::eip4895::Withdrawal;
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_rlp::Encodable as _;
use std::collections::BTreeMap;

/// Chain identity stored in the `META/chain` row: EIP-155 chain ID and a 32-byte genesis
/// fingerprint (typically the genesis block hash or canonical hash of genesis config + alloc).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainIdentity {
    /// EIP-155 chain identifier.
    pub chain_id: u64,
    /// 32-byte genesis fingerprint binding the Store to a single chain.
    pub genesis: B256,
}

impl ChainIdentity {
    /// Creates a chain identity from an EIP-155 chain ID and genesis fingerprint.
    pub const fn new(chain_id: u64, genesis: B256) -> Self {
        Self { chain_id, genesis }
    }

    /// Computes a deterministic fingerprint from `chain_id` and a genesis allocation map.
    ///
    /// Applications with their own genesis block hash or genesis config hash can pass that
    /// directly to [`Self::new`] instead.
    pub fn from_alloc(chain_id: u64, alloc: &BTreeMap<Address, GenesisAccount>) -> Self {
        let mut buf = Vec::new();
        buf.extend_from_slice(&chain_id.to_be_bytes());
        for (address, account) in alloc {
            buf.extend_from_slice(address.as_slice());
            buf.extend_from_slice(&account.nonce.to_be_bytes());
            buf.extend_from_slice(&account.balance.to_be_bytes::<32>());
            buf.extend_from_slice(
                &u64::try_from(account.code.len())
                    .unwrap_or(u64::MAX)
                    .to_be_bytes(),
            );
            buf.extend_from_slice(&account.code);
            buf.extend_from_slice(
                &u64::try_from(account.storage.len())
                    .unwrap_or(u64::MAX)
                    .to_be_bytes(),
            );
            for (slot, value) in &account.storage {
                buf.extend_from_slice(&slot.to_be_bytes::<32>());
                buf.extend_from_slice(&value.to_be_bytes::<32>());
            }
        }
        Self {
            chain_id,
            genesis: keccak256(&buf),
        }
    }
}

/// One pre-funded or pre-deployed account in the genesis allocation (written as block-0 rows).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GenesisAccount {
    /// Account nonce at genesis.
    pub nonce: u64,
    /// Account balance at genesis.
    pub balance: U256,
    /// Contract bytecode (empty for EOAs).
    pub code: Bytes,
    /// Initial non-zero storage slots.
    pub storage: BTreeMap<U256, U256>,
}

impl From<&alloy_genesis::GenesisAccount> for GenesisAccount {
    fn from(account: &alloy_genesis::GenesisAccount) -> Self {
        let storage = account
            .storage
            .iter()
            .flatten()
            .filter(|(_, value)| !value.is_zero())
            .map(|(slot, value)| (U256::from_be_bytes(slot.0), U256::from_be_bytes(value.0)))
            .collect();
        Self {
            nonce: account.nonce.unwrap_or_default(),
            balance: account.balance,
            code: account.code.clone().unwrap_or_default(),
            storage,
        }
    }
}

/// Converts an `alloy_genesis::Genesis` allocation map into [`GenesisAccount`] entries.
pub fn alloc_from_alloy_genesis(
    alloc: &BTreeMap<Address, alloy_genesis::GenesisAccount>,
) -> BTreeMap<Address, GenesisAccount> {
    alloc
        .iter()
        .map(|(&addr, account)| (addr, GenesisAccount::from(account)))
        .collect()
}

/// Location of a finalized transaction: block height and zero-based position within that block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TxLocation {
    /// Block height containing the transaction.
    pub height: u64,
    /// Zero-based index of the transaction in the block.
    pub index: u32,
}

/// Post-block account state. `exists == false` records a deletion tombstone (EIP-161 empty
/// cleanup or same-transaction `SELFDESTRUCT`), making reads at or after this block see `None`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountDiff {
    /// Account address.
    pub address: Address,
    /// `true` if the account exists after this block; `false` if deleted.
    pub exists: bool,
    /// Post-block balance (ignored when `!exists`).
    pub balance: U256,
    /// Post-block nonce (ignored when `!exists`).
    pub nonce: u64,
    /// Post-block code hash (ignored when `!exists`).
    pub code_hash: B256,
}

/// Post-block storage slot value. [`U256::ZERO`] records a cleared-slot tombstone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageDiff {
    /// Contract address.
    pub address: Address,
    /// Storage slot key.
    pub slot: U256,
    /// Post-block storage value (`0` if cleared).
    pub value: U256,
}

/// Contract bytecode deployed in the block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeDiff {
    /// Keccak-256 hash of `code`.
    pub hash: B256,
    /// Raw deployed bytecode.
    pub code: Bytes,
}

/// Every state change applied by a finalized block, including its system calls.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateDiff {
    /// Accounts created, updated, or deleted in this block.
    pub accounts: Vec<AccountDiff>,
    /// Storage slots written or cleared in this block.
    pub storage: Vec<StorageDiff>,
    /// New contract bytecodes deployed in this block.
    pub code: Vec<CodeDiff>,
    /// Accounts whose pre-existing storage was cleared during this block (for example via
    /// `SELFDESTRUCT` before same-block recreation) even if the account exists at block end.
    pub cleared_storage: Vec<Address>,
}

/// A finalized block's header, with the facts about the whole block that RPC serves next to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderRecord {
    /// Consensus block header.
    pub header: Header,
    /// `keccak256(rlp(header))`.
    pub hash: B256,
    /// Length in bytes of the RLP encoding of the whole block.
    pub size: u64,
    /// Number of transactions in the block.
    pub tx_count: usize,
}

impl HeaderRecord {
    /// Block height (`header.number`).
    pub const fn number(&self) -> u64 {
        self.header.number
    }
}

impl From<&BlockRecord> for HeaderRecord {
    fn from(block: &BlockRecord) -> Self {
        Self {
            header: block.header.clone(),
            hash: block.hash,
            size: block.size(),
            tx_count: block.transactions.len(),
        }
    }
}

/// A finalized EVM block together with its recovered senders and receipts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockRecord {
    /// Consensus block header.
    pub header: Header,
    /// `keccak256(rlp(header))`.
    pub hash: B256,
    /// Raw EIP-2718 encoded transactions in block order.
    pub transactions: Vec<Bytes>,
    /// Pre-recovered sender address for each transaction (parallel to `transactions`).
    pub senders: Vec<Address>,
    /// Typed receipt for each transaction (parallel to `transactions`);
    /// `cumulative_gas_used` is block-cumulative.
    pub receipts: Vec<ReceiptEnvelope>,
    /// Exact stored EIP-2718 transaction type byte for each receipt (parallel to `receipts`),
    /// preserving custom types outside `alloy_consensus::TxType` (such as `0x7a`).
    pub receipt_types: Vec<u8>,
    /// Post-Shanghai EIP-4895 validator withdrawals included in this block (empty when none or
    /// pre-Shanghai).
    pub withdrawals: Vec<Withdrawal>,
}

impl BlockRecord {
    /// Constructs a [`BlockRecord`], computing `hash = header.hash_slow()`.
    pub fn new(
        header: Header,
        transactions: Vec<Bytes>,
        senders: Vec<Address>,
        receipts: Vec<ReceiptEnvelope>,
    ) -> Self {
        let hash = header.hash_slow();
        let receipt_types = receipts.iter().map(|r| r.tx_type() as u8).collect();
        Self {
            header,
            hash,
            transactions,
            senders,
            receipts,
            receipt_types,
            withdrawals: Vec::new(),
        }
    }

    /// Returns the exact stored EIP-2718 transaction type byte for receipt `index`.
    pub fn receipt_tx_type(&self, index: usize) -> Option<u8> {
        self.receipt_types
            .get(index)
            .copied()
            .or_else(|| self.receipts.get(index).map(|r| r.tx_type() as u8))
    }

    /// Returns the standard Ethereum [`ReceiptEnvelope`] for receipt `index`, or `None` if the
    /// index is out of bounds or the stored receipt uses a custom EIP-2718 type (`> 0x04`).
    pub fn try_eth_receipt(&self, index: usize) -> Option<&ReceiptEnvelope> {
        let ty = self.receipt_tx_type(index)?;
        alloy_consensus::TxType::try_from(ty).ok()?;
        self.receipts.get(index)
    }

    /// Returns the canonical EIP-2718 encoded bytes for receipt `index`, preserving the exact
    /// stored `tx_type` byte (including custom types such as `0x7a`) so callers can compute the
    /// exact consensus `receipts_root`.
    pub fn receipt_encoded_2718(&self, index: usize) -> Option<Vec<u8>> {
        let ty = self.receipt_tx_type(index)?;
        let envelope = self.receipts.get(index)?;
        let with_bloom = envelope.as_receipt_with_bloom()?;
        let mut out = Vec::new();
        if ty != 0 {
            out.push(ty);
        }
        alloy_rlp::Encodable::encode(with_bloom, &mut out);
        Some(out)
    }

    /// Attaches post-Shanghai EIP-4895 `withdrawals` to this block record.
    #[must_use]
    pub fn with_withdrawals(mut self, withdrawals: Vec<Withdrawal>) -> Self {
        self.withdrawals = withdrawals;
        self
    }

    /// Block height (`header.number`).
    pub const fn number(&self) -> u64 {
        self.header.number
    }

    /// Checks that the parallel transaction, sender, and receipt lists have the same length.
    pub(crate) fn check_lists(&self) -> Result<(), Malformed> {
        let count = self.transactions.len();
        if self.senders.len() == count && self.receipts.len() == count {
            return Ok(());
        }
        Err(Malformed(format!(
            "block {} has {count} transactions, {} senders and {} receipts",
            self.number(),
            self.senders.len(),
            self.receipts.len()
        )))
    }

    /// Gas used by transaction `index` alone (difference of cumulative gas used).
    pub fn gas_used(&self, index: usize) -> Option<u64> {
        let cumulative = self.receipts.get(index)?.cumulative_gas_used();
        let previous = match index.checked_sub(1) {
            Some(prior) => self.receipts.get(prior)?.cumulative_gas_used(),
            None => 0,
        };
        Some(cumulative.saturating_sub(previous))
    }

    /// Block-wide log index of the first log emitted by transaction `index`.
    pub(crate) fn first_log_index(&self, index: usize) -> u64 {
        let logs: usize = self
            .receipts
            .iter()
            .take(index)
            .map(|receipt| receipt.logs().len())
            .sum();
        u64::try_from(logs).unwrap_or(u64::MAX)
    }

    /// Length in bytes of the consensus RLP encoding of this block.
    fn size(&self) -> u64 {
        let list = |payload: usize| alloy_rlp::length_of_length(payload).saturating_add(payload);
        let transactions = self
            .transactions
            .iter()
            .map(|raw| match raw.first() {
                Some(first) if *first >= alloy_rlp::EMPTY_LIST_CODE => raw.len(),
                _ => list(raw.len()),
            })
            .fold(0usize, usize::saturating_add);
        let withdrawals = if self.header.withdrawals_root.is_some() {
            let items = self
                .withdrawals
                .iter()
                .map(Withdrawal::length)
                .fold(0usize, usize::saturating_add);
            list(items)
        } else {
            0
        };
        let payload = self
            .header
            .length()
            .saturating_add(list(transactions))
            .saturating_add(1)
            .saturating_add(withdrawals);
        u64::try_from(list(payload)).unwrap_or(u64::MAX)
    }
}

/// Conservative JSON byte estimate for one primitive log in an RPC response.
pub(crate) fn log_json_bytes(log: &alloy_primitives::Log) -> usize {
    const OVERHEAD: usize = 400;
    const TOPIC: usize = 69;
    OVERHEAD
        .saturating_add(log.topics().len().saturating_mul(TOPIC))
        .saturating_add(log.data.data.len().saturating_mul(2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_identity_from_alloc_is_deterministic() {
        let mut alloc = BTreeMap::new();
        alloc.insert(
            Address::repeat_byte(1),
            GenesisAccount {
                nonce: 1,
                balance: U256::from(1_000),
                code: Bytes::from_static(&[0x60, 0x00]),
                storage: BTreeMap::from([(U256::from(1), U256::from(2))]),
            },
        );
        let a = ChainIdentity::from_alloc(1, &alloc);
        let b = ChainIdentity::from_alloc(1, &alloc);
        let c = ChainIdentity::from_alloc(2, &alloc);
        assert_eq!(a, b);
        assert_ne!(a.genesis, c.genesis);
    }
}
