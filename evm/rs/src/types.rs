//! Chain-agnostic EVM block, state-diff, genesis, and chain-identity types.
//!
//! Every Ethereum JSON-RPC object served by this crate is derived from a [`BlockRecord`]:
//! the consensus header, raw EIP-2718 transactions paired with their recovered senders, typed
//! receipts, and the block's [`StateDiff`] (used to index historical state).

use alloy_consensus::{Header, ReceiptEnvelope, TxEnvelope};
use alloy_eips::{eip2718::Decodable2718 as _, eip4895::Withdrawal};
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_rlp::{Encodable as _, RlpDecodable, RlpEncodable};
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

impl TxLocation {
    /// Returns `(height, index)`.
    pub const fn key(self) -> (u64, u32) {
        (self.height, self.index)
    }
}

/// Post-block account state. `exists == false` records a deletion tombstone (EIP-161 empty
/// cleanup or same-transaction `SELFDESTRUCT`), making reads at or after this block see `None`.
#[derive(Clone, Debug, PartialEq, Eq, RlpEncodable, RlpDecodable)]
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
#[derive(Clone, Debug, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct StorageDiff {
    /// Contract address.
    pub address: Address,
    /// Storage slot key.
    pub slot: U256,
    /// Post-block storage value (`0` if cleared).
    pub value: U256,
}

/// Contract bytecode deployed in the block.
#[derive(Clone, Debug, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct CodeDiff {
    /// Keccak-256 hash of `code`.
    pub hash: B256,
    /// Raw deployed bytecode.
    pub code: Bytes,
}

/// Every state change applied by a finalized block.
#[derive(Clone, Debug, Default, PartialEq, Eq, RlpEncodable, RlpDecodable)]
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

/// A finalized EVM block together with its recovered senders, receipts, and state diff.
///
/// Encoded with alloy RLP so header and receipt codecs are reused verbatim.
#[derive(Clone, Debug, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct BlockRecord {
    /// Consensus block header.
    pub header: Header,
    /// `keccak256(rlp(header))`, stored so readers can verify without recomputing on every field.
    pub hash: B256,
    /// Raw EIP-2718 encoded transactions in block order.
    pub transactions: Vec<Bytes>,
    /// Pre-recovered sender address for each transaction (parallel to `transactions`).
    pub senders: Vec<Address>,
    /// Typed receipt for each transaction (parallel to `transactions`);
    /// `cumulative_gas_used` is block-cumulative.
    pub receipts: Vec<ReceiptEnvelope>,
    /// State changes applied by this block (including system calls and transactions).
    pub diff: StateDiff,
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
        diff: StateDiff,
    ) -> Self {
        let hash = header.hash_slow();
        Self {
            header,
            hash,
            transactions,
            senders,
            receipts,
            diff,
            withdrawals: Vec::new(),
        }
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

    /// Decodes transaction `index` as an EIP-2718 [`TxEnvelope`].
    pub fn transaction(&self, index: usize) -> Option<TxEnvelope> {
        let raw = self.transactions.get(index)?;
        TxEnvelope::decode_2718(&mut raw.as_ref()).ok()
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
    pub fn first_log_index(&self, index: usize) -> u64 {
        let logs: usize = self
            .receipts
            .iter()
            .take(index)
            .map(|receipt| receipt.logs().len())
            .sum();
        u64::try_from(logs).unwrap_or(u64::MAX)
    }

    /// Encoded RLP length without allocating.
    pub fn encoded_len(&self) -> usize {
        self.length()
    }

    /// Encodes the block record with alloy RLP.
    pub fn encode_rlp(&self) -> Vec<u8> {
        alloy_rlp::encode(self)
    }

    /// Decodes a block record produced by [`Self::encode_rlp`], rejecting trailing bytes.
    pub fn decode_rlp(mut bytes: &[u8]) -> Result<Self, alloy_rlp::Error> {
        let decoded: Self = alloy_rlp::Decodable::decode(&mut bytes)?;
        if !bytes.is_empty() {
            return Err(alloy_rlp::Error::UnexpectedLength);
        }
        Ok(decoded)
    }
}

/// Conservative JSON byte estimate for a log with `topics` topics and `data_bytes` payload bytes.
pub const fn log_json_bytes_parts(topics: usize, data_bytes: usize) -> usize {
    const OVERHEAD: usize = 400;
    const TOPIC: usize = 69;
    OVERHEAD
        .saturating_add(topics.saturating_mul(TOPIC))
        .saturating_add(data_bytes.saturating_mul(2))
}

/// Conservative JSON byte estimate for one primitive log in an RPC response.
pub fn log_json_bytes(log: &alloy_primitives::Log) -> usize {
    log_json_bytes_parts(log.topics().len(), log.data.data.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{Eip658Value, Receipt};

    #[test]
    fn block_record_round_trips_and_rejects_trailing_bytes() {
        let receipt = Receipt {
            status: Eip658Value::Eip658(true),
            cumulative_gas_used: 21_000,
            logs: vec![],
        };
        let header = Header {
            number: 7,
            ..Header::default()
        };
        let block = BlockRecord::new(
            header,
            vec![Bytes::from_static(&[2, 0xc0])],
            vec![Address::repeat_byte(3)],
            vec![ReceiptEnvelope::Eip1559(receipt.with_bloom())],
            StateDiff {
                accounts: vec![AccountDiff {
                    address: Address::repeat_byte(3),
                    exists: true,
                    balance: U256::from(5),
                    nonce: 1,
                    code_hash: B256::ZERO,
                }],
                storage: vec![],
                code: vec![],
                cleared_storage: vec![],
            },
        )
        .with_withdrawals(vec![Withdrawal {
            index: 1,
            validator_index: 2,
            address: Address::repeat_byte(4),
            amount: 500,
        }]);
        let encoded = block.encode_rlp();
        assert_eq!(encoded.len(), block.encoded_len());
        assert_eq!(BlockRecord::decode_rlp(&encoded).unwrap(), block);
        assert_eq!(block.gas_used(0), Some(21_000));

        let mut trailing = encoded;
        trailing.push(0);
        assert!(BlockRecord::decode_rlp(&trailing).is_err());
    }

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
