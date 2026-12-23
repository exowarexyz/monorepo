//! Validated blocks, encoded as the rows a [`Writer`](crate::Writer) stages.

use crate::{
    schema::{self, Account, Key, LogContext, Malformed, Position},
    types::{BlockRecord, StateDiff},
};
use alloy_consensus::{proofs::calculate_withdrawals_root, TxEnvelope};
use alloy_eips::eip2718::Decodable2718 as _;
use alloy_primitives::{keccak256, Address, B256};
use bytes::Bytes;
use commonware_codec::Encode as _;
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
    /// Checks that:
    /// - the header hashes to `block.hash`
    /// - there is one sender and one receipt per transaction
    /// - the withdrawals match the header's withdrawals root, and are empty without one
    /// - each transaction is the exact EIP-2718 encoding found in a mined block, without a blob
    ///   sidecar
    /// - each bytecode in `diff` hashes to its code hash
    ///
    /// Everything else is trusted. In particular, transactions and receipts are not compared with
    /// their roots in the header.
    pub fn ethereum(block: &BlockRecord, diff: &StateDiff) -> Result<Self, PrepareError> {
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

        let tx_hashes = block
            .transactions
            .iter()
            .enumerate()
            .map(|(index, raw)| {
                ethereum_tx_hash(raw)
                    .map_err(|err| Malformed(format!("block {number} tx {index} {err}")))
            })
            .collect::<Result<Vec<_>, _>>()?;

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
        Ok(Self::encode(block, diff, &tx_hashes)?)
    }

    /// Encodes the rows of a checked block. Fails only if the block does not fit the row format.
    fn encode(
        block: &BlockRecord,
        diff: &StateDiff,
        tx_hashes: &[B256],
    ) -> Result<Self, Malformed> {
        let number = block.number();
        let mut rows = Vec::new();

        // Transaction lookups and logs.
        let mut log_index = 0u32;
        for (tx_index, (&tx_hash, receipt)) in (0u32..).zip(tx_hashes.iter().zip(&block.receipts)) {
            rows.push((
                schema::transaction(tx_hash, number),
                schema::transaction_value(tx_index),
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
                rows.push((schema::log(position), schema::log_value(&context, log)?));
                rows.push((schema::log_address(log.address, position), Bytes::new()));
                for (slot, topic) in (0u8..).zip(log.topics()) {
                    rows.push((schema::log_topic(slot, *topic, position), Bytes::new()));
                }
                log_index = log_index
                    .checked_add(1)
                    .ok_or_else(|| Malformed(format!("block {number} has more than 2^32 logs")))?;
            }
        }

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

        // Block payload and hash lookup.
        let encoded = Bytes::from(block.encode_rlp());
        if encoded.len().div_ceil(schema::BLOCK_PART_BYTES) > usize::from(u16::MAX) {
            return Err(Malformed(format!(
                "block {number} encodes to {} bytes, exceeding maximum parts",
                encoded.len()
            )));
        }
        for (part, slice) in (0u16..).zip(encoded.chunks(schema::BLOCK_PART_BYTES)) {
            rows.push((schema::block_part(number, part), encoded.slice_ref(slice)));
        }
        rows.push((schema::block_hash(block.hash, number), Bytes::new()));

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

/// Hash of the mined transaction encoded in exactly `raw`.
fn ethereum_tx_hash(raw: &[u8]) -> Result<B256, String> {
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
    Ok(hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::CodeDiff;
    use alloy_consensus::{
        constants::EMPTY_WITHDRAWALS, Eip658Value, Header, Receipt, ReceiptEnvelope,
        SignableTransaction as _, TxEip1559, TxEip4844, TxEip4844WithSidecar,
    };
    use alloy_eips::{
        eip2718::Encodable2718 as _, eip4844::BlobTransactionSidecar, eip4895::Withdrawal,
    };
    use alloy_primitives::{bytes, Log, Signature};

    const WITHDRAWAL: Withdrawal = Withdrawal {
        index: 1,
        validator_index: 2,
        address: Address::repeat_byte(3),
        amount: 4,
    };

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
        match PreparedBlock::ethereum(&block, &diff) {
            Err(PrepareError::Malformed(Malformed(reason))) => reason,
            other => panic!("expected a malformed block, got {other:?}"),
        }
    }

    #[test]
    fn valid_block_is_prepared() {
        let (block, diff) = valid();
        let prepared = PreparedBlock::ethereum(&block, &diff).unwrap();
        assert_eq!((prepared.number(), prepared.hash()), (7, block.hash));
    }

    #[test]
    fn header_must_hash_to_the_claimed_hash() {
        let (mut block, diff) = valid();
        let sealed = block.hash;
        block.hash = B256::repeat_byte(9);
        assert!(matches!(
            PreparedBlock::ethereum(&block, &diff),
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
            match PreparedBlock::ethereum(&block, &diff) {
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
        assert!(PreparedBlock::ethereum(&block, &diff).is_ok());
    }

    #[test]
    fn code_must_hash_to_its_code_hash() {
        let reason = malformed(|_, diff| diff.code[0].hash = B256::repeat_byte(9));
        assert!(reason.contains("code hash mismatch"), "{reason}");
    }

    #[test]
    fn logs_must_fit_the_row_format() {
        let log = Log::new_unchecked(Address::ZERO, vec![B256::ZERO; 5], bytes!(""));
        let reason = malformed(|block, _| block.receipts[0] = receipt(vec![log]));
        assert!(reason.contains("5 topics"), "{reason}");
    }
}
