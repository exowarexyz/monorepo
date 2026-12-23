//! Validated blocks, encoded as the rows a [`Writer`](crate::Writer) stages.

use crate::{
    execution::ExecutionRules,
    rows::{self, Exec, Receipt, ReceiptChunk, Tx, TxChunk, TxFee, TxHashes, Withdrawals},
    schema::{self, Account, Key, LogContext, Malformed, Position},
    types::{BlockRecord, HeaderRecord, StateDiff},
};
use alloy_consensus::{proofs::calculate_withdrawals_root, Transaction as _, TxEnvelope};
use alloy_eips::eip2718::Decodable2718 as _;
use alloy_primitives::{keccak256, Address, B256};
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
        for (index, raw) in block.transactions.iter().enumerate() {
            let invalid = |err| Malformed(format!("block {number} tx {index} {err}"));
            let tx = ethereum_tx(raw).map_err(invalid)?;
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
        Ok(Self::encode(block, diff, receipts, &exec)?)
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

        // Transaction lookups and logs.
        let mut log_index = 0u32;
        for (tx_index, receipt) in (0u32..).zip(&receipts) {
            rows.push((
                schema::transaction(receipt.tx_hash, number),
                schema::transaction_value(tx_index),
            ));
            let context = LogContext {
                block_hash: block.hash,
                timestamp: block.header.timestamp,
                tx_hash: receipt.tx_hash,
                tx_index,
            };
            for log in &receipt.inner.logs {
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
        for (first, txs) in rows::chunk(txs.collect()) {
            rows.push((schema::txs(number, first), TxChunk(txs).encode()));
        }

        // Execution results.
        rows.push((schema::exec(number), exec.encode()));
        let (mut first_log, mut gas_before) = (0u32, 0u64);
        for (first, receipts) in rows::chunk(receipts) {
            let chunk = ReceiptChunk {
                block_hash: block.hash,
                timestamp: block.header.timestamp,
                first_log,
                gas_before,
                receipts,
            };
            rows.push((schema::receipts(number, first), chunk.encode()));
            for receipt in chunk.receipts {
                // Cannot overflow, because the log rows above counted every log in a `u32`.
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
        types::CodeDiff,
    };
    use alloy_consensus::{
        constants::EMPTY_WITHDRAWALS, Eip658Value, Header, Receipt, ReceiptEnvelope,
        SignableTransaction as _, TxEip1559, TxEip4844, TxEip4844WithSidecar,
    };
    use alloy_eips::{
        eip2718::Encodable2718 as _, eip4844::BlobTransactionSidecar, eip4895::Withdrawal,
    };
    use alloy_primitives::{bytes, Bloom, Log, Signature};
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

    #[test]
    fn logs_must_fit_the_row_format() {
        let log = Log::new_unchecked(Address::ZERO, vec![B256::ZERO; 5], bytes!(""));
        let reason = malformed(|block, _| block.receipts[0] = receipt(vec![log]));
        assert!(reason.contains("5 topics"), "{reason}");
    }
}
