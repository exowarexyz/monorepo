//! Rows of recent blocks, held in memory.

use crate::{
    blocks::{self, Rows, MAX_KEPT_ROWS},
    prepared::PreparedBlock,
    schema::{self, Key, Malformed},
    types::{HeaderRecord, TxLocation},
};
use alloy_primitives::B256;
use bytes::Bytes;
use exoware_sdk::{RangeManyRange, RangeMode};
use foldhash::HashMap;
use std::{collections::BTreeMap, mem::size_of, sync::Arc};

/// The stored rows of one block: `HEADER`, `TXS`, `ITEM`, `EXEC`, and `RECEIPTS`.
///
/// It answers a range like the Store would, so the same code decodes both. It exists only if its
/// rows are complete and agree with each other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Block {
    header: HeaderRecord,
    tx_hashes: Vec<B256>,
    logs: u64,
    /// In key order.
    rows: Vec<(Key, Bytes)>,
}

impl Block {
    /// Checks `rows`, which must be all rows of the block published at `number` as `hash`.
    pub(crate) fn new(number: u64, hash: B256, mut rows: Rows) -> Result<Self, Malformed> {
        rows.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        let (header, tx_hashes, logs) = blocks::check(number, hash, |range| select(&rows, &range))?;
        Ok(Self {
            header,
            tx_hashes,
            logs,
            rows,
        })
    }

    /// Takes the rows a writer stages for `block`.
    pub(crate) fn prepared(block: &PreparedBlock) -> Result<Self, Malformed> {
        let rows = block.rows().iter();
        let rows = rows.filter(|(key, _)| schema::is_block_row(key)).cloned();
        Self::new(block.number(), block.hash(), rows.collect())
    }

    pub(crate) const fn header(&self) -> &HeaderRecord {
        &self.header
    }

    pub(crate) const fn number(&self) -> u64 {
        self.header.number()
    }

    pub(crate) const fn hash(&self) -> B256 {
        self.header.hash
    }

    /// Hash of each transaction, in block order.
    pub(crate) fn tx_hashes(&self) -> &[B256] {
        &self.tx_hashes
    }

    /// Number of logs in the block.
    pub(crate) const fn logs(&self) -> u64 {
        self.logs
    }

    /// Rows of `range`, as the Store returns them.
    pub(crate) fn range(&self, range: &RangeManyRange) -> Rows {
        select(&self.rows, range)
    }

    /// Whether the block has few enough rows to be kept.
    fn is_small(&self) -> bool {
        let number = self.number();
        let few = |range| self.range(&range).len() <= MAX_KEPT_ROWS;
        few(blocks::txs_range(number)) && few(blocks::receipts_range(number))
    }

    /// Bytes of memory the block takes, about.
    fn size(&self) -> usize {
        /// The block lists each transaction, and a hash table with room to spare names it.
        const TX: usize = 32 + size_of::<(B256, TxLocation)>() * 2;
        const ROW: usize = size_of::<(Key, Bytes)>();
        let rows = self.rows.iter();
        let rows = rows.map(|(key, value)| ROW + key.len() + value.len());
        size_of::<Self>() + rows.sum::<usize>() + TX * self.tx_hashes.len()
    }
}

/// Rows of `range` among `rows`, which are in key order.
fn select(rows: &[(Key, Bytes)], range: &RangeManyRange) -> Rows {
    let start = rows.partition_point(|(key, _)| *key < range.start);
    let rows = rows[start..].iter();
    let rows = rows.take_while(|(key, _)| *key <= range.end).cloned();
    match range.mode {
        RangeMode::Forward => rows.take(range.limit).collect(),
        RangeMode::Reverse => {
            let mut rows: Rows = rows.collect();
            rows.reverse();
            rows.truncate(range.limit);
            rows
        }
    }
}

/// Recent blocks up to a number of bytes. The oldest leave first.
///
/// A block that is not here may still be published. The caller must then ask the Store.
#[derive(Debug, Default)]
pub(crate) struct Recent {
    limit: usize,
    used: usize,
    blocks: BTreeMap<u64, Arc<Block>>,
    numbers: HashMap<B256, u64>,
    transactions: HashMap<B256, TxLocation>,
}

impl Recent {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }

    /// Adds a published block, and drops the oldest blocks over the limit. Returns whether the
    /// block is held now.
    ///
    /// A block with too many rows is left out. So is one larger than the limit, which would push
    /// out every other block and then itself.
    pub(crate) fn insert(&mut self, block: Arc<Block>) -> bool {
        let number = block.number();
        if self.blocks.contains_key(&number) {
            return true;
        }
        let size = block.size();
        if !block.is_small() || size > self.limit {
            return false;
        }
        self.used += size;
        self.numbers.insert(block.hash(), number);
        for (index, hash) in (0u32..).zip(block.tx_hashes()) {
            let location = TxLocation {
                height: number,
                index,
            };
            // Like the Store, a lookup finds the newest block with the transaction.
            let newest = self.transactions.entry(*hash).or_insert(location);
            if newest.height < number {
                *newest = location;
            }
        }
        self.blocks.insert(number, block);
        while self.used > self.limit {
            self.remove_oldest();
        }
        self.blocks.contains_key(&number)
    }

    fn remove_oldest(&mut self) {
        let Some((number, block)) = self.blocks.pop_first() else {
            return;
        };
        self.used -= block.size();
        self.numbers.remove(&block.hash());
        for hash in block.tx_hashes() {
            if self
                .transactions
                .get(hash)
                .is_some_and(|at| at.height == number)
            {
                self.transactions.remove(hash);
            }
        }
    }

    pub(crate) fn block(&self, number: u64) -> Option<&Arc<Block>> {
        self.blocks.get(&number)
    }

    /// Blocks `from..=to`, if all of them are here.
    pub(crate) fn range(&self, from: u64, to: u64) -> Option<Vec<Arc<Block>>> {
        // Do not walk a long range that cannot be complete.
        self.blocks.get(&from)?;
        self.blocks.get(&to)?;
        let blocks: Vec<_> = self
            .blocks
            .range(from..=to)
            .map(|(_, b)| b.clone())
            .collect();
        (blocks.len() as u64 == to - from + 1).then_some(blocks)
    }

    /// Number of the block with `hash`.
    pub(crate) fn number(&self, hash: &B256) -> Option<u64> {
        self.numbers.get(hash).copied()
    }

    /// Place of the transaction with `hash`, in the newest block here that has it.
    pub(crate) fn transaction(&self, hash: &B256) -> Option<TxLocation> {
        self.transactions.get(hash).copied()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        execution::{ForkSchedule, StandardEvmRules},
        reader::{last_row_range, point_range},
        types::{BlockRecord, StateDiff},
    };
    use alloy_consensus::{
        constants::EMPTY_WITHDRAWALS, Header, Receipt, ReceiptEnvelope, SignableTransaction as _,
        TxEnvelope, TxLegacy,
    };
    use alloy_eips::eip2718::Encodable2718 as _;
    use alloy_primitives::{keccak256, Address, Log, Signature};
    use std::slice;

    /// A block with `count` transactions, whose nonces start at `nonce`. The receipt of the
    /// transaction at index `i` has `i % 3` logs.
    fn prepared(number: u64, nonce: u64, count: u64) -> (BlockRecord, PreparedBlock) {
        let log = Log::new_unchecked(Address::ZERO, vec![B256::ZERO], vec![1; 200].into());
        let logs = (0..count).map(|index| vec![log.clone(); index as usize % 3]);
        prepared_with(number, nonce, logs.collect())
    }

    /// A block with one transaction for each entry of `logs`, which emitted these logs. The nonces of
    /// the transactions start at `nonce`.
    pub(crate) fn prepared_with(
        number: u64,
        nonce: u64,
        logs: Vec<Vec<Log>>,
    ) -> (BlockRecord, PreparedBlock) {
        let (mut txs, mut receipts) = (Vec::new(), Vec::new());
        for (index, logs) in (0u64..).zip(logs) {
            let tx = TxLegacy {
                nonce: nonce + index,
                ..TxLegacy::default()
            };
            let tx = TxEnvelope::from(tx.into_signed(Signature::test_signature()));
            txs.push(tx.encoded_2718().into());
            let receipt = Receipt {
                status: true.into(),
                cumulative_gas_used: 1_000 * (index + 1),
                logs,
            };
            receipts.push(ReceiptEnvelope::Legacy(receipt.with_bloom()));
        }
        let senders = vec![Address::repeat_byte(1); txs.len()];
        let header = Header {
            number,
            base_fee_per_gas: Some(0),
            withdrawals_root: Some(EMPTY_WITHDRAWALS),
            ..Header::default()
        };
        let block = BlockRecord::new(header, txs, senders, receipts);
        let rules = StandardEvmRules::new(1, ForkSchedule::osaka());
        let prepared = PreparedBlock::ethereum(&block, &StateDiff::default(), &rules).unwrap();
        (block, prepared)
    }

    fn block(number: u64, nonce: u64, count: u64) -> Arc<Block> {
        Arc::new(Block::prepared(&prepared(number, nonce, count).1).unwrap())
    }

    fn keys(rows: Rows) -> Vec<Key> {
        rows.into_iter().map(|(key, _)| key).collect()
    }

    #[test]
    fn ranges_return_what_the_store_would() {
        let block = block(7, 0, 200);
        let all = keys(block.range(&blocks::receipts_range(7)));
        let [first, second, .., last] = &all[..] else {
            panic!("receipts fill at least three rows");
        };
        assert!(all.is_sorted());
        let limited = |limit, mode| {
            let range = RangeManyRange {
                limit,
                mode,
                ..blocks::receipts_range(7)
            };
            keys(block.range(&range))
        };
        assert_eq!(
            limited(2, RangeMode::Forward),
            [first.clone(), second.clone()]
        );
        assert_eq!(limited(1, RangeMode::Reverse), slice::from_ref(last));
        let mut reversed = all.clone();
        reversed.reverse();
        assert_eq!(limited(usize::MAX, RangeMode::Reverse), reversed);

        // Both ends are part of the range, which need not start or end at a row.
        assert_eq!(
            keys(block.range(&point_range(second.clone()))),
            slice::from_ref(second)
        );
        let start = schema::receipts(7, 0);
        let before = schema::decode_block_chunk(second).unwrap().1 - 1;
        let range = last_row_range(start, schema::receipts(7, before));
        assert_eq!(keys(block.range(&range)), slice::from_ref(first));
        // Rows of other blocks.
        assert!(block.range(&blocks::receipts_range(6)).is_empty());
        assert!(block.range(&blocks::receipts_range(8)).is_empty());
    }

    #[test]
    fn receipts_know_their_place() {
        let (record, prepared) = prepared(7, 0, 200);
        let block = Block::prepared(&prepared).unwrap();
        let receipts = block.receipts().unwrap();
        assert_eq!(receipts.len(), 200);
        let mut logs = 0;
        for (index, receipt) in receipts.into_iter().enumerate() {
            assert_eq!((receipt.number, receipt.block_hash), (7, record.hash));
            assert_eq!((receipt.index as usize, receipt.first_log), (index, logs));
            assert_eq!(receipt.gas_used(), 1_000);
            logs += index as u64 % 3;
            let hash = keccak256(&record.transactions[index]);
            assert_eq!(block.tx_hashes()[index], hash);
            assert_eq!(block.receipt(hash).unwrap(), Some(receipt));
        }
        assert_eq!(block.receipt(record.hash).unwrap(), None);
        assert_eq!(block.logs(), logs);
    }

    /// Any row that is missing or from another block fails the check.
    #[test]
    fn a_block_needs_all_of_its_rows() {
        let (record, prepared) = prepared(7, 0, 200);
        let whole = Block::prepared(&prepared).unwrap();
        let check = |rows: Rows| Block::new(7, record.hash, rows);
        assert_eq!(check(whole.rows.clone()), Ok(whole.clone()));
        for index in 0..whole.rows.len() {
            let mut rows = whole.rows.clone();
            let (key, _) = rows.remove(index);
            assert!(check(rows).is_err(), "without {key:?}");
        }
        assert!(Block::new(7, B256::ZERO, whole.rows.clone()).is_err());
        assert!(Block::new(8, record.hash, whole.rows.clone()).is_err());

        // The rows of a block with other transactions, one at a time.
        let other = Block::prepared(&self::prepared(7, 1, 200).1).unwrap();
        assert_eq!(other.rows.len(), whole.rows.len());
        for (index, row) in other.rows.iter().enumerate() {
            // Withdrawals and fees are the same in both. The headers differ only in the size of the
            // block, which no other row repeats.
            if whole.rows[index] != *row && row.0 != schema::header(7) {
                let mut rows = whole.rows.clone();
                rows[index] = row.clone();
                assert!(check(rows).is_err(), "other {:?}", row.0);
            }
        }
    }

    #[test]
    fn the_oldest_blocks_leave_first() {
        let blocks: Vec<_> = (0..4)
            .map(|number| block(number, number * 10, 10))
            .collect();
        let size = blocks[0].size();
        assert!(blocks.iter().all(|block| block.size().abs_diff(size) < 100));
        let rows = blocks[0].rows.iter();
        assert!(size > rows.map(|(key, value)| key.len() + value.len()).sum());
        let mut recent = Recent::new(size * 5 / 2);
        let held = |recent: &Recent| recent.blocks.keys().copied().collect::<Vec<_>>();
        for block in &blocks {
            assert!(recent.insert(block.clone()));
            assert!(recent.used <= recent.limit);
        }
        assert_eq!(held(&recent), [2, 3]);

        // Lookups find exactly the blocks that are here.
        for (number, block) in (0u64..).zip(&blocks) {
            let here = number >= 2;
            assert_eq!(recent.number(&block.hash()), here.then_some(number));
            let found = recent.transaction(&block.tx_hashes()[4]);
            let expected = TxLocation {
                height: number,
                index: 4,
            };
            assert_eq!(found, here.then_some(expected));
        }
        assert_eq!(recent.range(2, 3).unwrap().len(), 2);
        assert!(recent.range(1, 3).is_none());
        assert!(recent.range(3, 4).is_none());

        // An older block does not push out a newer one. The same block does not count twice.
        assert!(!recent.insert(blocks[1].clone()));
        assert!(recent.insert(blocks[3].clone()));
        assert_eq!(held(&recent), [2, 3]);

        // Everything is accounted for.
        while !recent.blocks.is_empty() {
            recent.remove_oldest();
        }
        assert_eq!(recent.used, 0);
        assert!(recent.numbers.is_empty() && recent.transactions.is_empty());
    }

    /// The Store finds the newest block with a transaction hash, in whatever order blocks arrived.
    #[test]
    fn a_repeated_transaction_is_found_in_its_newest_block() {
        let (older, newer) = (block(1, 0, 3), block(2, 0, 3));
        let hash = older.tx_hashes()[1];
        assert_eq!(newer.tx_hashes()[1], hash);
        for order in [[&older, &newer], [&newer, &older]] {
            let mut recent = Recent::new(usize::MAX);
            for block in order {
                recent.insert(block.clone());
            }
            assert_eq!(recent.transaction(&hash).map(|at| at.height), Some(2));
            recent.remove_oldest();
            assert_eq!(recent.transaction(&hash).map(|at| at.height), Some(2));
            recent.remove_oldest();
            assert_eq!(recent.transaction(&hash), None);
        }
    }

    /// A block that cannot fit leaves the others where they are.
    #[test]
    fn a_block_over_the_limit_is_left_out() {
        let small = block(0, 0, 1);
        let mut recent = Recent::new(small.size() * 2);
        assert!(recent.insert(small));
        assert!(!recent.insert(block(1, 10, 200)));
        assert!(recent.block(0).is_some() && recent.block(1).is_none());
        assert!(recent.used <= recent.limit);
    }

    #[test]
    fn a_range_with_a_gap_is_not_complete() {
        let mut recent = Recent::new(usize::MAX);
        for number in [1, 2, 4] {
            recent.insert(block(number, 0, 0));
        }
        assert!(recent.range(1, 4).is_none());
        assert_eq!(recent.range(1, 2).unwrap().len(), 2);
    }
}
