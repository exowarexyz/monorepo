//! Reads of published blocks: whole, or only the rows a query needs.
//!
//! A block's rows are read in one request together with its `HEAD` row, which is written after all
//! of them. So a block is either absent or complete:
//!
//! ```text
//! request   META | HEAD n | the rows this query needs
//! HEAD n    missing         not published
//!           another hash    not the block that was asked for
//!           else            every row must be there and agree with it
//! ```
//!
//! A row that is missing, extra, or out of place is a [`Malformed`] error. A read of receipts alone
//! cannot see that the last row is missing, because the count is in `HEADER`. A read of a block
//! without receipts cannot see that transaction rows of equal length traded places, because the
//! receipts name their transactions. Reads of the whole block see both.

use crate::{
    execution::ExecutionRules,
    reader::{last_row_range, point_range, ReadError, Reader},
    rows::{Exec, Receipt, ReceiptChunk, Tx, TxChunk, TxHashes, Withdrawals},
    schema::{self, Key, Malformed},
    types::{BlockRecord, HeaderRecord, TxLocation},
};
use alloy_eips::eip4895::Withdrawal;
use alloy_primitives::{keccak256, B256};
use bytes::Bytes;
use commonware_codec::{DecodeExt as _, Read};
use exoware_sdk::{RangeManyRange, RangeMode};

/// Rows of one range, in key order.
type Rows = Vec<(Key, Bytes)>;

/// A block to read. It may turn out not to be published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockRef {
    number: u64,
    /// Set if the block was named by hash. A block with another hash is then not the one meant.
    hash: Option<B256>,
}

impl From<u64> for BlockRef {
    fn from(number: u64) -> Self {
        Self { number, hash: None }
    }
}

/// A block without its receipts.
#[derive(Clone, Debug)]
pub(crate) struct Body {
    pub(crate) header: HeaderRecord,
    pub(crate) txs: Vec<Tx>,
    pub(crate) withdrawals: Vec<Withdrawal>,
}

/// A receipt with its place in the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MinedReceipt {
    pub(crate) block_hash: B256,
    pub(crate) number: u64,
    pub(crate) timestamp: u64,
    /// Index of the transaction in its block.
    pub(crate) index: u32,
    /// Logs in the block before this receipt.
    pub(crate) first_log: u64,
    /// Cumulative gas used before this receipt.
    pub(crate) gas_before: u64,
    pub(crate) receipt: Receipt,
}

impl MinedReceipt {
    /// Builds the receipt of transaction `index` of `block`, as reading it from the Store would.
    pub(crate) fn of<R: ExecutionRules>(
        block: &BlockRecord,
        rules: &R,
        index: usize,
    ) -> Result<Self, Malformed> {
        let missing = || Malformed(format!("block {} has no valid tx {index}", block.number()));
        let tx = block.transaction(index).ok_or_else(missing)?;
        let sender = *block.senders.get(index).ok_or_else(missing)?;
        let receipt = block.receipts.get(index).ok_or_else(missing)?;
        let cumulative = receipt.cumulative_gas_used();
        Ok(Self {
            block_hash: block.hash,
            number: block.number(),
            timestamp: block.header.timestamp,
            index: to_index(index)?,
            first_log: block.first_log_index(index),
            gas_before: cumulative.saturating_sub(block.gas_used(index).unwrap_or_default()),
            receipt: Receipt::new(rules, &block.header, &tx, sender, receipt)?,
        })
    }

    pub(crate) const fn gas_used(&self) -> u64 {
        self.receipt
            .inner
            .cumulative_gas_used
            .saturating_sub(self.gas_before)
    }
}

fn to_index(position: usize) -> Result<u32, Malformed> {
    u32::try_from(position).map_err(|_| Malformed(format!("index {position} exceeds a u32")))
}

fn decode<T: Read<Cfg = ()>>(number: u64, what: &str, value: Bytes) -> Result<T, Malformed> {
    T::decode(value).map_err(|err| Malformed(format!("{what} of block {number}: {err}")))
}

fn header_range(number: u64) -> RangeManyRange {
    point_range(schema::header(number))
}

const fn all_rows(start: Key, end: Key) -> RangeManyRange {
    RangeManyRange {
        start,
        end,
        limit: usize::MAX,
        mode: RangeMode::Forward,
    }
}

fn txs_range(number: u64) -> RangeManyRange {
    all_rows(schema::txs(number, 0), schema::txs(number, u32::MAX))
}

fn receipts_range(number: u64) -> RangeManyRange {
    all_rows(
        schema::receipts(number, 0),
        schema::receipts(number, u32::MAX),
    )
}

/// Decodes the one row of a point range.
fn decode_row<T: Read<Cfg = ()>>(number: u64, what: &str, rows: Rows) -> Result<T, Malformed> {
    let (_, value) = rows
        .into_iter()
        .next()
        .ok_or_else(|| Malformed(format!("block {number} has no {what}")))?;
    decode(number, what, value)
}

fn decode_header(number: u64, hash: B256, rows: Rows) -> Result<HeaderRecord, Malformed> {
    let header: HeaderRecord = decode_row(number, "header", rows)?;
    if header.hash != hash || header.number() != number {
        return Err(Malformed(format!(
            "block {number} is published as {hash}, but its header is block {} with hash {}",
            header.number(),
            header.hash
        )));
    }
    Ok(header)
}

/// Decodes every `TXS` row of a block.
fn decode_txs(header: &HeaderRecord, rows: Rows) -> Result<Vec<Tx>, Malformed> {
    let number = header.number();
    let mut txs = Vec::new();
    for (key, value) in rows {
        if key != schema::txs(number, to_index(txs.len())?) {
            return Err(Malformed(format!(
                "block {number} has no transactions row that starts at {}",
                txs.len()
            )));
        }
        let TxChunk(chunk) = decode(number, "transactions", value)?;
        txs.extend(chunk);
    }
    check_count(header, "transactions", txs.len())?;
    Ok(txs)
}

fn check_count(header: &HeaderRecord, what: &str, found: usize) -> Result<(), Malformed> {
    if found == header.tx_count {
        return Ok(());
    }
    Err(Malformed(format!(
        "block {} has {} transactions, but rows with {found} {what}",
        header.number(),
        header.tx_count
    )))
}

fn decode_tx_hashes(header: &HeaderRecord, rows: Rows) -> Result<Vec<B256>, Malformed> {
    let hashes = if header.tx_count == 0 && rows.is_empty() {
        Vec::new()
    } else {
        decode_row::<TxHashes>(header.number(), "transaction hashes", rows)?.0
    };
    check_count(header, "transaction hashes", hashes.len())?;
    Ok(hashes)
}

fn decode_withdrawals(header: &HeaderRecord, rows: Rows) -> Result<Vec<Withdrawal>, Malformed> {
    if header.header.withdrawals_root.is_some() {
        return Ok(decode_row::<Withdrawals>(header.number(), "withdrawals", rows)?.0);
    }
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    Err(Malformed(format!(
        "block {} has withdrawals, but its header has no root for them",
        header.number()
    )))
}

/// Decodes one `RECEIPTS` row of the block published as `hash`.
fn decode_receipt_chunk(
    number: u64,
    hash: B256,
    (key, value): (Key, Bytes),
) -> Result<Vec<MinedReceipt>, Malformed> {
    let first = schema::decode_first_index(&key)?;
    let chunk: ReceiptChunk = decode(number, "receipts", value)?;
    if chunk.block_hash != hash {
        return Err(Malformed(format!(
            "block {number} is published as {hash}, but has receipts of block {}",
            chunk.block_hash
        )));
    }
    let mut first_log = u64::from(chunk.first_log);
    let mut gas_before = chunk.gas_before;
    let mut receipts = Vec::with_capacity(chunk.receipts.len());
    for (offset, receipt) in chunk.receipts.into_iter().enumerate() {
        let index = to_index(offset)?
            .checked_add(first)
            .ok_or_else(|| Malformed(format!("block {number} has more than 2^32 receipts")))?;
        let logs = receipt.inner.logs.len() as u64;
        let cumulative_gas = receipt.inner.cumulative_gas_used;
        receipts.push(MinedReceipt {
            block_hash: hash,
            number,
            timestamp: chunk.timestamp,
            index,
            first_log,
            gas_before,
            receipt,
        });
        first_log += logs;
        gas_before = cumulative_gas;
    }
    Ok(receipts)
}

/// Decodes every `RECEIPTS` row of the block published as `hash`. Each row must continue where the
/// one before it ended.
fn decode_receipts(number: u64, hash: B256, rows: Rows) -> Result<Vec<MinedReceipt>, Malformed> {
    let mut receipts: Vec<MinedReceipt> = Vec::new();
    for row in rows {
        let chunk = decode_receipt_chunk(number, hash, row)?;
        let expected = receipts.last().map_or((0, 0, 0), |last| {
            let inner = &last.receipt.inner;
            (
                receipts.len(),
                last.first_log + inner.logs.len() as u64,
                inner.cumulative_gas_used,
            )
        });
        let found = &chunk[0];
        let found = (found.index as usize, found.first_log, found.gas_before);
        if found != expected {
            return Err(Malformed(format!(
                "block {number} has a receipts row that starts at (receipt, log, gas) {found:?}, \
                 but the one before it ends at {expected:?}"
            )));
        }
        receipts.extend(chunk);
    }
    Ok(receipts)
}

fn decode_body(
    number: u64,
    hash: B256,
    [header, txs, withdrawals]: [Rows; 3],
) -> Result<Body, Malformed> {
    let header = decode_header(number, hash, header)?;
    Ok(Body {
        txs: decode_txs(&header, txs)?,
        withdrawals: decode_withdrawals(&header, withdrawals)?,
        header,
    })
}

fn decode_block(
    number: u64,
    hash: B256,
    [header, txs, withdrawals, receipts]: [Rows; 4],
) -> Result<BlockRecord, Malformed> {
    let body = decode_body(number, hash, [header, txs, withdrawals])?;
    let receipts = decode_receipts(number, hash, receipts)?;
    check_count(&body.header, "receipts", receipts.len())?;
    let header = body.header.header;
    for (tx, mined) in body.txs.iter().zip(&receipts) {
        if mined.timestamp != header.timestamp {
            return Err(Malformed(format!(
                "block {number} has receipts with another block time"
            )));
        }
        // Transaction rows say nothing about their order, but receipts name their transactions.
        check_tx(
            mined.receipt.tx_hash,
            number,
            mined.index,
            keccak256(&tx.raw),
        )?;
    }
    let (transactions, senders) = body.txs.into_iter().map(|tx| (tx.raw, tx.sender)).unzip();
    Ok(BlockRecord {
        header,
        hash,
        transactions,
        senders,
        receipts: receipts
            .into_iter()
            .map(|mined| mined.receipt.into_envelope())
            .collect(),
        withdrawals: body.withdrawals,
    })
}

/// Decodes transaction `index` from the last `TXS` row that starts at or before it. `None` if the
/// block has no such transaction.
fn decode_tx(header: &HeaderRecord, index: u32, rows: Rows) -> Result<Option<Tx>, Malformed> {
    let number = header.number();
    if index as usize >= header.tx_count {
        return Ok(None);
    }
    let missing = || Malformed(format!("block {number} has no row with tx {index}"));
    let (key, value) = rows.into_iter().next().ok_or_else(missing)?;
    let first = schema::decode_first_index(&key)?;
    let TxChunk(chunk) = decode(number, "transactions", value)?;
    let offset = index.checked_sub(first).ok_or_else(missing)?;
    let tx = chunk.into_iter().nth(offset as usize);
    tx.ok_or_else(missing).map(Some)
}

/// Decodes the `EXEC` rows of blocks `from..=to`, each one when it is taken.
fn decode_execs(from: u64, to: u64, rows: Rows) -> impl Iterator<Item = Result<Exec, Malformed>> {
    let mut rows = rows.into_iter();
    (from..=to).map(move |number| match rows.next() {
        Some((key, value)) if key == schema::exec(number) => decode(number, "execution row", value),
        _ => Err(Malformed(format!("block {number} has no execution row"))),
    })
}

impl Reader {
    /// Reads `ranges` in one request with the `HEAD` row of `at`. Returns the block's hash and the
    /// rows of each range, or `None` if `at` is not published.
    async fn rows_of<const N: usize>(
        &self,
        at: BlockRef,
        ranges: [RangeManyRange; N],
    ) -> Result<Option<(B256, [Rows; N])>, ReadError> {
        let number = at.number;
        let mut all = Vec::with_capacity(N + 1);
        all.push(point_range(schema::head(number)));
        all.extend(ranges);
        let Some(mut found) = self.range_many_checked(&all).await? else {
            return Ok(None);
        };
        let Some((_, hash)) = found.remove(0).into_iter().next() else {
            return Ok(None);
        };
        let hash = schema::decode_hash(&hash, "block hash")?;
        self.note_published(number, hash);
        if at.hash.is_some_and(|wanted| wanted != hash) {
            return Ok(None);
        }
        let rows = found.try_into().map_err(|found: Vec<Rows>| {
            Malformed(format!("{} ranges answered {N} requested", found.len()))
        })?;
        Ok(Some((hash, rows)))
    }

    /// Finds the block with `hash`, published or not.
    pub(crate) async fn find_block(&self, hash: B256) -> Result<Option<BlockRef>, ReadError> {
        let (first, last) = (
            schema::block_hash(hash, 0),
            schema::block_hash(hash, u64::MAX),
        );
        let Some((key, value)) = self.last_row(first, last).await? else {
            return Ok(None);
        };
        Ok(Some(BlockRef {
            number: schema::decode_block_hash(&key, &value)?,
            hash: Some(hash),
        }))
    }

    /// Finds the transaction with `hash`. Its block may not be published.
    async fn find_transaction(&self, hash: B256) -> Result<Option<TxLocation>, ReadError> {
        let (first, last) = (
            schema::transaction(hash, 0),
            schema::transaction(hash, u64::MAX),
        );
        let Some((key, value)) = self.last_row(first, last).await? else {
            return Ok(None);
        };
        Ok(Some(schema::decode_transaction(&key, &value)?))
    }

    /// Whether `at` is published.
    pub(crate) async fn is_published(&self, at: BlockRef) -> Result<bool, ReadError> {
        Ok(self.rows_of(at, []).await?.is_some())
    }

    /// Reads a block's header.
    pub(crate) async fn header(&self, at: BlockRef) -> Result<Option<HeaderRecord>, ReadError> {
        let ranges = [header_range(at.number)];
        let Some((hash, [header])) = self.rows_of(at, ranges).await? else {
            return Ok(None);
        };
        Ok(Some(decode_header(at.number, hash, header)?))
    }

    /// Reads a block's header, transaction hashes, and withdrawals.
    pub(crate) async fn tx_hashes(
        &self,
        at: BlockRef,
    ) -> Result<Option<(HeaderRecord, Vec<B256>, Vec<Withdrawal>)>, ReadError> {
        let number = at.number;
        let ranges = [
            header_range(number),
            point_range(schema::tx_hashes(number)),
            point_range(schema::withdrawals(number)),
        ];
        let Some((hash, [header, hashes, withdrawals])) = self.rows_of(at, ranges).await? else {
            return Ok(None);
        };
        let header = decode_header(number, hash, header)?;
        let hashes = decode_tx_hashes(&header, hashes)?;
        let withdrawals = decode_withdrawals(&header, withdrawals)?;
        Ok(Some((header, hashes, withdrawals)))
    }

    /// Reads a block without its receipts.
    pub(crate) async fn body(&self, at: BlockRef) -> Result<Option<Body>, ReadError> {
        let number = at.number;
        let ranges = [
            header_range(number),
            txs_range(number),
            point_range(schema::withdrawals(number)),
        ];
        let Some((hash, rows)) = self.rows_of(at, ranges).await? else {
            return Ok(None);
        };
        Ok(Some(decode_body(number, hash, rows)?))
    }

    /// Reads a whole block.
    pub(crate) async fn block(&self, at: BlockRef) -> Result<Option<BlockRecord>, ReadError> {
        let number = at.number;
        let ranges = [
            header_range(number),
            txs_range(number),
            point_range(schema::withdrawals(number)),
            receipts_range(number),
        ];
        let Some((hash, rows)) = self.rows_of(at, ranges).await? else {
            return Ok(None);
        };
        Ok(Some(decode_block(number, hash, rows)?))
    }

    /// Reads a block's receipts.
    pub(crate) async fn receipts(
        &self,
        at: BlockRef,
    ) -> Result<Option<Vec<MinedReceipt>>, ReadError> {
        let ranges = [receipts_range(at.number)];
        let Some((hash, [rows])) = self.rows_of(at, ranges).await? else {
            return Ok(None);
        };
        Ok(Some(decode_receipts(at.number, hash, rows)?))
    }

    /// Reads a block's header and its transaction `index`, if it has that many.
    pub(crate) async fn transaction_at(
        &self,
        at: BlockRef,
        index: u32,
    ) -> Result<Option<(HeaderRecord, Option<Tx>)>, ReadError> {
        let number = at.number;
        let ranges = [
            header_range(number),
            last_row_range(schema::txs(number, 0), schema::txs(number, index)),
        ];
        let Some((hash, [header, rows])) = self.rows_of(at, ranges).await? else {
            return Ok(None);
        };
        let header = decode_header(number, hash, header)?;
        let tx = decode_tx(&header, index, rows)?;
        Ok(Some((header, tx)))
    }

    /// Reads the transaction with `hash`, its index, and its block's header.
    pub(crate) async fn transaction(
        &self,
        hash: B256,
    ) -> Result<Option<(HeaderRecord, u32, Tx)>, ReadError> {
        let Some(TxLocation { height, index }) = self.find_transaction(hash).await? else {
            return Ok(None);
        };
        let Some((header, tx)) = self.transaction_at(height.into(), index).await? else {
            return Ok(None);
        };
        let tx = tx.ok_or_else(|| Malformed(format!("block {height} has no tx {index}")))?;
        check_tx(hash, height, index, keccak256(&tx.raw))?;
        Ok(Some((header, index, tx)))
    }

    /// Reads the receipt of the transaction with `hash`.
    pub(crate) async fn receipt(&self, hash: B256) -> Result<Option<MinedReceipt>, ReadError> {
        let Some(TxLocation { height, index }) = self.find_transaction(hash).await? else {
            return Ok(None);
        };
        let ranges = [last_row_range(
            schema::receipts(height, 0),
            schema::receipts(height, index),
        )];
        let Some((block_hash, [rows])) = self.rows_of(height.into(), ranges).await? else {
            return Ok(None);
        };
        let missing = || Malformed(format!("block {height} has no row with receipt {index}"));
        let row = rows.into_iter().next().ok_or_else(missing)?;
        let receipt = decode_receipt_chunk(height, block_hash, row)?
            .into_iter()
            .find(|receipt| receipt.index == index)
            .ok_or_else(missing)?;
        check_tx(hash, height, index, receipt.receipt.tx_hash)?;
        Ok(Some(receipt))
    }

    /// Reads the `EXEC` rows of blocks `from..=to`, and the header of `to`. `None` if `to` is not
    /// published. The rows are decoded one at a time, so that a long range is never held decoded.
    pub(crate) async fn fees(
        &self,
        from: u64,
        to: u64,
    ) -> Result<Option<(HeaderRecord, impl Iterator<Item = Result<Exec, Malformed>>)>, ReadError>
    {
        let ranges = [
            header_range(to),
            all_rows(schema::exec(from), schema::exec(to)),
        ];
        let Some((hash, [header, execs])) = self.rows_of(to.into(), ranges).await? else {
            return Ok(None);
        };
        let header = decode_header(to, hash, header)?;
        Ok(Some((header, decode_execs(from, to, execs))))
    }

    /// Header of published block `number`, or `None` if it is not published.
    pub async fn header_by_number(&self, number: u64) -> Result<Option<HeaderRecord>, ReadError> {
        self.header(number.into()).await
    }

    /// Reads published block `number` with its transactions, receipts, and withdrawals, or `None`
    /// if it is not published.
    pub async fn block_by_number(&self, number: u64) -> Result<Option<BlockRecord>, ReadError> {
        self.block(number.into()).await
    }

    /// Published block with Ethereum hash `hash`, verified to hash to `hash`.
    pub async fn block_by_hash(&self, hash: B256) -> Result<Option<BlockRecord>, ReadError> {
        match self.find_block(hash).await? {
            Some(at) => self.block(at).await,
            None => Ok(None),
        }
    }

    /// Number of the published block with Ethereum hash `hash`, if published.
    ///
    /// Checks `HEAD(number) == hash` so an unpublished block from an incomplete split write is
    /// never visible by hash.
    pub async fn block_number_by_hash(&self, hash: B256) -> Result<Option<u64>, ReadError> {
        let Some(at) = self.find_block(hash).await? else {
            return Ok(None);
        };
        Ok(self.is_published(at).await?.then_some(at.number))
    }

    /// Location of transaction `hash` if its enclosing block is published.
    ///
    /// Checks `HEAD(location.height)` so transactions from an incomplete split write are
    /// invisible until publication.
    pub async fn transaction_location(&self, hash: B256) -> Result<Option<TxLocation>, ReadError> {
        let Some(location) = self.find_transaction(hash).await? else {
            return Ok(None);
        };
        let published = self.is_published(location.height.into()).await?;
        Ok(published.then_some(location))
    }

    /// Resolves transaction `hash` to its published block and its index there.
    ///
    /// Reads the whole block, as replaying the transaction needs.
    pub async fn transaction_by_hash(
        &self,
        hash: B256,
    ) -> Result<Option<(BlockRecord, usize)>, ReadError> {
        let Some(TxLocation { height, index }) = self.find_transaction(hash).await? else {
            return Ok(None);
        };
        let Some(block) = self.block(height.into()).await? else {
            return Ok(None);
        };
        let position = index as usize;
        let raw = block.transactions.get(position);
        let raw = raw.ok_or_else(|| Malformed(format!("block {height} has no tx {index}")))?;
        check_tx(hash, height, index, keccak256(raw))?;
        Ok(Some((block, position)))
    }
}

/// Checks that transaction `index` of block `height` has the hash that another row gives it.
fn check_tx(wanted: B256, height: u64, index: u32, found: B256) -> Result<(), Malformed> {
    if found == wanted {
        return Ok(());
    }
    Err(Malformed(format!(
        "tx {index} of block {height} is {found}, not {wanted}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        execution::{ForkSchedule, StandardEvmRules},
        prepared::PreparedBlock,
        types::StateDiff,
    };
    use alloy_consensus::{
        Header, Receipt as ConsensusReceipt, ReceiptEnvelope, SignableTransaction as _, TxEnvelope,
        TxLegacy,
    };
    use alloy_eips::eip2718::Encodable2718 as _;
    use alloy_primitives::{Address, Log, Signature};

    #[test]
    fn receipts_of_a_block_equal_the_stored_ones() {
        // Each receipt has as many logs as its index modulo 3, which fills several rows.
        let (mut txs, mut receipts) = (Vec::new(), Vec::new());
        for index in 0..100u64 {
            let tx = TxLegacy {
                nonce: index,
                gas_price: u128::from(index),
                ..TxLegacy::default()
            };
            let tx = TxEnvelope::from(tx.into_signed(Signature::test_signature()));
            txs.push(tx.encoded_2718().into());
            let log = Log::new_unchecked(Address::ZERO, vec![B256::ZERO], vec![1; 200].into());
            let receipt = ConsensusReceipt {
                status: true.into(),
                cumulative_gas_used: 1_000 * (index + 1) + index,
                logs: vec![log; index as usize % 3],
            };
            receipts.push(ReceiptEnvelope::Legacy(receipt.with_bloom()));
        }
        let senders = vec![Address::repeat_byte(1); txs.len()];
        let block = BlockRecord::new(Header::default(), txs, senders, receipts);

        let rules = StandardEvmRules::new(1, ForkSchedule::osaka());
        let prepared = PreparedBlock::ethereum(&block, &StateDiff::default(), &rules).unwrap();
        let range = receipts_range(0);
        let mut rows = prepared.rows().to_vec();
        rows.retain(|(key, _)| (&range.start..=&range.end).contains(&key));
        assert!(rows.len() > 2);

        let stored = decode_receipts(0, block.hash, rows).unwrap();
        assert_eq!(stored.len(), 100);
        for (index, stored) in stored.into_iter().enumerate() {
            let derived = MinedReceipt::of(&block, &rules, index).unwrap();
            assert_eq!(derived.gas_used(), if index == 0 { 1_000 } else { 1_001 });
            assert_eq!(derived, stored);
        }
        assert!(MinedReceipt::of(&block, &rules, 100).is_err());
    }
}
