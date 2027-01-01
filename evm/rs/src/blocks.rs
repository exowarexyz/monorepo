//! Reads of published blocks: whole, or only the rows a query needs.
//!
//! Every read is made at one published head, and finds only blocks at or below it. A block in memory
//! answers without a request. Otherwise its rows are read in one request together with its `HEAD`
//! row, which is written after all of them. So a block is either absent or complete:
//!
//! ```text
//! request   META | HEAD n | the rows this query needs
//! HEAD n    before the first one that is available: an error, and no request
//!           missing         not published
//!           another hash    not the block that was asked for
//!           else            every row must be there and agree with it
//! ```
//!
//! A row that is missing, extra, or out of place is a [`Malformed`] error. A read of receipts alone
//! cannot see that the last row is missing, because the count is in `HEADER`. A read of a block
//! without receipts cannot see that transaction rows of equal length traded places, because the
//! receipts name their transactions. Reads of the whole block see both, and so does the check of a
//! block that enters memory.

use crate::{
    head::Head,
    reader::{last_row_range, point_range, spans, ReadError, Reader, Snapshot, SPANS},
    recent::Block,
    rows::{Exec, Receipt, ReceiptChunk, Tx, TxChunk, TxHashes, Withdrawals},
    schema::{self, Key, Malformed},
    types::{BlockRecord, HeaderRecord, TxLocation},
};
use alloy_eips::eip4895::Withdrawal;
use alloy_primitives::{keccak256, B256};
use bytes::Bytes;
use commonware_codec::{DecodeExt as _, Read};
use exoware_sdk::{RangeManyRange, RangeMode};
use std::sync::Arc;
use tokio::time::Instant;

/// Rows of one range, in key order.
pub(crate) type Rows = Vec<(Key, Bytes)>;

/// Most rows of `TXS`, and of `RECEIPTS`, in a block that memory keeps.
pub(crate) const MAX_KEPT_ROWS: usize = 1_024;

/// A block to read. It may turn out not to be published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockRef {
    number: u64,
    /// Set if the block was named by hash. A block with another hash is then not the one meant.
    hash: Option<B256>,
}

impl BlockRef {
    pub(crate) const fn number(self) -> u64 {
        self.number
    }

    fn is(self, hash: B256) -> bool {
        self.hash.is_none_or(|wanted| wanted == hash)
    }
}

impl From<u64> for BlockRef {
    fn from(number: u64) -> Self {
        Self { number, hash: None }
    }
}

impl From<&Head> for BlockRef {
    fn from(head: &Head) -> Self {
        Self {
            number: head.number,
            hash: Some(head.hash),
        }
    }
}

/// A block read to be kept in memory.
#[derive(Clone, Debug)]
pub(crate) enum Loaded {
    Whole(Arc<Block>),
    /// It has more rows than the caller allowed, so only its header was used.
    Large(Box<HeaderRecord>),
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

pub(crate) fn txs_range(number: u64) -> RangeManyRange {
    all_rows(schema::txs(number, 0), schema::txs(number, u32::MAX))
}

pub(crate) fn receipts_range(number: u64) -> RangeManyRange {
    all_rows(
        schema::receipts(number, 0),
        schema::receipts(number, u32::MAX),
    )
}

/// The last `RECEIPTS` row that starts at or before receipt `index`.
fn receipt_range(number: u64, index: u32) -> RangeManyRange {
    last_row_range(schema::receipts(number, 0), schema::receipts(number, index))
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

/// Decodes one `RECEIPTS` row of block `number`. The row must be of the block with `hash`, if given.
fn decode_receipt_chunk(
    number: u64,
    hash: Option<B256>,
    (key, value): (Key, Bytes),
) -> Result<Vec<MinedReceipt>, Malformed> {
    let (_, first) = schema::decode_block_chunk(&key)?;
    let chunk: ReceiptChunk = decode(number, "receipts", value)?;
    if let Some(hash) = hash.filter(|hash| *hash != chunk.block_hash) {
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
            block_hash: chunk.block_hash,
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

/// Decodes the `RECEIPTS` rows of one block in order. Each row must continue where the one before it
/// ended.
struct ReceiptRows {
    number: u64,
    /// Hash of the block. If not known, that of the first row.
    hash: Option<B256>,
    /// Receipts and logs in the rows so far, and cumulative gas after them.
    end: (u64, u64, u64),
}

impl ReceiptRows {
    const fn new(number: u64, hash: Option<B256>) -> Self {
        Self {
            number,
            hash,
            end: (0, 0, 0),
        }
    }

    fn decode(&mut self, row: (Key, Bytes)) -> Result<Vec<MinedReceipt>, Malformed> {
        let chunk = decode_receipt_chunk(self.number, self.hash, row)?;
        // A row is never empty.
        let (first, last) = (&chunk[0], &chunk[chunk.len() - 1]);
        let start = (first.index.into(), first.first_log, first.gas_before);
        if start != self.end {
            return Err(Malformed(format!(
                "block {} has a receipts row that starts at (receipt, log, gas) {start:?}, but the \
                 one before it ends at {:?}",
                self.number, self.end
            )));
        }
        self.hash = Some(first.block_hash);
        self.end = (
            u64::from(last.index) + 1,
            last.first_log + last.receipt.inner.logs.len() as u64,
            last.receipt.inner.cumulative_gas_used,
        );
        Ok(chunk)
    }
}

/// Decodes every `RECEIPTS` row of the block published as `hash`.
fn decode_receipts(number: u64, hash: B256, rows: Rows) -> Result<Vec<MinedReceipt>, Malformed> {
    let mut block = ReceiptRows::new(number, Some(hash));
    let mut receipts = Vec::new();
    for row in rows {
        receipts.extend(block.decode(row)?);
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

/// Decodes the rows of a whole block, and checks that they agree.
fn decode_whole(
    number: u64,
    hash: B256,
    [header, txs, withdrawals, receipts]: [Rows; 4],
) -> Result<(Body, Vec<MinedReceipt>), Malformed> {
    let body = decode_body(number, hash, [header, txs, withdrawals])?;
    let receipts = decode_receipts(number, hash, receipts)?;
    check_count(&body.header, "receipts", receipts.len())?;
    for (tx, mined) in body.txs.iter().zip(&receipts) {
        if mined.timestamp != body.header.header.timestamp {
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
    Ok((body, receipts))
}

fn decode_block(number: u64, hash: B256, rows: [Rows; 4]) -> Result<BlockRecord, Malformed> {
    let (body, receipts) = decode_whole(number, hash, rows)?;
    let (transactions, senders) = body.txs.into_iter().map(|tx| (tx.raw, tx.sender)).unzip();
    let mut receipt_envelopes = Vec::with_capacity(receipts.len());
    let mut receipt_types = Vec::with_capacity(receipts.len());
    for mined in receipts {
        receipt_types.push(mined.receipt.tx_type);
        receipt_envelopes.push(mined.receipt.into_envelope());
    }
    Ok(BlockRecord {
        header: body.header.header,
        hash,
        transactions,
        senders,
        receipts: receipt_envelopes,
        receipt_types,
        withdrawals: body.withdrawals,
    })
}

/// Checks every row of the block published at `number` as `hash`, which `read` returns by range.
/// Returns its header, the hashes of its transactions, and the number of its logs.
pub(crate) fn check(
    number: u64,
    hash: B256,
    read: impl Fn(RangeManyRange) -> Rows,
) -> Result<(HeaderRecord, Vec<B256>, u64), Malformed> {
    let rows = [
        header_range(number),
        txs_range(number),
        point_range(schema::withdrawals(number)),
        receipts_range(number),
    ];
    let (body, receipts) = decode_whole(number, hash, rows.map(&read))?;
    let hashes = read(point_range(schema::tx_hashes(number)));
    let hashes = decode_tx_hashes(&body.header, hashes)?;
    for (mined, found) in receipts.iter().zip(&hashes) {
        check_tx(mined.receipt.tx_hash, number, mined.index, *found)?;
    }
    let exec = read(point_range(schema::exec(number)));
    let exec: Exec = decode_row(number, "execution row", exec)?;
    check_count(&body.header, "fees", exec.txs.len())?;
    let logs = receipts
        .iter()
        .map(|mined| mined.receipt.inner.logs.len() as u64);
    Ok((body.header, hashes, logs.sum()))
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
    let (_, first) = schema::decode_block_chunk(&key)?;
    let TxChunk(chunk) = decode(number, "transactions", value)?;
    let offset = index.checked_sub(first).ok_or_else(missing)?;
    let tx = chunk.into_iter().nth(offset as usize);
    tx.ok_or_else(missing).map(Some)
}

/// Decodes the receipt of transaction `index`, which has hash `tx_hash`, from the last `RECEIPTS` row
/// that starts at or before it.
fn decode_receipt(
    (number, hash): (u64, B256),
    (index, tx_hash): (u32, B256),
    rows: Rows,
) -> Result<MinedReceipt, Malformed> {
    let missing = || Malformed(format!("block {number} has no row with receipt {index}"));
    let row = rows.into_iter().next().ok_or_else(missing)?;
    let receipt = decode_receipt_chunk(number, Some(hash), row)?
        .into_iter()
        .find(|receipt| receipt.index == index)
        .ok_or_else(missing)?;
    check_tx(tx_hash, number, index, receipt.receipt.tx_hash)?;
    Ok(receipt)
}

/// Decodes the `EXEC` rows of blocks `from..=to`, each one when it is taken.
fn decode_execs(from: u64, to: u64, rows: Rows) -> impl Iterator<Item = Result<Exec, Malformed>> {
    let mut rows = rows.into_iter();
    (from..=to).map(move |number| match rows.next() {
        Some((key, value)) if key == schema::exec(number) => decode(number, "execution row", value),
        _ => Err(Malformed(format!("block {number} has no execution row"))),
    })
}

impl Block {
    /// Every receipt, in block order.
    pub(crate) fn receipts(&self) -> Result<Vec<MinedReceipt>, Malformed> {
        let number = self.number();
        decode_receipts(number, self.hash(), self.range(&receipts_range(number)))
    }

    /// The receipt of the transaction with `hash`, if it is in this block.
    pub(crate) fn receipt(&self, hash: B256) -> Result<Option<MinedReceipt>, Malformed> {
        let Some(index) = self.tx_hashes().iter().position(|found| *found == hash) else {
            return Ok(None);
        };
        let (number, index) = (self.number(), to_index(index)?);
        let rows = self.range(&receipt_range(number, index));
        decode_receipt((number, self.hash()), (index, hash), rows).map(Some)
    }
}

impl Snapshot {
    /// Block `number` from memory, if it is there and published.
    pub(crate) fn recent(&self, number: u64) -> Option<Arc<Block>> {
        self.require(number).ok()?;
        self.reader().memory().block(number)
    }

    /// Blocks `from..=to` from memory, if all of them are there and published.
    pub(crate) fn recent_blocks(&self, from: u64, to: u64) -> Option<Vec<Arc<Block>>> {
        self.require(to).ok()?;
        self.reader().memory().blocks(from, to)
    }

    /// Counts a read of a request for the rows of published blocks, which memory answers or not.
    pub(crate) fn count_lookup(&self, held: bool) {
        self.reader().memory().lookups().count(held);
    }

    /// [`Self::recent`] for a request, which counts as a lookup if `number` is published.
    fn look_up(&self, number: u64) -> Option<Arc<Block>> {
        self.require(number).ok()?;
        let held = self.reader().memory().block(number);
        self.count_lookup(held.is_some());
        held
    }

    /// Finds `ranges` in memory, or else in the Store. All of them must lie within the block `at`.
    /// Returns the block's hash and the rows of each range, or `None` if `at` is not published.
    async fn rows_of<const N: usize>(
        &self,
        at: BlockRef,
        ranges: [RangeManyRange; N],
    ) -> Result<Option<(B256, [Rows; N])>, ReadError> {
        self.rows_in(self.look_up(at.number), at, ranges).await
    }

    /// [`Self::rows_of`] with the block `at` if it is in memory.
    async fn rows_in<const N: usize>(
        &self,
        held: Option<Arc<Block>>,
        at: BlockRef,
        ranges: [RangeManyRange; N],
    ) -> Result<Option<(B256, [Rows; N])>, ReadError> {
        if let Some(block) = held {
            let rows = || ranges.map(|range| block.range(&range));
            return Ok(at.is(block.hash()).then(|| (block.hash(), rows())));
        }
        self.stored_rows(at, ranges).await
    }

    /// Reads `ranges` from the Store in one request with the `HEAD` row of `at`. They may span
    /// earlier blocks. Returns the same as [`Self::rows_of`]. Fails if `at` is before the first
    /// available block.
    async fn stored_rows<const N: usize>(
        &self,
        at: BlockRef,
        ranges: [RangeManyRange; N],
    ) -> Result<Option<(B256, [Rows; N])>, ReadError> {
        let Some((hash, found)) = self.stored(at, ranges.into()).await? else {
            return Ok(None);
        };
        let rows = found.try_into().map_err(|found: Vec<Rows>| {
            Malformed(format!("{} ranges answered {N} requested", found.len()))
        })?;
        Ok(Some((hash, rows)))
    }

    /// [`Self::stored_rows`] for any number of ranges.
    async fn stored(
        &self,
        at: BlockRef,
        ranges: Vec<RangeManyRange>,
    ) -> Result<Option<(B256, Vec<Rows>)>, ReadError> {
        let number = at.number;
        if !self.has(number)? {
            return Ok(None);
        }
        let mut all = vec![point_range(schema::head(number))];
        all.extend(ranges);
        let mut found = self.ranges(&all).await?;
        let Some((_, hash)) = found.remove(0).into_iter().next() else {
            return Ok(None);
        };
        let hash = schema::decode_hash(&hash, "block hash")?;
        self.reader().cache_hash(number, hash);
        Ok(at.is(hash).then_some((hash, found)))
    }

    /// Reads every row of a block that must be published, and checks them. If the block has more
    /// than `most` rows of transactions or of receipts, the read stops there, and only the header is
    /// returned.
    pub(crate) async fn load(&self, at: BlockRef, most: usize) -> Result<Loaded, ReadError> {
        let number = at.number;
        // One more row tells a block that is too large.
        let bounded = |range| RangeManyRange {
            limit: most.saturating_add(1),
            ..range
        };
        let ranges = [
            header_range(number),
            bounded(txs_range(number)),
            bounded(receipts_range(number)),
            point_range(schema::tx_hashes(number)),
            point_range(schema::withdrawals(number)),
            point_range(schema::exec(number)),
        ];
        let held = self.recent(number);
        let Some((hash, rows)) = self.rows_in(held, at, ranges).await? else {
            return Err(Malformed(format!("published block {number} has no matching head")).into());
        };
        if rows.iter().any(|rows| rows.len() > most) {
            let [header, ..] = rows;
            let header = decode_header(number, hash, header)?;
            return Ok(Loaded::Large(Box::new(header)));
        }
        let block = Block::new(number, hash, rows.into_iter().flatten().collect())?;
        Ok(Loaded::Whole(Arc::new(block)))
    }

    /// Finds the block with `hash` at or below the head.
    pub(crate) async fn find_block(&self, hash: B256) -> Result<Option<BlockRef>, ReadError> {
        let newest = self.head().number;
        let held = self.reader().memory().number(&hash);
        let number = match held.filter(|number| *number <= newest) {
            Some(number) => number,
            None => {
                let range = last_row_range(
                    schema::block_hash(hash, 0),
                    schema::block_hash(hash, newest),
                );
                let rows = self.ranges(&[range]).await?;
                let Some((key, value)) = rows.into_iter().flatten().next() else {
                    return Ok(None);
                };
                schema::decode_block_hash(&key, &value)?
            }
        };
        Ok(Some(BlockRef {
            number,
            hash: Some(hash),
        }))
    }

    /// Finds the transaction with `hash` in a block at or below the head.
    pub(crate) async fn find_transaction(
        &self,
        hash: B256,
    ) -> Result<Option<TxLocation>, ReadError> {
        let newest = self.head().number;
        let held = self.reader().memory().transaction(&hash);
        if let Some(found) = held.filter(|found| found.height <= newest) {
            return Ok(Some(found));
        }
        let range = last_row_range(
            schema::transaction(hash, 0),
            schema::transaction(hash, newest),
        );
        let rows = self.ranges(&[range]).await?;
        let Some((key, value)) = rows.into_iter().flatten().next() else {
            return Ok(None);
        };
        Ok(Some(schema::decode_transaction(&key, &value)?))
    }

    /// Whether `at` is published. Only a block named by hash has to be read. Fails if `at` is before
    /// the first available block.
    pub(crate) async fn is_published(&self, at: BlockRef) -> Result<bool, ReadError> {
        if at.hash.is_none() {
            return self.has(at.number);
        }
        Ok(self.block_hash(at.number).await? == at.hash)
    }

    /// Reads a block's header.
    pub(crate) async fn header(&self, at: BlockRef) -> Result<Option<HeaderRecord>, ReadError> {
        let found = self.header_with(at, Vec::new()).await?;
        Ok(found.map(|(header, _)| header))
    }

    /// Reads a block's header, and the rows of `ranges` from the Store. This takes one request, or none
    /// if the header is in memory and there are no ranges. The caller must bound them by the block.
    ///
    /// The rows have a result of their own. If the header is in memory, their request may fail alone.
    pub(crate) async fn header_with(
        &self,
        at: BlockRef,
        mut ranges: Vec<RangeManyRange>,
    ) -> Result<Option<(HeaderRecord, Result<Vec<Rows>, ReadError>)>, ReadError> {
        // The head has its header even if its block is not in memory.
        let head = self.head();
        let held = match &head.header {
            Some(header) if at.number == head.number => Some(header.clone()),
            _ => self.look_up(at.number).map(|block| block.header().clone()),
        };
        if let Some(header) = held {
            if !at.is(header.hash) {
                return Ok(None);
            }
            return Ok(Some((header, self.ranges(&ranges).await)));
        }
        ranges.insert(0, header_range(at.number));
        let Some((hash, mut rows)) = self.stored(at, ranges).await? else {
            return Ok(None);
        };
        let header = decode_header(at.number, hash, rows.remove(0))?;
        Ok(Some((header, Ok(rows))))
    }

    /// Reads the header of the head.
    pub(crate) async fn head_header(&self) -> Result<HeaderRecord, ReadError> {
        let number = self.head().number;
        let header = self.header(self.head().into()).await?;
        header.ok_or_else(|| Malformed(format!("head {number} is not published")).into())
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

    /// Reads the receipts of blocks `from..=to` from the Store in one request. Passes those of each row
    /// to `take` as they arrive. Those of one block are in order, but the blocks are not.
    pub(crate) async fn stream_receipts(
        &self,
        from: u64,
        to: u64,
        deadline: Instant,
        mut take: impl FnMut(Vec<MinedReceipt>) -> Result<(), ReadError>,
    ) -> Result<(), ReadError> {
        let rows = |(from, to)| all_rows(schema::receipts(from, 0), schema::receipts(to, u32::MAX));
        let ranges: Vec<_> = spans(from, to, SPANS).map(rows).collect();
        // The block that each range has reached.
        let blocks = spans(from, to, SPANS).map(|(first, _)| ReceiptRows::new(first, None));
        let mut blocks: Vec<_> = blocks.collect();
        self.stream_ranges(&ranges, deadline, |range, key, value| {
            let block = &mut blocks[range];
            let (number, _) = schema::decode_block_chunk(&key)?;
            if number != block.number {
                *block = ReceiptRows::new(number, None);
            }
            take(block.decode((key, value))?)
        })
        .await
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
        let ranges = [receipt_range(height, index)];
        let Some((block_hash, [rows])) = self.rows_of(height.into(), ranges).await? else {
            return Ok(None);
        };
        Ok(Some(decode_receipt(
            (height, block_hash),
            (index, hash),
            rows,
        )?))
    }

    /// Reads the `EXEC` rows of blocks `from..=to`, and the header of `to`. `None` if `to` is not
    /// published. The rows are decoded one at a time, so that a long range is never held decoded.
    pub(crate) async fn fees(
        &self,
        from: u64,
        to: u64,
    ) -> Result<Option<(HeaderRecord, impl Iterator<Item = Result<Exec, Malformed>>)>, ReadError>
    {
        let held = self.recent_blocks(from, to);
        self.count_lookup(held.is_some());
        if let Some(blocks) = held {
            let rows = blocks.iter().flat_map(|block| {
                let number = block.number();
                block.range(&point_range(schema::exec(number)))
            });
            let execs = decode_execs(from, to, rows.collect());
            return Ok(blocks.last().map(|last| (last.header().clone(), execs)));
        }
        let ranges = [
            header_range(to),
            all_rows(schema::exec(from), schema::exec(to)),
        ];
        let Some((hash, [header, execs])) = self.stored_rows(to.into(), ranges).await? else {
            return Ok(None);
        };
        let header = decode_header(to, hash, header)?;
        Ok(Some((header, decode_execs(from, to, execs))))
    }

    /// Reads the block with the transaction that has `hash`, and the transaction's index in it.
    pub(crate) async fn block_of(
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

impl Reader {
    /// Header of block `number`, or `None` if it is not published yet. Fails with
    /// [`ReadError::BeforeFirst`] if it is below the first available block.
    pub async fn header_by_number(&self, number: u64) -> Result<Option<HeaderRecord>, ReadError> {
        match self.snapshot().await? {
            Some(snapshot) => snapshot.header(number.into()).await,
            None => Ok(None),
        }
    }

    /// Reads block `number` with its transactions, receipts, and withdrawals, or `None` if it is not
    /// published yet. Fails with [`ReadError::BeforeFirst`] if it is below the first available block.
    pub async fn block_by_number(&self, number: u64) -> Result<Option<BlockRecord>, ReadError> {
        match self.snapshot().await? {
            Some(snapshot) => snapshot.block(number.into()).await,
            None => Ok(None),
        }
    }

    /// Published block with Ethereum hash `hash`, verified to hash to `hash`. `None` also for a block
    /// below the first available one, which the Store does not know.
    pub async fn block_by_hash(&self, hash: B256) -> Result<Option<BlockRecord>, ReadError> {
        let Some(snapshot) = self.snapshot().await? else {
            return Ok(None);
        };
        match snapshot.find_block(hash).await? {
            Some(at) => snapshot.block(at).await,
            None => Ok(None),
        }
    }

    /// Number of the published block with Ethereum hash `hash`, if published.
    ///
    /// Checks `HEAD(number) == hash`, so a hash never finds a number that was published as
    /// another block.
    pub async fn block_number_by_hash(&self, hash: B256) -> Result<Option<u64>, ReadError> {
        let Some(snapshot) = self.snapshot().await? else {
            return Ok(None);
        };
        let Some(at) = snapshot.find_block(hash).await? else {
            return Ok(None);
        };
        Ok(snapshot.is_published(at).await?.then_some(at.number))
    }

    /// Location of transaction `hash` if its enclosing block is published.
    pub async fn transaction_location(&self, hash: B256) -> Result<Option<TxLocation>, ReadError> {
        match self.snapshot().await? {
            Some(snapshot) => snapshot.find_transaction(hash).await,
            None => Ok(None),
        }
    }

    /// Resolves transaction `hash` to its published block and its index there.
    ///
    /// Reads the whole block, as replaying the transaction needs.
    pub async fn transaction_by_hash(
        &self,
        hash: B256,
    ) -> Result<Option<(BlockRecord, usize)>, ReadError> {
        match self.snapshot().await? {
            Some(snapshot) => snapshot.block_of(hash).await,
            None => Ok(None),
        }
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
