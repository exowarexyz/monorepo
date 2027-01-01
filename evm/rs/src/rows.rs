//! Codecs of the rows that hold a block, `HEADER`, `TXS`, `ITEM`, `EXEC`, and `RECEIPTS`, and of
//! those that find its logs, `LOG_ADDRESS` and `LOG_TOPIC`.
//!
//! `time` is a big-endian `u64`. Every other number is a varint: seven bits a byte from the low end,
//! with the top bit set on all bytes but the last, and as short as possible. Counts, lengths, and
//! the indexes of transactions and logs fit 32 bits. Tips, effective gas prices, the blob base fee,
//! and blob gas prices fit 128. The rest fit 64. A list is its count, then its entries.
//!
//! ```text
//! HEADER            block hash 32 | time 8 | block size | tx count
//!                   header length | header RLP
//! TXS               list of (sender 20 | tx length | raw tx)
//! ITEM hashes       list of (tx hash 32)
//! ITEM withdrawals  list of (index | validator index | address 20 | amount)
//! EXEC              gas used | gas limit | base fee
//!                   blob gas used | blob gas limit | blob base fee
//!                   list of (tip | gas used | sampled 1)
//! RECEIPTS          block hash 32 | time 8 | first log index | gas used before the row
//!                   list of receipts
//! LOG_ADDRESS       block hash 32 | time 8
//!                   list of (log index | tx index | tx hash 32
//!                            | list of topics 32 | data length | data)
//! LOG_TOPIC         list of (address 20 | first log index of a LOG_ADDRESS row
//!                            | list of log indexes)
//! ```
//!
//! See [`Receipt`] for the layout of one receipt, and [`TopicGroup`] for that of log indexes.

use crate::{
    execution::ExecutionRules,
    schema::{Malformed, MAX_TOPICS},
    types::HeaderRecord,
};
use alloy_consensus::{
    Eip658Value, Header, ReceiptEnvelope, Transaction as _, TxEnvelope, TxType, Typed2718 as _,
};
use alloy_eips::eip4895::Withdrawal;
use alloy_primitives::{logs_bloom, Address, Bloom, Bytes, Log, LogData, TxKind, B256};
use alloy_rlp::Decodable as _;
use bytes::BufMut;
use commonware_codec::{
    util::at_least, varint::UInt, Buf, EncodeSize, Error, Read, ReadExt as _, Write,
};
use std::mem;

/// Target size of a `TXS` or `RECEIPTS` row.
pub(crate) const BLOCK_CHUNK_BYTES: usize = 8 * 1024;

/// Target size of a `LOG_ADDRESS` row.
pub(crate) const LOG_CHUNK_BYTES: usize = 4 * 1024;

/// `Receipt` flag: a state root takes the place of the status.
const STATE_ROOT: u8 = 1;
/// `Receipt` flag: the address is the contract the transaction created, not its recipient.
const CREATED: u8 = 1 << 1;
/// `Receipt` flag: the receipt has logs, but its bloom is all zero.
const ZERO_BLOOM: u8 = 1 << 2;
/// `Receipt` flag: the receipt has the gas and the price of blobs, whatever its type.
const BLOB: u8 = 1 << 3;

/// Splits entries into rows of about `target` bytes, each with the position of its first entry.
///
/// This is the rule for the transactions of a block in `TXS`, its receipts in `RECEIPTS`, and the
/// logs of one contract in a block in `LOG_ADDRESS`. A row takes whole entries until the next one
/// would bring their encoded size over the target. Only entries count: not the key, the entry count,
/// or the fields before the list. An entry over the target gets its own row.
///
/// ```text
/// target 8192
/// entry   0     1    | 2 | 3    | 4
/// size    5000  3192 | 1 | 9000 | 100
/// row     8192       | 1 | 9000 | 100
/// ```
pub(crate) fn chunk<T: EncodeSize>(entries: Vec<T>, target: usize) -> Vec<(u32, Vec<T>)> {
    let mut chunks: Vec<(u32, Vec<T>)> = Vec::new();
    let mut used = 0usize;
    for (index, entry) in (0u32..).zip(entries) {
        let size = entry.encode_size();
        match chunks.last_mut() {
            Some((_, chunk)) if used.saturating_add(size) <= target => {
                chunk.push(entry);
                used += size;
            }
            _ => {
                chunks.push((index, vec![entry]));
                used = size;
            }
        }
    }
    chunks
}

/// Reads a list. The count is unchecked input, so nothing is allocated from it.
fn read_list<B: Buf, T>(
    buf: &mut B,
    mut read: impl FnMut(&mut B) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let len = usize::read_cfg(buf, &(..).into())?;
    (0..len).map(|_| read(buf)).collect()
}

fn read_bytes(buf: &mut impl Buf) -> Result<Bytes, Error> {
    bytes::Bytes::read_cfg(buf, &(..).into()).map(Bytes)
}

fn read_b256(buf: &mut impl Buf) -> Result<B256, Error> {
    <[u8; 32]>::read(buf).map(B256::new)
}

fn read_address(buf: &mut impl Buf) -> Result<Address, Error> {
    <[u8; 20]>::read(buf).map(Address::new)
}

fn read_u64(buf: &mut impl Buf) -> Result<u64, Error> {
    UInt::read(buf).map(Into::into)
}

fn read_u128(buf: &mut impl Buf) -> Result<u128, Error> {
    UInt::read(buf).map(Into::into)
}

impl Write for HeaderRecord {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.hash.as_slice());
        self.header.timestamp.write(buf);
        UInt(self.size).write(buf);
        self.tx_count.write(buf);
        alloy_rlp::Encodable::length(&self.header).write(buf);
        alloy_rlp::Encodable::encode(&self.header, buf);
    }
}

impl EncodeSize for HeaderRecord {
    fn encode_size(&self) -> usize {
        let raw = alloy_rlp::Encodable::length(&self.header);
        32 + 8
            + UInt(self.size).encode_size()
            + self.tx_count.encode_size()
            + raw.encode_size()
            + raw
    }
}

/// Fails unless the header hashes to the row's block hash.
impl Read for HeaderRecord {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, (): &()) -> Result<Self, Error> {
        let hash = read_b256(buf)?;
        let timestamp = u64::read(buf)?;
        let size = read_u64(buf)?;
        let tx_count = usize::read_cfg(buf, &(..).into())?;
        let raw = read_bytes(buf)?;
        let mut rest = raw.as_ref();
        let header = Header::decode(&mut rest)
            .map_err(|err| Error::Wrapped("exoware_evm::HeaderRecord", err.into()))?;
        if !rest.is_empty() || header.hash_slow() != hash {
            return Err(Error::Invalid(
                "exoware_evm::HeaderRecord",
                "header does not match its hash",
            ));
        }
        if header.timestamp != timestamp {
            return Err(Error::Invalid(
                "exoware_evm::HeaderRecord",
                "time differs from the header",
            ));
        }
        Ok(Self {
            header,
            hash,
            size,
            tx_count,
        })
    }
}

/// A transaction as stored in a `TXS` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Tx {
    pub(crate) sender: Address,
    /// EIP-2718 encoding.
    pub(crate) raw: Bytes,
}

impl Write for Tx {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.sender.as_slice());
        self.raw.0.write(buf);
    }
}

impl EncodeSize for Tx {
    fn encode_size(&self) -> usize {
        self.sender.len() + self.raw.0.encode_size()
    }
}

impl Read for Tx {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, (): &()) -> Result<Self, Error> {
        Ok(Self {
            sender: read_address(buf)?,
            raw: read_bytes(buf)?,
        })
    }
}

/// Value of a `TXS` row. Never empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TxChunk(pub(crate) Vec<Tx>);

impl Write for TxChunk {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.write(buf);
    }
}

impl EncodeSize for TxChunk {
    fn encode_size(&self) -> usize {
        self.0.encode_size()
    }
}

impl Read for TxChunk {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, (): &()) -> Result<Self, Error> {
        let txs = read_list(buf, Tx::read)?;
        if txs.is_empty() {
            return Err(Error::Invalid("exoware_evm::TxChunk", "no transactions"));
        }
        Ok(Self(txs))
    }
}

/// Value of the `ITEM` row with a block's transaction hashes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TxHashes(pub(crate) Vec<B256>);

impl Write for TxHashes {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.len().write(buf);
        for hash in &self.0 {
            buf.put_slice(hash.as_slice());
        }
    }
}

impl EncodeSize for TxHashes {
    fn encode_size(&self) -> usize {
        self.0.len().encode_size() + 32 * self.0.len()
    }
}

impl Read for TxHashes {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, (): &()) -> Result<Self, Error> {
        read_list(buf, read_b256).map(Self)
    }
}

/// Value of the `ITEM` row with a block's withdrawals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Withdrawals(pub(crate) Vec<Withdrawal>);

impl Write for Withdrawals {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.len().write(buf);
        for withdrawal in &self.0 {
            UInt(withdrawal.index).write(buf);
            UInt(withdrawal.validator_index).write(buf);
            buf.put_slice(withdrawal.address.as_slice());
            UInt(withdrawal.amount).write(buf);
        }
    }
}

impl EncodeSize for Withdrawals {
    fn encode_size(&self) -> usize {
        let entries = self.0.iter().map(|withdrawal| {
            UInt(withdrawal.index).encode_size()
                + UInt(withdrawal.validator_index).encode_size()
                + withdrawal.address.len()
                + UInt(withdrawal.amount).encode_size()
        });
        self.0.len().encode_size() + entries.sum::<usize>()
    }
}

impl Read for Withdrawals {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, (): &()) -> Result<Self, Error> {
        let withdrawals = read_list(buf, |buf| {
            Ok(Withdrawal {
                index: read_u64(buf)?,
                validator_index: read_u64(buf)?,
                address: read_address(buf)?,
                amount: read_u64(buf)?,
            })
        })?;
        Ok(Self(withdrawals))
    }
}

/// Fees of one transaction in an `EXEC` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TxFee {
    /// Effective gas price above the block's base fee.
    pub(crate) tip: u128,
    pub(crate) gas_used: u64,
    /// Whether gas price suggestions count the tip. A transaction with a fee cap of zero pays
    /// nothing whatever the market is, so it does not count.
    pub(crate) sampled: bool,
}

impl Write for TxFee {
    fn write(&self, buf: &mut impl BufMut) {
        UInt(self.tip).write(buf);
        UInt(self.gas_used).write(buf);
        self.sampled.write(buf);
    }
}

impl EncodeSize for TxFee {
    fn encode_size(&self) -> usize {
        UInt(self.tip).encode_size()
            + UInt(self.gas_used).encode_size()
            + self.sampled.encode_size()
    }
}

impl Read for TxFee {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, (): &()) -> Result<Self, Error> {
        Ok(Self {
            tip: read_u128(buf)?,
            gas_used: read_u64(buf)?,
            sampled: bool::read(buf)?,
        })
    }
}

/// Value of an `EXEC` row: what fee methods need from a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Exec {
    pub(crate) gas_used: u64,
    pub(crate) gas_limit: u64,
    /// Zero if the header has none.
    pub(crate) base_fee: u64,
    /// Zero if the header has none.
    pub(crate) blob_gas_used: u64,
    pub(crate) blob_gas_limit: u64,
    pub(crate) blob_base_fee: u128,
    pub(crate) txs: Vec<TxFee>,
}

impl Write for Exec {
    fn write(&self, buf: &mut impl BufMut) {
        UInt(self.gas_used).write(buf);
        UInt(self.gas_limit).write(buf);
        UInt(self.base_fee).write(buf);
        UInt(self.blob_gas_used).write(buf);
        UInt(self.blob_gas_limit).write(buf);
        UInt(self.blob_base_fee).write(buf);
        self.txs.write(buf);
    }
}

impl EncodeSize for Exec {
    fn encode_size(&self) -> usize {
        UInt(self.gas_used).encode_size()
            + UInt(self.gas_limit).encode_size()
            + UInt(self.base_fee).encode_size()
            + UInt(self.blob_gas_used).encode_size()
            + UInt(self.blob_gas_limit).encode_size()
            + UInt(self.blob_base_fee).encode_size()
            + self.txs.encode_size()
    }
}

impl Read for Exec {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, (): &()) -> Result<Self, Error> {
        Ok(Self {
            gas_used: read_u64(buf)?,
            gas_limit: read_u64(buf)?,
            base_fee: read_u64(buf)?,
            blob_gas_used: read_u64(buf)?,
            blob_gas_limit: read_u64(buf)?,
            blob_base_fee: read_u128(buf)?,
            txs: read_list(buf, TxFee::read)?,
        })
    }
}

/// Writes the topics and the data of a log.
fn write_log(log: &LogData, buf: &mut impl BufMut) {
    log.topics().len().write(buf);
    for topic in log.topics() {
        buf.put_slice(topic.as_slice());
    }
    log.data.0.write(buf);
}

fn log_size(log: &LogData) -> usize {
    let topics = log.topics().len();
    topics.encode_size() + 32 * topics + log.data.0.encode_size()
}

fn read_log(buf: &mut impl Buf) -> Result<LogData, Error> {
    let count = usize::read_cfg(buf, &(..=MAX_TOPICS).into())?;
    let topics = (0..count)
        .map(|_| read_b256(buf))
        .collect::<Result<_, _>>()?;
    Ok(LogData::new_unchecked(topics, read_bytes(buf)?))
}

/// The address a transaction called, or the one of the contract it created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Recipient {
    Called(Address),
    Created(Address),
}

/// Blob gas a transaction used, and its price.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlobGas {
    pub(crate) used: u64,
    pub(crate) price: u128,
}

/// A receipt as stored in a `RECEIPTS` row, with everything RPC serves about it that does not
/// depend on earlier receipts.
///
/// ```text
/// flags              1, bit 0 = state root, bit 1 = created, bit 2 = zero bloom, bit 3 = blob
/// type               1
/// status             1, or with bit 0 the state root 32
/// cumulative gas
/// tx hash            32
/// from               20
/// to                 20, or with bit 1 the created contract
/// gas price          effective
/// blob gas, price    only with bit 3
/// logs               list of (address 20 | list of topics 32 | data length | data)
/// extension          length, then bytes that readers ignore
/// ```
///
/// The bloom is not stored. It is computed from the logs, unless bit 2 is set.
/// A receipt as stored in a `RECEIPTS` row.
///
/// Format v0 encodes `tx_type` as a raw `u8` byte on the wire, supporting both standard Ethereum
/// transaction types (`0x00..=0x04`) and custom EIP-2718 types (such as `0x7a` Native AA / PQ).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Receipt {
    pub(crate) tx_type: u8,
    /// Status or state root, cumulative gas, and logs.
    pub(crate) inner: alloy_consensus::Receipt,
    /// The receipt has logs, but its bloom is all zero.
    pub(crate) zero_bloom: bool,
    pub(crate) tx_hash: B256,
    pub(crate) from: Address,
    pub(crate) recipient: Recipient,
    pub(crate) gas_price: u128,
    /// Set if the transaction carries blobs. Its type alone does not tell.
    pub(crate) blob: Option<BlobGas>,
}

impl Receipt {
    /// Builds the stored form of `receipt`, the receipt of `tx` in the block with `header`.
    ///
    /// Fails if the receipt is for another transaction type, or if its bloom is neither all zero
    /// nor exactly that of its logs.
    pub(crate) fn new<R: ExecutionRules>(
        rules: &R,
        header: &Header,
        tx: &TxEnvelope,
        from: Address,
        receipt: &ReceiptEnvelope,
    ) -> Result<Self, Malformed> {
        let (tx_type, receipt_type) = (tx.tx_type(), receipt.tx_type());
        if tx_type != receipt_type {
            return Err(Malformed(format!(
                "type {tx_type} has a receipt of type {receipt_type}"
            )));
        }
        let exact = logs_bloom(receipt.logs());
        let zero_bloom = *receipt.logs_bloom() != exact;
        if zero_bloom && !receipt.logs_bloom().is_zero() {
            return Err(Malformed("receipt bloom does not match its logs".into()));
        }
        Ok(Self {
            tx_type: tx_type.ty(),
            inner: receipt.clone().into_receipt(),
            zero_bloom,
            tx_hash: *tx.tx_hash(),
            from,
            recipient: match tx.kind() {
                TxKind::Call(to) => Recipient::Called(to),
                TxKind::Create => Recipient::Created(from.create(tx.nonce())),
            },
            gas_price: rules.effective_gas_price(tx, header),
            blob: tx.blob_gas_used().map(|used| BlobGas {
                used,
                price: rules.blob_base_fee(header),
            }),
        })
    }

    /// Builds the stored form of a receipt for a custom EIP-2718 transaction type (e.g. `0x7a`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_custom(
        tx_type: u8,
        status: Eip658Value,
        cumulative_gas_used: u64,
        logs: Vec<Log>,
        logs_bloom_in: Bloom,
        tx_hash: B256,
        from: Address,
        kind: TxKind,
        nonce: u64,
        gas_price: u128,
        blob: Option<BlobGas>,
    ) -> Result<Self, Malformed> {
        if tx_type > 0x7f {
            return Err(Malformed(format!(
                "invalid EIP-2718 transaction type 0x{tx_type:02x} (must be <= 0x7f)"
            )));
        }
        let exact = logs_bloom(&logs);
        let zero_bloom = logs_bloom_in != exact;
        if zero_bloom && !logs_bloom_in.is_zero() {
            return Err(Malformed("receipt bloom does not match its logs".into()));
        }
        Ok(Self {
            tx_type,
            inner: alloy_consensus::Receipt {
                status,
                cumulative_gas_used,
                logs,
            },
            zero_bloom,
            tx_hash,
            from,
            recipient: match kind {
                TxKind::Call(to) => Recipient::Called(to),
                TxKind::Create => Recipient::Created(from.create(nonce)),
            },
            gas_price,
            blob,
        })
    }

    /// Canonical EIP-2718 receipt encoding preserving the exact `tx_type` byte (including custom
    /// EIP-2718 types such as `0x7a`).
    pub(crate) fn encoded_2718(&self) -> Vec<u8> {
        let logs_bloom = if self.zero_bloom {
            Bloom::ZERO
        } else {
            logs_bloom(&self.inner.logs)
        };
        let with_bloom = alloy_consensus::ReceiptWithBloom::new(self.inner.clone(), logs_bloom);
        let mut out = Vec::new();
        if self.tx_type != 0 {
            out.push(self.tx_type);
        }
        alloy_rlp::Encodable::encode(&with_bloom, &mut out);
        out
    }

    /// The consensus receipt, with its bloom.
    ///
    /// Custom EIP-2718 transaction types outside `alloy_consensus::TxType` (`0x00..=0x04`) wrap
    /// their consensus envelope as EIP-1559 while callers preserve the exact `tx_type: u8` byte
    /// via [`Self::tx_type`], [`Self::encoded_2718`], or `BlockRecord::receipt_types`.
    pub(crate) fn into_envelope(self) -> ReceiptEnvelope {
        let logs_bloom = if self.zero_bloom {
            Bloom::ZERO
        } else {
            logs_bloom(&self.inner.logs)
        };
        let typed = TxType::try_from(self.tx_type).unwrap_or(TxType::Eip1559);
        ReceiptEnvelope::from_typed(
            typed,
            alloy_consensus::ReceiptWithBloom::new(self.inner, logs_bloom),
        )
    }
}

impl Write for Receipt {
    fn write(&self, buf: &mut impl BufMut) {
        let mut flags = 0;
        if matches!(self.inner.status, Eip658Value::PostState(_)) {
            flags |= STATE_ROOT;
        }
        let address = match self.recipient {
            Recipient::Called(address) => address,
            Recipient::Created(address) => {
                flags |= CREATED;
                address
            }
        };
        if self.zero_bloom {
            flags |= ZERO_BLOOM;
        }
        if self.blob.is_some() {
            flags |= BLOB;
        }

        flags.write(buf);
        self.tx_type.write(buf);
        match self.inner.status {
            Eip658Value::Eip658(success) => success.write(buf),
            Eip658Value::PostState(root) => buf.put_slice(root.as_slice()),
        }
        UInt(self.inner.cumulative_gas_used).write(buf);
        buf.put_slice(self.tx_hash.as_slice());
        buf.put_slice(self.from.as_slice());
        buf.put_slice(address.as_slice());
        UInt(self.gas_price).write(buf);
        if let Some(blob) = self.blob {
            UInt(blob.used).write(buf);
            UInt(blob.price).write(buf);
        }
        self.inner.logs.len().write(buf);
        for log in &self.inner.logs {
            buf.put_slice(log.address.as_slice());
            write_log(log, buf);
        }
        0usize.write(buf);
    }
}

impl EncodeSize for Receipt {
    fn encode_size(&self) -> usize {
        let status = match self.inner.status {
            Eip658Value::Eip658(_) => 1,
            Eip658Value::PostState(_) => 32,
        };
        let blob = self.blob.map_or(0, |blob| {
            UInt(blob.used).encode_size() + UInt(blob.price).encode_size()
        });
        let logs = self.inner.logs.iter().map(|log| 20 + log_size(log));
        1 + 1
            + status
            + UInt(self.inner.cumulative_gas_used).encode_size()
            + 32
            + 20
            + 20
            + UInt(self.gas_price).encode_size()
            + blob
            + self.inner.logs.len().encode_size()
            + logs.sum::<usize>()
            + 0usize.encode_size()
    }
}

impl Read for Receipt {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, (): &()) -> Result<Self, Error> {
        let flags = u8::read(buf)?;
        if flags & !(STATE_ROOT | CREATED | ZERO_BLOOM | BLOB) != 0 {
            return Err(Error::Invalid("exoware_evm::Receipt", "unknown flags"));
        }
        let tx_type = u8::read(buf)?;
        if tx_type > 0x7f {
            return Err(Error::InvalidEnum(tx_type));
        }
        let status = if flags & STATE_ROOT != 0 {
            Eip658Value::PostState(read_b256(buf)?)
        } else {
            Eip658Value::Eip658(bool::read(buf)?)
        };
        let cumulative_gas_used = read_u64(buf)?;
        let tx_hash = read_b256(buf)?;
        let from = read_address(buf)?;
        let address = read_address(buf)?;
        let recipient = if flags & CREATED != 0 {
            Recipient::Created(address)
        } else {
            Recipient::Called(address)
        };
        let gas_price = read_u128(buf)?;
        let blob = if flags & BLOB != 0 {
            Some(BlobGas {
                used: read_u64(buf)?,
                price: read_u128(buf)?,
            })
        } else {
            None
        };
        let logs = read_list(buf, |buf| {
            Ok(Log {
                address: read_address(buf)?,
                data: read_log(buf)?,
            })
        })?;
        let extension = usize::read_cfg(buf, &(..).into())?;
        at_least(buf, extension)?;
        buf.advance(extension);
        Ok(Self {
            tx_type,
            inner: alloy_consensus::Receipt {
                status,
                cumulative_gas_used,
                logs,
            },
            zero_bloom: flags & ZERO_BLOOM != 0,
            tx_hash,
            from,
            recipient,
            gas_price,
            blob,
        })
    }
}

/// Value of a `RECEIPTS` row. It answers a receipt request alone, so it starts with what its
/// receipts need from the block and from earlier receipts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReceiptChunk {
    pub(crate) block_hash: B256,
    pub(crate) timestamp: u64,
    /// Logs in the block before this row.
    pub(crate) first_log: u32,
    /// Cumulative gas used before this row.
    pub(crate) gas_before: u64,
    /// Never empty.
    pub(crate) receipts: Vec<Receipt>,
}

impl Write for ReceiptChunk {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.block_hash.as_slice());
        self.timestamp.write(buf);
        UInt(self.first_log).write(buf);
        UInt(self.gas_before).write(buf);
        self.receipts.write(buf);
    }
}

impl EncodeSize for ReceiptChunk {
    fn encode_size(&self) -> usize {
        32 + 8
            + UInt(self.first_log).encode_size()
            + UInt(self.gas_before).encode_size()
            + self.receipts.encode_size()
    }
}

impl Read for ReceiptChunk {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, (): &()) -> Result<Self, Error> {
        let chunk = Self {
            block_hash: read_b256(buf)?,
            timestamp: u64::read(buf)?,
            first_log: UInt::read(buf)?.into(),
            gas_before: read_u64(buf)?,
            receipts: read_list(buf, Receipt::read)?,
        };
        if chunk.receipts.is_empty() {
            return Err(Error::Invalid("exoware_evm::ReceiptChunk", "no receipts"));
        }
        Ok(chunk)
    }
}

/// A log as stored in a `LOG_ADDRESS` row. The row's key has its address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AddressLog {
    /// Index in the block.
    pub(crate) index: u32,
    pub(crate) tx_index: u32,
    pub(crate) tx_hash: B256,
    pub(crate) data: LogData,
}

impl Write for AddressLog {
    fn write(&self, buf: &mut impl BufMut) {
        UInt(self.index).write(buf);
        UInt(self.tx_index).write(buf);
        buf.put_slice(self.tx_hash.as_slice());
        write_log(&self.data, buf);
    }
}

impl EncodeSize for AddressLog {
    fn encode_size(&self) -> usize {
        UInt(self.index).encode_size()
            + UInt(self.tx_index).encode_size()
            + 32
            + log_size(&self.data)
    }
}

impl Read for AddressLog {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, (): &()) -> Result<Self, Error> {
        Ok(Self {
            index: UInt::read(buf)?.into(),
            tx_index: UInt::read(buf)?.into(),
            tx_hash: read_b256(buf)?,
            data: read_log(buf)?,
        })
    }
}

/// Value of a `LOG_ADDRESS` row: logs of one contract in one block, with all that RPC serves about
/// them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AddressLogs {
    pub(crate) block_hash: B256,
    pub(crate) timestamp: u64,
    /// In block order. Never empty.
    pub(crate) logs: Vec<AddressLog>,
}

impl Write for AddressLogs {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.block_hash.as_slice());
        self.timestamp.write(buf);
        self.logs.write(buf);
    }
}

impl EncodeSize for AddressLogs {
    fn encode_size(&self) -> usize {
        32 + 8 + self.logs.encode_size()
    }
}

impl Read for AddressLogs {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, (): &()) -> Result<Self, Error> {
        let row = Self {
            block_hash: read_b256(buf)?,
            timestamp: u64::read(buf)?,
            logs: read_list(buf, AddressLog::read)?,
        };
        if row.logs.is_empty() || !row.logs.is_sorted_by(|a, b| a.index < b.index) {
            return Err(Error::Invalid(
                "exoware_evm::AddressLogs",
                "no logs, or out of order",
            ));
        }
        Ok(row)
    }
}

/// Logs in a `LOG_TOPIC` row that are together in one `LOG_ADDRESS` row.
///
/// Log indexes are stored as differences. The first one is to the first index of the `LOG_ADDRESS`
/// row, and each later one is to the index before it:
///
/// ```text
/// row starts at   300
/// log indexes     300  301  305
/// stored            0    1    4
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TopicGroup {
    pub(crate) address: Address,
    /// Index of the first log in the `LOG_ADDRESS` row, which need not have the topic.
    pub(crate) first: u32,
    /// Ascending. Never empty.
    pub(crate) logs: Vec<u32>,
}

impl TopicGroup {
    fn differences(&self) -> impl Iterator<Item = UInt<u32>> + '_ {
        let mut last = self.first;
        self.logs
            .iter()
            .map(move |&log| UInt(log - mem::replace(&mut last, log)))
    }
}

impl Write for TopicGroup {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.address.as_slice());
        UInt(self.first).write(buf);
        self.logs.len().write(buf);
        for difference in self.differences() {
            difference.write(buf);
        }
    }
}

impl EncodeSize for TopicGroup {
    fn encode_size(&self) -> usize {
        let logs = self.differences().map(|log| log.encode_size());
        20 + UInt(self.first).encode_size() + self.logs.len().encode_size() + logs.sum::<usize>()
    }
}

impl Read for TopicGroup {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, (): &()) -> Result<Self, Error> {
        let address = read_address(buf)?;
        let first = UInt::read(buf)?.into();
        let mut last: u32 = first;
        let logs = read_list(buf, |buf| {
            last = last
                .checked_add(UInt::read(buf)?.into())
                .ok_or(Error::Invalid("exoware_evm::TopicGroup", "log index"))?;
            Ok(last)
        })?;
        if logs.is_empty() || !logs.is_sorted_by(|a, b| a < b) {
            return Err(Error::Invalid(
                "exoware_evm::TopicGroup",
                "no logs, or out of order",
            ));
        }
        Ok(Self {
            address,
            first,
            logs,
        })
    }
}

/// Value of a `LOG_TOPIC` row: where the logs of a block with a topic are.
///
/// Groups are in order of address, then of the `LOG_ADDRESS` row. There is one group for each such
/// row with a listed log, and at least one in all.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TopicLogs(pub(crate) Vec<TopicGroup>);

impl Write for TopicLogs {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.write(buf);
    }
}

impl EncodeSize for TopicLogs {
    fn encode_size(&self) -> usize {
        self.0.encode_size()
    }
}

impl Read for TopicLogs {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, (): &()) -> Result<Self, Error> {
        let groups = read_list(buf, TopicGroup::read)?;
        let row = |group: &TopicGroup| (group.address, group.first);
        if groups.is_empty() || !groups.is_sorted_by(|a, b| row(a) < row(b)) {
            return Err(Error::Invalid(
                "exoware_evm::TopicLogs",
                "no groups, or out of order",
            ));
        }
        Ok(Self(groups))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::bytes;
    use commonware_codec::{DecodeExt as _, Encode as _};

    const HASH: B256 = B256::repeat_byte(0xaa);
    const FROM: Address = Address::repeat_byte(0xbb);
    const TO: Address = Address::repeat_byte(0xcc);

    /// A list entry with only a size.
    struct Entry(usize);

    impl EncodeSize for Entry {
        fn encode_size(&self) -> usize {
            self.0
        }
    }

    fn log(topics: usize) -> Log {
        Log::new_unchecked(TO, vec![HASH; topics], bytes!("c0ffee"))
    }

    fn receipt(tx_type: TxType, status: Eip658Value, logs: Vec<Log>) -> Receipt {
        Receipt {
            tx_type: tx_type.ty(),
            inner: alloy_consensus::Receipt {
                status,
                cumulative_gas_used: 300,
                logs,
            },
            zero_bloom: false,
            tx_hash: HASH,
            from: FROM,
            recipient: Recipient::Called(TO),
            gas_price: 7,
            blob: None,
        }
    }

    fn header() -> HeaderRecord {
        let header = Header {
            number: 7,
            timestamp: 0x0102,
            base_fee_per_gas: Some(1),
            ..Header::default()
        };
        HeaderRecord {
            hash: header.hash_slow(),
            header,
            size: 300,
            tx_count: 2,
        }
    }

    fn receipts() -> ReceiptChunk {
        ReceiptChunk {
            block_hash: HASH,
            timestamp: 0x0102,
            first_log: 5,
            gas_before: 100,
            receipts: vec![
                receipt(TxType::Eip1559, true.into(), vec![log(2)]),
                Receipt {
                    zero_bloom: true,
                    recipient: Recipient::Created(TO),
                    ..receipt(TxType::Legacy, Eip658Value::PostState(HASH), vec![log(0)])
                },
                Receipt {
                    blob: Some(BlobGas {
                        used: 131_072,
                        price: 3,
                    }),
                    ..receipt(TxType::Eip4844, false.into(), vec![])
                },
            ],
        }
    }

    fn exec() -> Exec {
        Exec {
            gas_used: 300,
            gas_limit: 400,
            base_fee: 1,
            blob_gas_used: 2,
            blob_gas_limit: 3,
            blob_base_fee: 4,
            txs: vec![
                TxFee {
                    tip: 300,
                    gas_used: 6,
                    sampled: true,
                },
                TxFee {
                    tip: 0,
                    gas_used: 7,
                    sampled: false,
                },
            ],
        }
    }

    /// Checks the encoding, and that no other length decodes.
    fn check<T>(value: &T, expected: &[u8])
    where
        T: Write + EncodeSize + Read<Cfg = ()> + PartialEq + std::fmt::Debug,
    {
        assert_eq!(value.encode().as_ref(), expected);
        let decode = |bytes: &[u8]| T::decode(bytes::Bytes::copy_from_slice(bytes));
        assert_eq!(decode(expected).unwrap(), *value);
        for len in 0..expected.len() {
            assert!(decode(&expected[..len]).is_err(), "{len} bytes");
        }
        assert!(decode(&[expected, &[0]].concat()).is_err());
    }

    #[test]
    fn chunks_fill_up_to_the_target() {
        assert_eq!((BLOCK_CHUNK_BYTES, LOG_CHUNK_BYTES), (8_192, 4_096));
        for (sizes, starts) in [
            (vec![], vec![]),
            (vec![1], vec![0]),
            // An exact fit, one byte over, an entry over the target, and one after it.
            (vec![5000, 3192, 1, 9000, 100], vec![0, 2, 3, 4]),
            (vec![9000, 9000], vec![0, 1]),
            (vec![1, 8192, 1], vec![0, 1, 2]),
            (vec![4096; 5], vec![0, 2, 4]),
        ] {
            let count = sizes.len();
            let chunks = chunk(sizes.iter().copied().map(Entry).collect(), 8_192);
            let found: Vec<_> = chunks.iter().map(|(first, _)| *first).collect();
            assert_eq!(found, starts, "{sizes:?}");
            let entries: Vec<_> = chunks.into_iter().flat_map(|(_, chunk)| chunk).collect();
            assert_eq!(entries.len(), count);
            assert!(entries.iter().map(|entry| entry.0).eq(sizes));
        }
        let starts = |target| {
            let chunks = chunk(vec![Entry(3), Entry(4), Entry(1)], target);
            chunks.iter().map(|(first, _)| *first).collect::<Vec<_>>()
        };
        assert_eq!(starts(7), [0, 2]);
        assert_eq!(starts(8), [0]);
    }

    #[test]
    fn header_layout() {
        let record = header();
        let raw = alloy_rlp::encode(&record.header);
        assert!((256..16_384).contains(&raw.len()));
        let mut expected = record.hash.to_vec();
        expected.extend([0, 0, 0, 0, 0, 0, 1, 2]);
        // 300 = 0b10_0101100, seven bits per byte from the low end.
        expected.extend([0xac, 0x02, 2]);
        expected.extend([raw.len() as u8 | 0x80, (raw.len() >> 7) as u8]);
        expected.extend(&raw);
        check(&record, &expected);

        // The block hash, the time, and the header must agree.
        for at in [0, 39, expected.len() - 1] {
            let mut changed = expected.clone();
            changed[at] ^= 1;
            assert!(HeaderRecord::decode(changed).is_err(), "byte {at}");
        }
    }

    #[test]
    fn body_layouts() {
        let tx = |byte, raw| Tx {
            sender: Address::repeat_byte(byte),
            raw,
        };
        let mut expected = vec![2];
        expected.extend([1; 20]);
        expected.extend([3, 0xc0, 0xff, 0xee]);
        expected.extend([2; 20]);
        expected.extend([1, 0xc0]);
        let chunk = TxChunk(vec![tx(1, bytes!("c0ffee")), tx(2, bytes!("c0"))]);
        check(&chunk, &expected);
        assert!(TxChunk::decode(vec![0]).is_err());

        let mut expected = vec![2];
        expected.extend([0xaa; 32]);
        expected.extend([3; 32]);
        check(&TxHashes(vec![HASH, B256::repeat_byte(3)]), &expected);

        let withdrawal = Withdrawal {
            index: 300,
            validator_index: 1,
            address: TO,
            amount: 2,
        };
        let mut expected = vec![1, 0xac, 0x02, 1];
        expected.extend([0xcc; 20]);
        expected.push(2);
        check(&Withdrawals(vec![withdrawal]), &expected);
        check(&Withdrawals(vec![]), &[0]);
    }

    #[test]
    fn exec_layout() {
        let expected = [
            0xac, 0x02, 0x90, 0x03, 1, 2, 3, 4, // totals
            2, 0xac, 0x02, 6, 1, 0, 7, 0, // transactions
        ];
        check(&exec(), &expected);
        // The last byte is a flag.
        let mut changed = expected;
        changed[15] = 2;
        assert!(Exec::decode(changed.to_vec()).is_err());
    }

    #[test]
    fn receipts_layout() {
        let mut expected = vec![0xaa; 32];
        expected.extend([0, 0, 0, 0, 0, 0, 1, 2, 5, 100, 3]);
        // Success, called, with a log of two topics.
        expected.extend([0, 2, 1, 0xac, 0x02]);
        expected.extend([[0xaa; 32].as_slice(), &[0xbb; 20], &[0xcc; 20]].concat());
        expected.extend([7, 1]);
        expected.extend([[0xcc; 20].as_slice(), &[2], &[0xaa; 64]].concat());
        expected.extend([3, 0xc0, 0xff, 0xee, 0]);
        // State root, created, zero bloom, with a log without topics.
        expected.extend([7, 0]);
        expected.extend([0xaa; 32]);
        expected.extend([0xac, 0x02]);
        expected.extend([[0xaa; 32].as_slice(), &[0xbb; 20], &[0xcc; 20]].concat());
        expected.extend([7, 1]);
        expected.extend([0xcc; 20]);
        expected.extend([0, 3, 0xc0, 0xff, 0xee, 0]);
        // Failed blob transaction without logs. 131072 is 2^17.
        expected.extend([8, 3, 0, 0xac, 0x02]);
        expected.extend([[0xaa; 32].as_slice(), &[0xbb; 20], &[0xcc; 20]].concat());
        expected.extend([7, 0x80, 0x80, 0x08, 3, 0, 0]);
        check(&receipts(), &expected);

        // A row without receipts.
        let mut empty = expected[..42].to_vec();
        empty.push(0);
        assert!(ReceiptChunk::decode(empty).is_err());
    }

    /// Each flag alone. A receipt with none or with all of them would hide two that are swapped.
    #[test]
    fn receipt_flags_layout() {
        let plain = receipt(TxType::Legacy, true.into(), vec![]);
        let layout = |flags: u8, status: &[u8], blob: &[u8]| {
            let mut expected = vec![flags, 0];
            expected.extend(status);
            expected.extend([0xac, 0x02]);
            expected.extend([[0xaa; 32].as_slice(), &[0xbb; 20], &[0xcc; 20]].concat());
            expected.push(7);
            expected.extend(blob);
            expected.extend([0, 0]);
            expected
        };
        check(&plain, &layout(0, &[1], &[]));
        let mut root = plain.clone();
        root.inner.status = Eip658Value::PostState(B256::repeat_byte(0xdd));
        check(&root, &layout(1, &[0xdd; 32], &[]));
        let created = Receipt {
            recipient: Recipient::Created(TO),
            ..plain.clone()
        };
        check(&created, &layout(2, &[1], &[]));
        let zero_bloom = Receipt {
            zero_bloom: true,
            ..plain.clone()
        };
        check(&zero_bloom, &layout(4, &[1], &[]));
        let blob = Receipt {
            blob: Some(BlobGas { used: 5, price: 6 }),
            ..plain
        };
        check(&blob, &layout(8, &[1], &[5, 6]));
    }

    #[test]
    fn address_logs_layout() {
        let log = |index, tx_index, topics| AddressLog {
            index,
            tx_index,
            tx_hash: HASH,
            data: log(topics).data,
        };
        let row = |logs| AddressLogs {
            block_hash: B256::repeat_byte(0xdd),
            timestamp: 0x0102,
            logs,
        };
        let mut expected = vec![0xdd; 32];
        expected.extend([0, 0, 0, 0, 0, 0, 1, 2, 2]);
        // Log 5 of transaction 1, with two topics.
        expected.extend([5, 1]);
        expected.extend([0xaa; 32]);
        expected.push(2);
        expected.extend([0xaa; 64]);
        expected.extend([3, 0xc0, 0xff, 0xee]);
        // Log 300 of transaction 200, without topics.
        expected.extend([0xac, 0x02, 0xc8, 0x01]);
        expected.extend([0xaa; 32]);
        expected.extend([0, 3, 0xc0, 0xff, 0xee]);
        check(&row(vec![log(5, 1, 2), log(300, 200, 0)]), &expected);

        // No logs, the same log twice, and five topics.
        for logs in [
            vec![],
            vec![log(5, 1, 0), log(5, 1, 0)],
            vec![log(6, 1, 0), log(5, 1, 0)],
            vec![log(5, 1, 5)],
        ] {
            let row = row(logs);
            assert!(AddressLogs::decode(row.encode()).is_err(), "{row:?}");
        }
    }

    #[test]
    fn topic_logs_layout() {
        let group = |address, first, logs: &[u32]| TopicGroup {
            address,
            first,
            logs: logs.to_vec(),
        };
        let mut expected = vec![3];
        // Logs 300, 301, and 505 are in the row that starts at log 300.
        expected.extend([0xbb; 20]);
        expected.extend([0xac, 0x02, 3, 0, 1, 0xcc, 0x01]);
        // Log 507 is in the contract's next row, but is not the first there.
        expected.extend([0xbb; 20]);
        expected.extend([0xfa, 0x03, 1, 1]);
        expected.extend([0xcc; 20]);
        expected.extend([4, 1, 0]);
        let groups = vec![
            group(FROM, 300, &[300, 301, 505]),
            group(FROM, 506, &[507]),
            group(TO, 4, &[4]),
        ];
        check(&TopicLogs(groups), &expected);

        // No groups, a group without logs, and groups out of order.
        for groups in [
            vec![],
            vec![group(FROM, 1, &[])],
            vec![group(FROM, 1, &[1]), group(FROM, 1, &[2])],
            vec![group(FROM, 2, &[2]), group(FROM, 1, &[1])],
            vec![group(TO, 1, &[1]), group(FROM, 2, &[2])],
        ] {
            let row = TopicLogs(groups);
            assert!(TopicLogs::decode(row.encode()).is_err(), "{row:?}");
        }
        // The same log twice, and a log index over 32 bits.
        let row = |end: &[u8]| [&[1][..], &[0xbb; 20], end].concat();
        assert!(TopicLogs::decode(row(&[5, 2, 0, 1])).is_ok());
        assert!(TopicLogs::decode(row(&[5, 2, 0, 0])).is_err());
        let largest = [0xff, 0xff, 0xff, 0xff, 0x0f, 1];
        assert!(TopicLogs::decode(row(&[&largest[..], &[0]].concat())).is_ok());
        assert!(TopicLogs::decode(row(&[&largest[..], &[1]].concat())).is_err());
    }

    #[test]
    fn receipt_extension_is_ignored() {
        let receipt = receipt(TxType::Legacy, true.into(), vec![]);
        let mut value = receipt.encode().to_vec();
        assert_eq!(value.pop(), Some(0));
        value.extend([2, 0xff, 0xff]);
        assert_eq!(Receipt::decode(value.clone()).unwrap(), receipt);
        // An extension longer than the value.
        value.pop();
        assert!(Receipt::decode(value).is_err());
    }

    #[test]
    fn malformed_receipts_are_rejected() {
        let valid = receipt(TxType::Legacy, true.into(), vec![log(4)]);
        let value = valid.encode().to_vec();
        // Unknown flag, invalid EIP-2718 type (>= 0x80), and a status that is neither 0 nor 1.
        for (at, byte) in [(0, 16), (1, 0x80), (2, 2)] {
            let mut changed = value.clone();
            changed[at] = byte;
            assert!(Receipt::decode(changed).is_err(), "byte {at}");
        }
        // Custom EIP-2718 transaction types in 0x00..=0x7f (e.g. 0x7a PQ/AA) round-trip cleanly.
        let mut custom = valid;
        custom.tx_type = 0x7a;
        assert_eq!(Receipt::decode(custom.encode()).unwrap(), custom);
        let five = receipt(TxType::Legacy, true.into(), vec![log(5)]);
        assert!(Receipt::decode(five.encode()).is_err());
    }

    #[test]
    fn list_counts_are_not_trusted() {
        // The largest count, then nothing.
        let huge = vec![0xff, 0xff, 0xff, 0xff, 0x0f];
        assert!(TxChunk::decode(huge.clone()).is_err());
        assert!(TxHashes::decode(huge.clone()).is_err());
        assert!(Withdrawals::decode(huge.clone()).is_err());
        assert!(Exec::decode([vec![0; 6], huge.clone()].concat()).is_err());
        assert!(ReceiptChunk::decode([vec![0; 42], huge.clone()].concat()).is_err());
        assert!(AddressLogs::decode([vec![0; 40], huge.clone()].concat()).is_err());
        assert!(TopicLogs::decode(huge.clone()).is_err());
        assert!(TopicLogs::decode([vec![1], vec![0; 21], huge].concat()).is_err());
    }
}
