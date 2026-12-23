//! Deterministic Exoware Store keyspace and row codecs.
//!
//! Every key begins with a single family byte followed by fixed-width big-endian fields,
//! so lexicographic Store scans match the access patterns of every reader:
//!
//! | Family | Key (after the family byte) | Value |
//! | --- | --- | --- |
//! | `META` (`0x00`) | `"chain"` | format version (1) ‖ chain id (8) ‖ genesis fingerprint (32) |
//! | `HEAD` (`0x01`) | kind (1) ‖ number (8) | block hash (32). Written on publication. The highest key is the published head |
//! | `HEADER` (`0x02`) | number (8) | [`HeaderRecord`](crate::types::HeaderRecord) |
//! | `BLOCK_HASH` (`0x03`) | block hash (32) ‖ number (8) | empty |
//! | `TX` (`0x04`) | transaction hash (32) ‖ number (8) | index in block (varint) ‖ extension |
//! | `TXS` (`0x05`) | number (8) ‖ index of the first transaction (4) | chunk of transactions with their senders |
//! | `ITEM` (`0x06`) | kind (1) ‖ number (8) ‖ part (2) | a list that belongs to the block. Kind `1` is its transaction hashes, kind `2` its withdrawals |
//! | `EXEC` (`0x07`) | number (8) | gas and fee totals, then the tip and gas of each transaction |
//! | `RECEIPTS` (`0x08`) | number (8) ‖ index of the first receipt (4) | chunk of receipts |
//! | `ACCOUNT` (`0x0b`) | address (20) ‖ number (8) | `Account`, or empty if deleted |
//! | `STORAGE` (`0x0c`) | address (20) ‖ slot (32) ‖ number (8) | value, or empty if zero |
//! | `ACCOUNT_CLEAR` (`0x0d`) | address (20) ‖ number (8) | empty (`<= number`) or `0x01` (`< number`, same-block recreation) |
//! | `CODE` (`0x0e`) | code hash (32) | bytecode |
//! | `LOG` (`0xf1`) | number (8) ‖ log index (4) | log with block and transaction context |
//! | `LOG_ADDRESS` (`0xf2`) | address (20) ‖ number (8) ‖ log index (4) | empty |
//! | `LOG_TOPIC` (`0xf3`) | position (1) ‖ topic (32) ‖ number (8) ‖ log index (4) | empty |
//!
//! The only `HEAD` kind is `1`: the block is final and executed.
//!
//! An `ITEM` list is always whole in part `0`. A block without transactions has no hash list, and
//! a block whose header has no withdrawals root has no withdrawals row.
//!
//! Balances and storage values are stored in minimal big-endian (zero is empty). Deleted
//! accounts and cleared storage slots are written as empty tombstones so a reverse range read
//! of one row in `0..=N` always answers the exact state at block `N`.
//!
//! Extensions are empty. Readers ignore their contents.
//!
//! The longest logical key is 61 bytes (`STORAGE`), well under Exoware's 254-byte key limit
//! even with a deployment prefix.

use crate::types::{log_json_bytes_parts, ChainIdentity, TxLocation};
use alloy_primitives::{Address, Log as PrimitiveLog, LogData, B256, KECCAK256_EMPTY, U256};
use alloy_rpc_types_eth::{Filter, Log};
use bytes::{BufMut, Bytes, BytesMut};
use commonware_codec::{
    util::at_least, varint::UInt, Buf, Copying, Decode as _, Encode as _, EncodeSize, Error, Read,
    ReadExt as _, Write,
};
use evm2::evm::AccountInfo;
use exoware_sdk::{kv_codec::Utf8, selector::Selector, stream_filter::StreamFilter};

pub(crate) type Key = exoware_sdk::Key;

/// Version of the row format this build reads and writes, stored in `META/chain`.
///
/// Rows of two versions never share a deployment prefix. Version `0` is unstable:
/// its layout can change without a new number.
pub const FORMAT_VERSION: u8 = 0;

const META: u8 = 0x00;
const HEAD: u8 = 0x01;
const HEADER: u8 = 0x02;
const BLOCK_HASH: u8 = 0x03;
const TX: u8 = 0x04;
const TXS: u8 = 0x05;
const ITEM: u8 = 0x06;
const EXEC: u8 = 0x07;
const RECEIPTS: u8 = 0x08;
const ACCOUNT: u8 = 0x0b;
const STORAGE: u8 = 0x0c;
const ACCOUNT_CLEAR: u8 = 0x0d;
const CODE: u8 = 0x0e;
const LOG: u8 = 0xf1;
const LOG_ADDRESS: u8 = 0xf2;
const LOG_TOPIC: u8 = 0xf3;

/// `HEAD` kind of a final, executed block.
const EXECUTED: u8 = 1;

/// `ITEM` kind of a block's transaction hashes.
const TX_HASHES: u8 = 1;

/// `ITEM` kind of a block's withdrawals.
const WITHDRAWALS: u8 = 2;

/// `ACCOUNT` flag: the account has code, so the value carries its hash.
const HAS_CODE: u8 = 1;

/// Maximum topics an EVM log can carry (`LOG4`).
pub(crate) const MAX_TOPICS: usize = 4;

/// Width of a [`Position`] suffix on every log key (`u64` block number + `u32` log index).
const POSITION_BYTES: usize = 12;

/// Byte offset of `address` inside a serialized `LOG` row (`32 + 8 + 32 + 4`).
const LOG_ADDRESS_OFFSET: usize = 76;

/// A key or value that does not match the schema's wire encoding.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Malformed(pub String);

/// A log's chain-order position: block number, then zero-based index within the block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Position {
    pub(crate) number: u64,
    pub(crate) index: u32,
}

fn row(fields: &[&[u8]]) -> Bytes {
    let total: usize = fields
        .iter()
        .map(|part| part.len())
        .fold(0, usize::saturating_add);
    let mut out = BytesMut::with_capacity(total);
    for part in fields {
        out.put_slice(part);
    }
    out.freeze()
}

pub(crate) fn meta_chain() -> Key {
    row(&[&[META], b"chain"])
}

/// Publication marker of block `number`.
pub(crate) fn head(number: u64) -> Key {
    row(&[&[HEAD, EXECUTED], &number.to_be_bytes()])
}

/// Selects the `HEAD` rows of a subscription.
pub(crate) fn heads() -> StreamFilter {
    StreamFilter {
        selectors: vec![Selector {
            prefix: Bytes::from_static(&[HEAD, EXECUTED]),
            payload_regex: Utf8::from("(?s-u)^.{8}$"),
        }],
        value_filters: vec![],
    }
}

/// Whether `key` belongs to a family that holds one block's own rows: `HEADER`, `TXS`, `ITEM`,
/// `EXEC`, or `RECEIPTS`.
pub(crate) const fn is_block_row(key: &[u8]) -> bool {
    matches!(key.first(), Some(&(HEADER | TXS | ITEM | EXEC | RECEIPTS)))
}

pub(crate) fn header(number: u64) -> Key {
    row(&[&[HEADER], &number.to_be_bytes()])
}

/// `first` is the block index of the first transaction in the row.
pub(crate) fn txs(number: u64, first: u32) -> Key {
    row(&[&[TXS], &number.to_be_bytes(), &first.to_be_bytes()])
}

fn item(kind: u8, number: u64) -> Key {
    let part = 0u16;
    row(&[&[ITEM, kind], &number.to_be_bytes(), &part.to_be_bytes()])
}

pub(crate) fn tx_hashes(number: u64) -> Key {
    item(TX_HASHES, number)
}

pub(crate) fn withdrawals(number: u64) -> Key {
    item(WITHDRAWALS, number)
}

pub(crate) fn exec(number: u64) -> Key {
    row(&[&[EXEC], &number.to_be_bytes()])
}

/// `first` is the block index of the first receipt in the row.
pub(crate) fn receipts(number: u64, first: u32) -> Key {
    row(&[&[RECEIPTS], &number.to_be_bytes(), &first.to_be_bytes()])
}

pub(crate) fn block_hash(hash: B256, number: u64) -> Key {
    row(&[&[BLOCK_HASH], hash.as_slice(), &number.to_be_bytes()])
}

pub(crate) fn transaction(hash: B256, number: u64) -> Key {
    row(&[&[TX], hash.as_slice(), &number.to_be_bytes()])
}

pub(crate) fn log(at: Position) -> Key {
    row(&[&[LOG], &at.number.to_be_bytes(), &at.index.to_be_bytes()])
}

pub(crate) fn log_address(address: Address, at: Position) -> Key {
    row(&[
        &[LOG_ADDRESS],
        address.as_slice(),
        &at.number.to_be_bytes(),
        &at.index.to_be_bytes(),
    ])
}

/// `slot` is the topic's position in the log (`0` is the event signature).
pub(crate) fn log_topic(slot: u8, topic: B256, at: Position) -> Key {
    row(&[
        &[LOG_TOPIC, slot],
        topic.as_slice(),
        &at.number.to_be_bytes(),
        &at.index.to_be_bytes(),
    ])
}

pub(crate) fn account(address: Address, number: u64) -> Key {
    row(&[&[ACCOUNT], address.as_slice(), &number.to_be_bytes()])
}

pub(crate) fn storage(address: Address, slot: U256, number: u64) -> Key {
    row(&[
        &[STORAGE],
        address.as_slice(),
        &slot.to_be_bytes::<32>(),
        &number.to_be_bytes(),
    ])
}

pub(crate) fn code(hash: B256) -> Key {
    row(&[&[CODE], hash.as_slice()])
}

pub(crate) fn account_clear(address: Address, number: u64) -> Key {
    row(&[&[ACCOUNT_CLEAR], address.as_slice(), &number.to_be_bytes()])
}

/// Encodes an `ACCOUNT_CLEAR` value:
/// - `false` (`b""`): account deleted at end of `number`; hides storage written at `<= number`.
/// - `true` (`b"\x01"`): storage cleared before same-block writes at `number`; hides `< number`.
pub(crate) const fn account_clear_value(strict_before: bool) -> Bytes {
    if strict_before {
        Bytes::from_static(&[1])
    } else {
        Bytes::new()
    }
}

pub(crate) fn decode_account_clear(key: &[u8], value: &[u8]) -> Result<(u64, bool), Malformed> {
    let height = decode_height(key, &[ACCOUNT_CLEAR], 1 + 20 + 8, "account clear")?;
    let strict_before = match value {
        [] => false,
        [1] => true,
        _ => {
            return Err(Malformed(format!(
                "invalid account clear marker value ({} bytes)",
                value.len()
            )));
        }
    };
    Ok((height, strict_before))
}

/// Reads the block number that ends a `len`-byte key starting with `prefix`.
fn decode_height(
    key: &[u8],
    prefix: &[u8],
    len: usize,
    what: &'static str,
) -> Result<u64, Malformed> {
    key.split_last_chunk()
        .filter(|_| key.len() == len && key.starts_with(prefix))
        .map(|(_, height)| u64::from_be_bytes(*height))
        .ok_or_else(|| Malformed(format!("unexpected {what} key ({} bytes)", key.len())))
}

pub(crate) fn decode_storage_height(key: &[u8]) -> Result<u64, Malformed> {
    decode_height(key, &[STORAGE], 1 + 20 + 32 + 8, "storage")
}

pub(crate) fn decode_head_height(key: &[u8]) -> Result<u64, Malformed> {
    decode_height(key, &[HEAD, EXECUTED], 2 + 8, "head")
}

/// Decodes a `BLOCK_HASH` row into the number of the block with that hash.
pub(crate) fn decode_block_hash(key: &[u8], value: &[u8]) -> Result<u64, Malformed> {
    if !value.is_empty() {
        return Err(Malformed(format!(
            "block hash row has {} unexpected bytes",
            value.len()
        )));
    }
    decode_height(key, &[BLOCK_HASH], 1 + 32 + 8, "block hash")
}

/// Reads the first index that ends a `TXS` or `RECEIPTS` key.
pub(crate) fn decode_first_index(key: &[u8]) -> Result<u32, Malformed> {
    key.split_last_chunk()
        .filter(|_| key.len() == 1 + 8 + 4)
        .map(|(_, first)| u32::from_be_bytes(*first))
        .ok_or_else(|| Malformed(format!("unexpected chunk key ({} bytes)", key.len())))
}

/// `TX` value of the transaction at `index` in its block.
pub(crate) fn transaction_value(index: u32) -> Bytes {
    UInt(index).encode()
}

/// Decodes a `TX` row. Bytes after the index are the extension.
pub(crate) fn decode_transaction(key: &[u8], value: &[u8]) -> Result<TxLocation, Malformed> {
    let height = decode_height(key, &[TX], 1 + 32 + 8, "transaction")?;
    let UInt(index) = UInt::read(&mut Copying(value))
        .map_err(|err| Malformed(format!("transaction index: {err}")))?;
    Ok(TxLocation { height, index })
}

struct Fields<'a> {
    rest: &'a [u8],
    what: &'static str,
}

impl<'a> Fields<'a> {
    fn all<T>(
        bytes: &'a [u8],
        what: &'static str,
        read: impl FnOnce(&mut Self) -> Result<T, Malformed>,
    ) -> Result<T, Malformed> {
        let mut fields = Self { rest: bytes, what };
        let value = read(&mut fields)?;
        if fields.rest.is_empty() {
            Ok(value)
        } else {
            Err(Malformed(format!(
                "{what} has {} trailing bytes",
                fields.rest.len()
            )))
        }
    }

    fn take<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        if self.rest.len() < N {
            return Err(Malformed(format!(
                "{} is truncated ({} bytes left, {N} needed)",
                self.what,
                self.rest.len()
            )));
        }
        let (head, rest) = self.rest.split_at(N);
        self.rest = rest;
        let mut out = [0u8; N];
        out.copy_from_slice(head);
        Ok(out)
    }

    fn u64(&mut self) -> Result<u64, Malformed> {
        self.take().map(u64::from_be_bytes)
    }

    fn u32(&mut self) -> Result<u32, Malformed> {
        self.take().map(u32::from_be_bytes)
    }

    fn b256(&mut self) -> Result<B256, Malformed> {
        self.take().map(B256::new)
    }
}

pub(crate) fn chain_value(chain: ChainIdentity) -> Bytes {
    (FORMAT_VERSION, chain.chain_id, chain.genesis.0).encode()
}

/// Reads the format version, the only part of `META/chain` that is the same in every format.
pub(crate) fn decode_version(value: &[u8]) -> Result<u8, Malformed> {
    value
        .first()
        .copied()
        .ok_or_else(|| Malformed("chain marker is empty".into()))
}

/// Decodes a `META/chain` value whose version is [`FORMAT_VERSION`].
pub(crate) fn decode_chain(value: &[u8]) -> Result<ChainIdentity, Malformed> {
    let (_, chain_id, genesis) = <(u8, u64, [u8; 32])>::decode_cfg(Copying(value), &((), (), ()))
        .map_err(|err| Malformed(format!("chain marker: {err}")))?;
    Ok(ChainIdentity::new(chain_id, genesis.into()))
}

pub(crate) fn decode_hash(value: &[u8], what: &'static str) -> Result<B256, Malformed> {
    Fields::all(value, what, Fields::b256)
}

pub(crate) fn decode_position(key: &[u8]) -> Result<Position, Malformed> {
    if key.len() < POSITION_BYTES {
        return Err(Malformed(format!(
            "log key is {} bytes, shorter than a position",
            key.len()
        )));
    }
    let tail = &key[key.len() - POSITION_BYTES..];
    let mut fields = Fields {
        rest: tail,
        what: "log position",
    };
    Ok(Position {
        number: fields.u64()?,
        index: fields.u32()?,
    })
}

/// Denormalized context stored alongside each log row so `eth_getLogs` never joins blocks.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LogContext {
    pub(crate) block_hash: B256,
    pub(crate) timestamp: u64,
    pub(crate) tx_hash: B256,
    pub(crate) tx_index: u32,
}

/// `block_hash (32) ‖ timestamp (8) ‖ tx_hash (32) ‖ tx_index (4) ‖ address (20) ‖
/// topic_count (1) ‖ topics (32 each) ‖ data`.
pub(crate) fn log_value(context: &LogContext, log: &PrimitiveLog) -> Result<Bytes, Malformed> {
    let topics = log.topics();
    let count = u8::try_from(topics.len())
        .ok()
        .filter(|count| usize::from(*count) <= MAX_TOPICS)
        .ok_or_else(|| Malformed(format!("a log has {} topics", topics.len())))?;
    let total = 32usize
        .saturating_add(8)
        .saturating_add(32)
        .saturating_add(4)
        .saturating_add(20)
        .saturating_add(1)
        .saturating_add(topics.len().saturating_mul(32))
        .saturating_add(log.data.data.len());
    let mut out = BytesMut::with_capacity(total);
    out.put_slice(context.block_hash.as_slice());
    out.put_slice(&context.timestamp.to_be_bytes());
    out.put_slice(context.tx_hash.as_slice());
    out.put_slice(&context.tx_index.to_be_bytes());
    out.put_slice(log.address.as_slice());
    out.put_u8(count);
    for topic in topics {
        out.put_slice(topic.as_slice());
    }
    out.put_slice(&log.data.data);
    Ok(out.freeze())
}

/// Size metadata for a serialized log row that matched a filter, computed before allocating
/// `topics` or copying `data`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RawLogSize {
    pub(crate) json_bytes: usize,
    pub(crate) decoded_bytes: usize,
}

/// Checks whether a serialized log row matches `filter` without allocating `topics` or copying
/// `data`.
pub(crate) fn match_raw_log(
    filter: &Filter,
    value: &[u8],
) -> Result<Option<RawLogSize>, Malformed> {
    let tail = value
        .get(LOG_ADDRESS_OFFSET..)
        .ok_or_else(|| Malformed(format!("log is truncated ({} bytes)", value.len())))?;
    let mut fields = Fields {
        rest: tail,
        what: "log",
    };
    let address = Address::new(fields.take()?);
    let [count] = fields.take()?;
    if usize::from(count) > MAX_TOPICS {
        return Err(Malformed(format!("a log row claims {count} topics")));
    }
    let mut topics = [B256::ZERO; MAX_TOPICS];
    let mut parsed = 0usize;
    for slot in topics.iter_mut().take(usize::from(count)) {
        *slot = fields.b256()?;
        parsed = parsed.saturating_add(1);
    }
    if !filter.address.is_empty() && !filter.address.matches(&address) {
        return Ok(None);
    }
    for (idx, wanted) in filter.topics.iter().enumerate() {
        if wanted.is_empty() {
            continue;
        }
        let Some(topic) = topics.get(..parsed).and_then(|slice| slice.get(idx)) else {
            return Ok(None);
        };
        if !wanted.matches(topic) {
            return Ok(None);
        }
    }
    let data_bytes = fields.rest.len();
    let json_bytes = log_json_bytes_parts(parsed, data_bytes);
    let decoded_bytes = std::mem::size_of::<Log>()
        .saturating_add(parsed.saturating_mul(32))
        .saturating_add(data_bytes);
    Ok(Some(RawLogSize {
        json_bytes,
        decoded_bytes,
    }))
}

/// Decodes the RPC [`Log`] at `position` (`removed` is always `false`: stored history is
/// finalized).
pub(crate) fn decode_log(position: Position, value: &Bytes) -> Result<Log, Malformed> {
    let mut fields = Fields {
        rest: value,
        what: "log",
    };
    let block_hash = fields.b256()?;
    let timestamp = fields.u64()?;
    let tx_hash = fields.b256()?;
    let tx_index = fields.u32()?;
    let address = Address::new(fields.take()?);
    let [count] = fields.take()?;
    if usize::from(count) > MAX_TOPICS {
        return Err(Malformed(format!("a log row claims {count} topics")));
    }
    let topics = (0..count)
        .map(|_| fields.b256())
        .collect::<Result<Vec<_>, _>>()?;
    let data = alloy_primitives::Bytes::copy_from_slice(fields.rest);
    Ok(Log {
        inner: PrimitiveLog {
            address,
            data: LogData::new_unchecked(topics, data),
        },
        block_hash: Some(block_hash),
        block_number: Some(position.number),
        block_timestamp: Some(timestamp),
        transaction_hash: Some(tx_hash),
        transaction_index: Some(u64::from(tx_index)),
        log_index: Some(u64::from(position.index)),
        removed: false,
    })
}

fn trimmed_be(bytes: &[u8; 32]) -> &[u8] {
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    bytes.get(first..).unwrap_or(&[])
}

/// `ACCOUNT` value of a live account.
///
/// ```text
/// flags       1
/// nonce       varint
/// balance     length (1), then big-endian without leading zeros
/// code hash   32, only with HAS_CODE
/// extension   length (varint), then bytes that readers ignore
/// ```
///
/// The flags are always present, so a live account never encodes as the empty value of a deleted
/// one, even with no nonce, balance, or code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Account {
    nonce: u64,
    balance: U256,
    /// `None` without code.
    code_hash: Option<B256>,
}

impl Account {
    /// A zero `code_hash` means the same as the hash of empty code.
    pub(crate) fn new(nonce: u64, balance: U256, code_hash: B256) -> Self {
        Self {
            nonce,
            balance,
            code_hash: (!code_hash.is_zero() && code_hash != KECCAK256_EMPTY).then_some(code_hash),
        }
    }
}

impl From<Account> for AccountInfo {
    fn from(account: Account) -> Self {
        let code_hash = account.code_hash.unwrap_or(KECCAK256_EMPTY);
        Self::new(account.balance, account.nonce, code_hash, None)
    }
}

impl Write for Account {
    fn write(&self, buf: &mut impl BufMut) {
        let flags = if self.code_hash.is_some() {
            HAS_CODE
        } else {
            0
        };
        flags.write(buf);
        UInt(self.nonce).write(buf);
        let balance = self.balance.to_be_bytes::<32>();
        let balance = trimmed_be(&balance);
        balance.len().write(buf);
        buf.put_slice(balance);
        if let Some(code_hash) = self.code_hash {
            buf.put_slice(code_hash.as_slice());
        }
        0usize.write(buf);
    }
}

impl EncodeSize for Account {
    fn encode_size(&self) -> usize {
        let balance = self.balance.byte_len();
        1 + UInt(self.nonce).encode_size()
            + balance.encode_size()
            + balance
            + self.code_hash.map_or(0, |hash| hash.len())
            + 0usize.encode_size()
    }
}

impl Read for Account {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, (): &Self::Cfg) -> Result<Self, Error> {
        let flags = u8::read(buf)?;
        if flags & !HAS_CODE != 0 {
            return Err(Error::Invalid("exoware_evm::Account", "unknown flags"));
        }
        let nonce = UInt::read(buf)?.into();

        let len = usize::read_cfg(buf, &(..=32).into())?;
        at_least(buf, len)?;
        let mut balance = [0; 32];
        let balance = &mut balance[32 - len..];
        buf.copy_to_slice(balance);
        if balance.first() == Some(&0) {
            return Err(Error::Invalid(
                "exoware_evm::Account",
                "balance has leading zeros",
            ));
        }
        let balance = U256::from_be_slice(balance);

        let code_hash = if flags & HAS_CODE != 0 {
            Some(<[u8; 32]>::read(buf)?.into())
        } else {
            None
        };

        let extension = usize::read_cfg(buf, &(..).into())?;
        at_least(buf, extension)?;
        buf.advance(extension);
        Ok(Self {
            nonce,
            balance,
            code_hash,
        })
    }
}

/// Decodes an `ACCOUNT` value. Only an empty value, a deleted account, is `None`.
pub(crate) fn decode_account(value: &[u8]) -> Result<Option<AccountInfo>, Malformed> {
    if value.is_empty() {
        return Ok(None);
    }
    Account::decode_cfg(Copying(value), &())
        .map(|account| Some(account.into()))
        .map_err(|err| Malformed(format!("account: {err}")))
}

pub(crate) fn storage_value(value: &U256) -> Bytes {
    let raw = value.to_be_bytes::<32>();
    Bytes::copy_from_slice(trimmed_be(&raw))
}

pub(crate) fn decode_storage(value: &[u8]) -> Result<U256, Malformed> {
    U256::try_from_be_slice(value).ok_or_else(|| {
        Malformed(format!(
            "storage value is {} bytes, more than a U256",
            value.len()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::bytes;
    use exoware_sdk::selector::compile_payload_regex;

    const AT: Position = Position {
        number: 7,
        index: 3,
    };

    #[test]
    fn keys_sort_by_block_then_index() {
        let address = Address::repeat_byte(1);
        assert!(
            log(Position {
                number: 1,
                index: 9
            }) < log(Position {
                number: 2,
                index: 0
            })
        );
        assert!(
            log(Position {
                number: 2,
                index: 0
            }) < log(Position {
                number: 2,
                index: 1
            })
        );
        assert!(
            log_address(
                address,
                Position {
                    number: 255,
                    index: 0
                }
            ) < log_address(
                address,
                Position {
                    number: 256,
                    index: 0
                }
            )
        );
        assert!(account(address, 255) < account(address, 256));
        assert!(storage(address, U256::from(1), u64::MAX) < storage(address, U256::from(2), 0));
        assert!(header(255) < header(256));
        assert!(txs(1, 255) < txs(1, 256) && txs(1, u32::MAX) < txs(2, 0));
        assert!(receipts(1, 255) < receipts(1, 256) && receipts(1, u32::MAX) < receipts(2, 0));
        assert!(tx_hashes(255) < tx_hashes(256) && tx_hashes(u64::MAX) < withdrawals(0));
        assert!(exec(255) < exec(256));
        assert!(head(u64::MAX - 1) < head(u64::MAX));
        let hash = B256::repeat_byte(2);
        assert!(block_hash(hash, 255) < block_hash(hash, 256));
        assert!(transaction(hash, 255) < transaction(hash, 256));
        assert!(log_topic(0, B256::repeat_byte(0xff), AT) < log_topic(1, B256::ZERO, AT));
    }

    #[test]
    fn families_do_not_overlap() {
        let hash = B256::repeat_byte(0xff);
        let keys = [
            meta_chain(),
            head(u64::MAX),
            header(u64::MAX),
            block_hash(hash, u64::MAX),
            transaction(hash, u64::MAX),
            txs(u64::MAX, u32::MAX),
            withdrawals(u64::MAX),
            exec(u64::MAX),
            receipts(u64::MAX, u32::MAX),
            account(Address::repeat_byte(0xff), u64::MAX),
            storage(Address::repeat_byte(0xff), U256::MAX, u64::MAX),
            account_clear(Address::repeat_byte(0xff), u64::MAX),
            code(hash),
            log(AT),
            log_address(Address::repeat_byte(0xff), AT),
            log_topic(3, hash, AT),
        ];
        assert!(keys.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(keys.iter().all(|key| key.len() <= 61));
        assert_eq!(
            keys.each_ref().map(|key| key[0]),
            [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0b, 0x0c, 0x0d, 0x0e, 0xf1,
                0xf2, 0xf3
            ]
        );
        assert_eq!(
            decode_account_clear(&account_clear(Address::repeat_byte(1), 99), &[]).unwrap(),
            (99, false)
        );
        assert_eq!(
            decode_account_clear(
                &account_clear(Address::repeat_byte(1), 99),
                &account_clear_value(true)
            )
            .unwrap(),
            (99, true)
        );
        assert_eq!(
            decode_storage_height(&storage(Address::repeat_byte(1), U256::from(2), 77)).unwrap(),
            77
        );
    }

    #[test]
    fn positions_decode_from_every_log_key() {
        for key in [
            log(AT),
            log_address(Address::repeat_byte(2), AT),
            log_topic(2, B256::repeat_byte(3), AT),
        ] {
            assert_eq!(decode_position(&key).unwrap(), AT);
        }
        assert!(decode_position(&[1, 2, 3]).is_err());
    }

    #[test]
    fn logs_round_trip_with_every_topic_count() {
        let context = LogContext {
            block_hash: B256::repeat_byte(1),
            timestamp: 99,
            tx_hash: B256::repeat_byte(2),
            tx_index: 5,
        };
        for count in 0..=4u8 {
            let topics = (0..count).map(B256::with_last_byte).collect();
            let inner =
                PrimitiveLog::new_unchecked(Address::repeat_byte(9), topics, bytes!("c0ffee"));
            let decoded = decode_log(AT, &log_value(&context, &inner).unwrap()).unwrap();
            assert_eq!(decoded.inner, inner);
            assert_eq!(decoded.block_number, Some(7));
            assert_eq!(decoded.log_index, Some(3));
            assert_eq!(decoded.block_hash, Some(context.block_hash));
            assert_eq!(decoded.block_timestamp, Some(99));
            assert_eq!(decoded.transaction_hash, Some(context.tx_hash));
            assert_eq!(decoded.transaction_index, Some(5));
        }
        let five = PrimitiveLog::new_unchecked(Address::ZERO, vec![B256::ZERO; 5], bytes!(""));
        assert!(log_value(&context, &five).is_err());
        assert!(decode_log(AT, &Bytes::from_static(&[0; 10])).is_err());
    }

    #[test]
    fn chain_marker_layout() {
        let chain = ChainIdentity::new(0x0102, B256::repeat_byte(0xab));
        let value = chain_value(chain);
        let mut expected = vec![0, 0, 0, 0, 0, 0, 0, 1, 2];
        expected.extend([0xab; 32]);
        assert_eq!(meta_chain().as_ref(), b"\x00chain");
        assert_eq!(value.as_ref(), expected);
        assert_eq!(decode_version(&value).unwrap(), 0);
        assert_eq!(decode_chain(&value).unwrap(), chain);

        assert!(decode_version(&[]).is_err());
        assert!(decode_chain(&expected[..40]).is_err());
        expected.push(0);
        assert!(decode_chain(&expected).is_err());
    }

    #[test]
    fn head_layout() {
        let key = head(258);
        assert_eq!(key.as_ref(), [1, 1, 0, 0, 0, 0, 0, 0, 1, 2]);
        assert_eq!(decode_head_height(&key).unwrap(), 258);
        // Another kind, another family, and a wrong length.
        assert!(decode_head_height(&[1, 2, 0, 0, 0, 0, 0, 0, 1, 2]).is_err());
        assert!(decode_head_height(&[2, 1, 0, 0, 0, 0, 0, 0, 1, 2]).is_err());
        assert!(decode_head_height(&key[..9]).is_err());
        assert!(decode_head_height(&[]).is_err());

        assert_eq!(
            decode_hash(&[7; 32], "block hash").unwrap(),
            B256::repeat_byte(7)
        );
        assert!(decode_hash(&[7; 31], "block hash").is_err());
        assert!(decode_hash(&[7; 33], "block hash").is_err());
    }

    /// The server drops every row the selector does not match.
    #[test]
    fn subscriptions_select_head_rows_only() {
        let filter = heads();
        let [selector] = &filter.selectors[..] else {
            panic!("one selector");
        };
        let regex = compile_payload_regex(&selector.payload_regex).unwrap();
        let selects = |key: &[u8]| {
            let payload = key.strip_prefix(selector.prefix.as_ref());
            payload.is_some_and(|payload| regex.is_match(payload))
        };
        for number in [0, 10, 0x0a0a_0a0a_0a0a_0a0a, u64::MAX] {
            assert!(selects(&head(number)), "{number}");
        }
        assert!(!selects(&header(1)));
        assert!(!selects(&head(1)[..9]));
        // Another kind of head.
        assert!(!selects(&[1, 2, 0, 0, 0, 0, 0, 0, 0, 1]));
    }

    #[test]
    fn block_layouts() {
        let number = [0, 0, 0, 0, 0, 0, 1, 2];
        let with = |tag: &[u8], end: &[u8]| [tag, &number, end].concat();
        assert_eq!(header(258).as_ref(), with(&[2], &[]));
        assert_eq!(txs(258, 0x0304).as_ref(), with(&[5], &[0, 0, 3, 4]));
        assert_eq!(tx_hashes(258).as_ref(), with(&[6, 1], &[0, 0]));
        assert_eq!(withdrawals(258).as_ref(), with(&[6, 2], &[0, 0]));
        assert_eq!(exec(258).as_ref(), with(&[7], &[]));
        assert_eq!(receipts(258, 0x0304).as_ref(), with(&[8], &[0, 0, 3, 4]));

        assert_eq!(decode_first_index(&txs(258, 0x0304)).unwrap(), 0x0304);
        assert_eq!(decode_first_index(&receipts(258, 9)).unwrap(), 9);
        assert!(decode_first_index(&exec(258)).is_err());
        assert!(decode_first_index(&[]).is_err());
    }

    #[test]
    fn lookup_layouts() {
        let hash = B256::repeat_byte(0xcd);
        let mut expected = vec![3];
        expected.extend([0xcd; 32]);
        expected.extend([0, 0, 0, 0, 0, 0, 1, 2]);
        assert_eq!(block_hash(hash, 258).as_ref(), expected);
        assert_eq!(decode_block_hash(&expected, &[]).unwrap(), 258);
        assert!(decode_block_hash(&expected, &[0]).is_err());
        assert!(decode_block_hash(&expected[..40], &[]).is_err());

        expected[0] = 4;
        assert!(decode_block_hash(&expected, &[]).is_err());
        assert_eq!(transaction(hash, 258).as_ref(), expected);
        let location = |index| TxLocation { height: 258, index };
        // 300 = 0b10_0101100, seven bits per byte from the low end.
        for (index, value) in [
            (0, &[0][..]),
            (300, &[0xac, 0x02]),
            (u32::MAX, &[0xff, 0xff, 0xff, 0xff, 0x0f]),
        ] {
            assert_eq!(transaction_value(index).as_ref(), value);
            assert_eq!(
                decode_transaction(&expected, value).unwrap(),
                location(index)
            );
        }
        // The extension is ignored.
        assert_eq!(
            decode_transaction(&expected, &[5, 0xff, 0xff]).unwrap(),
            location(5)
        );
        // Empty, truncated, and too large for an index.
        assert!(decode_transaction(&expected, &[]).is_err());
        assert!(decode_transaction(&expected, &[0xac]).is_err());
        assert!(decode_transaction(&expected, &[0xff, 0xff, 0xff, 0xff, 0x1f]).is_err());
        assert!(decode_transaction(&expected[..40], &[0]).is_err());
    }

    #[test]
    fn account_layout() {
        // Nonce 300, balance 0x0100, code, empty extension.
        let code_hash = B256::repeat_byte(4);
        let mut contract = vec![1, 0xac, 0x02, 2, 1, 0];
        contract.extend([4; 32]);
        contract.push(0);
        for (account, expected) in [
            (Account::new(300, U256::from(0x0100), code_hash), contract),
            (
                Account::new(1, U256::from(5), KECCAK256_EMPTY),
                vec![0, 1, 1, 5, 0],
            ),
            // Alive with nothing in it, unlike a deleted account.
            (Account::new(0, U256::ZERO, B256::ZERO), vec![0, 0, 0, 0]),
        ] {
            assert_eq!(account.encode().as_ref(), expected);
            assert_eq!(
                decode_account(&expected).unwrap(),
                Some(AccountInfo::from(account))
            );
        }
        assert_eq!(decode_account(&[]).unwrap(), None);

        let largest = Account::new(u64::MAX, U256::MAX, code_hash);
        let info = decode_account(&largest.encode()).unwrap().unwrap();
        assert_eq!(
            (info.nonce, info.balance, info.code_hash),
            (u64::MAX, U256::MAX, code_hash)
        );
        let plain = decode_account(&[0, 0, 0, 0]).unwrap().unwrap();
        assert_eq!(plain.code_hash, KECCAK256_EMPTY);
    }

    #[test]
    fn account_extension_is_ignored() {
        let plain = decode_account(&[0, 1, 1, 5, 0]).unwrap();
        assert_eq!(decode_account(&[0, 1, 1, 5, 2, 0xaa, 0xbb]).unwrap(), plain);
    }

    #[test]
    fn malformed_accounts_are_rejected() {
        let mut contract = Account::new(300, U256::from(0x0100), B256::repeat_byte(4))
            .encode()
            .to_vec();
        for len in 1..contract.len() {
            assert!(decode_account(&contract[..len]).is_err(), "{len} bytes");
        }
        contract.push(0);
        assert!(decode_account(&contract).is_err());

        // Unknown flag, 33-byte balance, leading zero in the balance.
        assert!(decode_account(&[2, 1, 1, 5, 0]).is_err());
        let mut wide = vec![0, 1, 33];
        wide.extend([1; 33]);
        wide.push(0);
        assert!(decode_account(&wide).is_err());
        assert!(decode_account(&[0, 1, 2, 0, 5, 0]).is_err());
        // An extension length that exceeds the value.
        assert!(decode_account(&[0, 1, 1, 5, 0xff, 0xff, 0xff, 0xff, 0x0f]).is_err());
    }

    #[test]
    fn storage_round_trips() {
        assert!(storage_value(&U256::ZERO).is_empty());
        for value in [U256::ZERO, U256::from(1), U256::MAX] {
            assert_eq!(decode_storage(&storage_value(&value)).unwrap(), value);
        }
        assert!(decode_storage(&[1; 33]).is_err());
    }
}
