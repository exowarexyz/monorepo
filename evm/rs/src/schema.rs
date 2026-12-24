//! Deterministic Exoware Store keyspace and row codecs.
//!
//! Every key begins with a single family byte followed by fixed-width big-endian fields,
//! so lexicographic Store scans match the access patterns of every reader:
//!
//! | Family | Key (after the family byte) | Value |
//! | --- | --- | --- |
//! | `META` (`0x00`) | `"chain"` | chain id (8) ‖ genesis fingerprint (32) |
//! | `CANONICAL` (`0x01`) | number (8) | block hash (32). Written on publication; highest key is the published cursor |
//! | `BLOCK` (`0x02`) | number (8) ‖ part (2) | slice of the RLP [`BlockRecord`](crate::types::BlockRecord) |
//! | `BLOCK_HASH` (`0x03`) | block hash (32) | number (8) |
//! | `TX` (`0x04`) | transaction hash (32) | number (8) ‖ index in block (4) |
//! | `LOG` (`0x05`) | number (8) ‖ log index (4) | log with block and transaction context |
//! | `LOG_ADDRESS` (`0x06`) | address (20) ‖ number (8) ‖ log index (4) | empty |
//! | `LOG_TOPIC` (`0x07`) | position (1) ‖ topic (32) ‖ number (8) ‖ log index (4) | empty |
//! | `ACCOUNT` (`0x08`) | address (20) ‖ number (8) | nonce (8) ‖ code hash (32) ‖ balance; empty if deleted |
//! | `STORAGE` (`0x09`) | address (20) ‖ slot (32) ‖ number (8) | value; empty if zero |
//! | `CODE` (`0x0a`) | code hash (32) | bytecode |
//! | `ACCOUNT_CLEAR` (`0x0b`) | address (20) ‖ number (8) | empty (`<= number`) or `0x01` (`< number`, same-block recreation) |
//!
//! Balances and storage values are stored in minimal big-endian (zero is empty). Deleted
//! accounts and cleared storage slots are written as empty tombstones so a reverse range read
//! of one row in `0..=N` always answers the exact state at block `N`.
//!
//! The longest logical key is 61 bytes (`STORAGE`), well under Exoware's 254-byte key limit
//! even with a deployment prefix.

use crate::types::{log_json_bytes_parts, AccountDiff, TxLocation};
use alloy_primitives::{Address, Log as PrimitiveLog, LogData, B256, KECCAK256_EMPTY, U256};
use alloy_rpc_types_eth::{Filter, Log};
use bytes::{BufMut as _, Bytes, BytesMut};
use evm2::evm::AccountInfo;

pub(crate) type Key = exoware_sdk::Key;

const META: u8 = 0x00;
const CANONICAL: u8 = 0x01;
const BLOCK: u8 = 0x02;
const BLOCK_HASH: u8 = 0x03;
const TX: u8 = 0x04;
const LOG: u8 = 0x05;
const LOG_ADDRESS: u8 = 0x06;
const LOG_TOPIC: u8 = 0x07;
const ACCOUNT: u8 = 0x08;
const STORAGE: u8 = 0x09;
const CODE: u8 = 0x0a;
const ACCOUNT_CLEAR: u8 = 0x0b;

/// Bytes of an encoded block per `BLOCK` row. Almost every block fits in part 0; chunking
/// keeps a worst-case block well below the Store's 32 MiB single-value limit.
pub(crate) const BLOCK_PART_BYTES: usize = 8 * 1024 * 1024;

/// Maximum topics an EVM log can carry (`LOG4`).
const MAX_TOPICS: usize = 4;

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

pub(crate) fn canonical(number: u64) -> Key {
    row(&[&[CANONICAL], &number.to_be_bytes()])
}

pub(crate) fn block_part(number: u64, part: u16) -> Key {
    row(&[&[BLOCK], &number.to_be_bytes(), &part.to_be_bytes()])
}

pub(crate) fn block_hash(hash: B256) -> Key {
    row(&[&[BLOCK_HASH], hash.as_slice()])
}

pub(crate) fn transaction(hash: B256) -> Key {
    row(&[&[TX], hash.as_slice()])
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
    let height = decode_height_suffix(key, 1 + 20 + 8, ACCOUNT_CLEAR, "account clear")?;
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

fn decode_height_suffix(
    key: &[u8],
    expected_len: usize,
    family: u8,
    what: &'static str,
) -> Result<u64, Malformed> {
    if key.len() != expected_len || key[0] != family {
        return Err(Malformed(format!(
            "unexpected {what} key length {} (expected {expected_len})",
            key.len()
        )));
    }
    let bytes: [u8; 8] = key[expected_len - 8..]
        .try_into()
        .map_err(|_| Malformed(format!("{what} key is missing height")))?;
    Ok(u64::from_be_bytes(bytes))
}

pub(crate) fn decode_storage_height(key: &[u8]) -> Result<u64, Malformed> {
    decode_height_suffix(key, 1 + 20 + 32 + 8, STORAGE, "storage")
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

fn u256(bytes: &[u8], what: &str) -> Result<U256, Malformed> {
    U256::try_from_be_slice(bytes)
        .ok_or_else(|| Malformed(format!("{what} is {} bytes, more than a U256", bytes.len())))
}

pub(crate) fn chain_value(chain_id: u64, fingerprint: B256) -> Bytes {
    row(&[&chain_id.to_be_bytes(), fingerprint.as_slice()])
}

pub(crate) fn decode_chain(value: &[u8]) -> Result<(u64, B256), Malformed> {
    Fields::all(value, "chain marker", |fields| {
        Ok((fields.u64()?, fields.b256()?))
    })
}

pub(crate) fn decode_canonical_key(key: &[u8]) -> Result<u64, Malformed> {
    let (family, number) = Fields::all(key, "canonical key", |fields| {
        Ok((fields.take::<1>()?, fields.u64()?))
    })?;
    if family != [CANONICAL] {
        return Err(Malformed("canonical key has the wrong family".into()));
    }
    Ok(number)
}

pub(crate) fn decode_hash(value: &[u8], what: &'static str) -> Result<B256, Malformed> {
    Fields::all(value, what, Fields::b256)
}

pub(crate) fn number_value(number: u64) -> Bytes {
    Bytes::copy_from_slice(&number.to_be_bytes())
}

pub(crate) fn decode_number(value: &[u8]) -> Result<u64, Malformed> {
    Fields::all(value, "block number", Fields::u64)
}

pub(crate) fn location_value(number: u64, index: u32) -> Bytes {
    row(&[&number.to_be_bytes(), &index.to_be_bytes()])
}

pub(crate) fn decode_location(value: &[u8]) -> Result<TxLocation, Malformed> {
    Fields::all(value, "transaction location", |fields| {
        Ok(TxLocation {
            height: fields.u64()?,
            index: fields.u32()?,
        })
    })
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

pub(crate) fn account_value(account: &AccountDiff) -> Bytes {
    if !account.exists {
        return Bytes::new();
    }
    account_fields(account.nonce, account.code_hash, &account.balance)
}

pub(crate) fn account_fields(nonce: u64, code_hash: B256, balance: &U256) -> Bytes {
    let raw_balance = balance.to_be_bytes::<32>();
    let trimmed = trimmed_be(&raw_balance);
    row(&[&nonce.to_be_bytes(), code_hash.as_slice(), trimmed])
}

/// Decodes an account row. Returns `None` only for an empty deletion tombstone; non-empty rows
/// (including live zero-nonce/zero-balance/empty-code accounts with storage) decode as `Some`.
pub(crate) fn decode_account(value: &[u8]) -> Result<Option<AccountInfo>, Malformed> {
    if value.is_empty() {
        return Ok(None);
    }
    let mut fields = Fields {
        rest: value,
        what: "account",
    };
    let nonce = fields.u64()?;
    let code_hash = fields.b256()?;
    let balance = u256(fields.rest, "balance")?;
    let code_hash = if code_hash.is_zero() {
        KECCAK256_EMPTY
    } else {
        code_hash
    };
    Ok(Some(AccountInfo::new(balance, nonce, code_hash, None)))
}

pub(crate) fn storage_value(value: &U256) -> Bytes {
    let raw = value.to_be_bytes::<32>();
    Bytes::copy_from_slice(trimmed_be(&raw))
}

pub(crate) fn decode_storage(value: &[u8]) -> Result<U256, Malformed> {
    u256(value, "storage value")
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::bytes;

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
        assert!(block_part(1, u16::MAX) < block_part(2, 0));
        assert!(canonical(u64::MAX - 1) < canonical(u64::MAX));
        assert!(log_topic(0, B256::repeat_byte(0xff), AT) < log_topic(1, B256::ZERO, AT));
    }

    #[test]
    fn families_do_not_overlap() {
        let hash = B256::repeat_byte(0xff);
        let keys = [
            meta_chain(),
            canonical(u64::MAX),
            block_part(u64::MAX, u16::MAX),
            block_hash(hash),
            transaction(hash),
            log(AT),
            log_address(Address::repeat_byte(0xff), AT),
            log_topic(3, hash, AT),
            account(Address::repeat_byte(0xff), u64::MAX),
            storage(Address::repeat_byte(0xff), U256::MAX, u64::MAX),
            code(hash),
            account_clear(Address::repeat_byte(0xff), u64::MAX),
        ];
        assert!(keys.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(keys.iter().all(|key| key.len() <= 61));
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
        assert_eq!(decode_canonical_key(&canonical(42)).unwrap(), 42);
        assert!(decode_canonical_key(&block_part(42, 0)).is_err());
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
    fn accounts_and_storage_round_trip() {
        let code_hash = B256::repeat_byte(4);
        let live = AccountDiff {
            address: Address::ZERO,
            exists: true,
            balance: U256::from(0x0100),
            nonce: 2,
            code_hash,
        };
        let value = account_value(&live);
        assert_eq!(value.len(), 42);
        let decoded = decode_account(&value).unwrap().unwrap();
        assert_eq!(
            (decoded.balance, decoded.nonce, decoded.code_hash),
            (U256::from(0x0100), 2, code_hash)
        );
        let gone = AccountDiff {
            exists: false,
            ..live
        };
        assert!(account_value(&gone).is_empty());
        assert!(decode_account(&[]).unwrap().is_none());
        let empty_live = decode_account(&account_fields(0, KECCAK256_EMPTY, &U256::ZERO))
            .unwrap()
            .unwrap();
        assert_eq!(
            (empty_live.balance, empty_live.nonce, empty_live.code_hash),
            (U256::ZERO, 0, KECCAK256_EMPTY)
        );

        assert!(storage_value(&U256::ZERO).is_empty());
        for value in [U256::ZERO, U256::from(1), U256::MAX] {
            assert_eq!(decode_storage(&storage_value(&value)).unwrap(), value);
        }
        assert!(decode_storage(&[1; 33]).is_err());
    }
}
