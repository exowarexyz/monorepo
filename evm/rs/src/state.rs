//! Historical EVM state at a published block, implementing `evm2`'s [`AsyncDatabase`].
//!
//! Every account and storage slot has one row per block that changed it, keyed `(key, block)`.
//! Reading state at block `N` performs a reverse range scan of limit 1 over `(key, 0)..=(key, N)`.
//! Empty values act as tombstones: an empty account row means the account did not exist at `N`,
//! and an empty storage row means the slot was zero.
//!
//! A slot read uses the newest `ACCOUNT_CLEAR` row and the newest `STORAGE` row at or below `N`. It
//! does not need the account row, because every deletion also writes a clear:
//!
//! ```text
//! block           1      2        3                4             5
//! change          s=7    delete   recreate, t=8    clear, s=9    -
//! clear row              <= 2                      < 4
//! read s, t       7,0    0,0      0,8              9,0           9,0
//! ```
//!
//! # Values in memory
//!
//! Published state never changes, so a value in memory answers every later read at its block:
//!
//! ```text
//! read at                kept in                  shared by
//! the held head          the map of that head     every request at that head
//! an older block, or     a map of its own         the clones of one database
//! without a held head
//! ```
//!
//! A map takes up to 100,000 values. When it is full, any other value is read each time.
//!
//! The next head starts with an empty map, so no value outlives the block it was read at. Only what
//! the Store returned goes in. The overrides and writes of a call stay in the overlay of its EVM,
//! which is above this database, and so do the placeholders that a call may run with.

use crate::{
    blocks::Rows,
    reader::{last_row_range, ChainMatch, ReadError, Snapshot},
    schema::{self, Malformed},
};
use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use evm2::{
    bytecode::Bytecode,
    evm::{r#async::AsyncDatabase, AccountInfo},
    interpreter::Word,
};
use exoware_sdk::RangeManyRange;
use foldhash::HashMap;
use parking_lot::Mutex;
use std::sync::Arc;

/// Most accounts and slots in one map. They take up to about 20 MiB.
const MAX_MAP_VALUES: usize = 100_000;

/// An account, or one slot of a contract. Accounts come first in order, then slots by contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum StateKey {
    Account(Address),
    Slot(Address, U256),
}

/// Accounts and slots as they are at one block.
#[derive(Debug, Default)]
pub(crate) struct Values {
    /// `None` for an account that does not exist.
    accounts: HashMap<Address, Option<AccountInfo>>,
    slots: HashMap<(Address, U256), U256>,
}

impl Values {
    /// The account at `address`, or `None` if it is not here.
    pub(crate) fn account(&self, address: Address) -> Option<Option<AccountInfo>> {
        self.accounts.get(&address).cloned()
    }

    pub(crate) fn slot(&self, address: Address, slot: U256) -> Option<U256> {
        self.slots.get(&(address, slot)).copied()
    }

    fn len(&self) -> usize {
        self.accounts.len() + self.slots.len()
    }

    pub(crate) fn extend(&mut self, more: Self) {
        self.accounts.extend(more.accounts);
        self.slots.extend(more.slots);
    }
}

/// What the Store returned at one block, up to a number of values. A full map keeps what it has.
#[derive(Debug)]
pub(crate) struct StateMap {
    values: Mutex<Values>,
    most: usize,
}

impl Default for StateMap {
    fn default() -> Self {
        Self::new(MAX_MAP_VALUES)
    }
}

impl StateMap {
    pub(crate) fn new(most: usize) -> Self {
        Self {
            values: Mutex::default(),
            most,
        }
    }

    fn account(&self, address: Address) -> Option<Option<AccountInfo>> {
        self.values.lock().account(address)
    }

    fn slot(&self, address: Address, slot: U256) -> Option<U256> {
        self.values.lock().slot(address, slot)
    }

    fn holds(&self, key: &StateKey) -> bool {
        let values = self.values.lock();
        match key {
            StateKey::Account(address) => values.accounts.contains_key(address),
            StateKey::Slot(address, slot) => values.slots.contains_key(&(*address, *slot)),
        }
    }

    fn add(&self, new: &Values) {
        let mut values = self.values.lock();
        for (address, account) in &new.accounts {
            if values.len() >= self.most {
                return;
            }
            values.accounts.insert(*address, account.clone());
        }
        for (key, value) in &new.slots {
            if values.len() >= self.most {
                return;
            }
            values.slots.insert(*key, *value);
        }
    }
}

/// Whether an account with `code_hash` has no code.
fn is_empty_code(code_hash: B256) -> bool {
    code_hash == KECCAK256_EMPTY || code_hash.is_zero()
}

/// Whether the slot at `index` of `keys` is the first of its contract in a row. The newest clear of
/// the contract is read before it, once for all of them.
fn starts_contract(keys: &[StateKey], index: usize) -> bool {
    let contract = |key: &StateKey| match key {
        StateKey::Slot(address, _) => Some(*address),
        StateKey::Account(_) => None,
    };
    let before = index
        .checked_sub(1)
        .and_then(|index| contract(&keys[index]));
    contract(&keys[index]) != before
}

/// Decodes the newest `STORAGE` row of a slot, given the newest `ACCOUNT_CLEAR` row of its contract.
fn decode_slot(clear: &Rows, slot: &Rows) -> Result<U256, Malformed> {
    let clear = clear.first();
    let clear = clear.map(|(key, value)| schema::decode_account_clear(key, value));
    let clear = clear.transpose()?;
    let Some((key, value)) = slot.first() else {
        return Ok(U256::ZERO);
    };
    if let Some((cleared, strict_before)) = clear {
        let written = schema::decode_storage_height(key)?;
        if written < cleared || (written == cleared && !strict_before) {
            return Ok(U256::ZERO);
        }
    }
    schema::decode_storage(value)
}

/// An `evm2` [`AsyncDatabase`] pinned to the post-state of published block `block`.
///
/// Obtain one from [`Reader::at`](crate::Reader::at) or
/// [`Reader::at_latest`](crate::Reader::at_latest). Because every query for an account, a slot, or a
/// block hash scans only `0..=self.block`, subsequent blocks published while a call is running never
/// bleed into reads made through this handle. Only [`Self::code_by_hash`] is not bound to the block.
/// Every read goes to a Store replica that has the block, unless the value was read at the block
/// before and is still in memory.
#[derive(Clone, Debug)]
pub struct HistoricalDatabase {
    snapshot: Snapshot,
    block: u64,
    map: Arc<StateMap>,
}

impl HistoricalDatabase {
    /// `block` must be published at `snapshot`, or be the one before the first available block.
    pub(crate) fn new(snapshot: Snapshot, block: u64) -> Self {
        let head = snapshot.head();
        let map = if block == head.number {
            Arc::clone(&head.state)
        } else {
            Arc::default()
        };
        Self {
            snapshot,
            block,
            map,
        }
    }

    pub(crate) const fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// Block height whose post-state this database observes.
    pub const fn block(&self) -> u64 {
        self.block
    }

    /// Whether `key` is in memory.
    pub(crate) fn holds(&self, key: &StateKey) -> bool {
        self.map.holds(key)
    }

    /// Counts accounts and slots that a request used, by whether they were in memory. Only the head
    /// has a map that requests share, so only there it counts.
    pub(crate) fn count_lookups(&self, held: u64, read: u64) {
        if self.block == self.snapshot.head().number {
            self.snapshot.reader().state_lookups().add(held, read);
        }
    }

    /// The account at `address` from memory, or `None` if it has to be read.
    pub(crate) fn held_account(&self, address: Address) -> Option<Option<AccountInfo>> {
        self.map.account(address)
    }

    /// A slot from memory, or `None` if it has to be read.
    pub(crate) fn held_slot(&self, address: Address, slot: U256) -> Option<U256> {
        self.map.slot(address, slot)
    }

    /// A block hash that needs no request, or `None` if it has to be read. Fails if the block is before
    /// the first available one.
    pub(crate) fn held_block_hash(&self, number: u64) -> Result<Option<B256>, ReadError> {
        if number > self.block {
            return Ok(Some(B256::ZERO));
        }
        self.snapshot.require(number)?;
        Ok(self.snapshot.held_hash(number))
    }

    /// The ranges to read for `keys`, for [`Self::keep`].
    pub(crate) fn ranges(&self, keys: &[StateKey]) -> Vec<RangeManyRange> {
        let mut ranges = Vec::with_capacity(keys.len().saturating_add(1));
        for (index, key) in keys.iter().enumerate() {
            match *key {
                StateKey::Account(address) => ranges.push(last_row_range(
                    schema::account(address, 0),
                    schema::account(address, self.block),
                )),
                StateKey::Slot(address, slot) => {
                    if starts_contract(keys, index) {
                        ranges.push(last_row_range(
                            schema::account_clear(address, 0),
                            schema::account_clear(address, self.block),
                        ));
                    }
                    ranges.push(last_row_range(
                        schema::storage(address, slot, 0),
                        schema::storage(address, slot, self.block),
                    ));
                }
            }
        }
        ranges
    }

    /// Decodes the rows of [`Self::ranges`] for the same `keys`, and keeps the values in memory.
    /// Also returns the first error. The key of a malformed row is left out.
    pub(crate) fn keep(
        &self,
        keys: &[StateKey],
        rows: Vec<Rows>,
    ) -> (Values, Result<(), Malformed>) {
        let mut rows = rows.into_iter();
        let mut next = || rows.next().unwrap_or_default();
        let mut values = Values::default();
        let mut clear = Rows::new();
        let mut result = Ok(());
        for (index, key) in keys.iter().enumerate() {
            let decoded = match *key {
                StateKey::Account(address) => {
                    let row = next().into_iter().next();
                    let account = row.map(|(_, value)| schema::decode_account(&value));
                    account.transpose().map(|account| {
                        values.accounts.insert(address, account.flatten());
                    })
                }
                StateKey::Slot(address, slot) => {
                    if starts_contract(keys, index) {
                        clear = next();
                    }
                    decode_slot(&clear, &next()).map(|value| {
                        values.slots.insert((address, slot), value);
                    })
                }
            };
            result = result.and(decoded);
        }
        self.map.add(&values);
        (values, result)
    }

    /// Reads `keys` from the Store in one request, and keeps the values in memory.
    async fn load(&self, keys: &[StateKey]) -> Result<Values, ReadError> {
        let rows = self.snapshot.ranges(&self.ranges(keys)).await?;
        let (values, result) = self.keep(keys, rows);
        result?;
        Ok(values)
    }

    /// Account state at `self.block`, or `None` if absent/deleted.
    pub async fn account(&self, address: Address) -> Result<Option<AccountInfo>, ReadError> {
        if let Some(account) = self.held_account(address) {
            self.count_lookups(1, 0);
            return Ok(account);
        }
        self.count_lookups(0, 1);
        let values = self.load(&[StateKey::Account(address)]).await?;
        Ok(values.account(address).flatten())
    }

    /// Storage value of `slot` at `self.block` (`0` if untouched, cleared, or account deleted).
    pub async fn storage(&self, address: Address, slot: U256) -> Result<U256, ReadError> {
        let values = self.storage_many(address, &[slot]).await?;
        Ok(values[0])
    }

    /// Storage values of `slots` of `address` at `self.block`, in request order. Those that are not
    /// in memory are read in one request.
    pub async fn storage_many(
        &self,
        address: Address,
        slots: &[U256],
    ) -> Result<Vec<U256>, ReadError> {
        let held: Vec<_> = slots
            .iter()
            .map(|slot| self.held_slot(address, *slot))
            .collect();
        let missing: Vec<_> = slots
            .iter()
            .zip(&held)
            .filter(|(_, held)| held.is_none())
            .map(|(slot, _)| StateKey::Slot(address, *slot))
            .collect();
        let read = missing.len();
        self.count_lookups((slots.len() - read) as u64, read as u64);
        let read = if missing.is_empty() {
            Values::default()
        } else {
            self.load(&missing).await?
        };
        let values = slots.iter().zip(held).map(|(slot, held)| {
            held.or_else(|| read.slot(address, *slot))
                .unwrap_or_default()
        });
        Ok(values.collect())
    }

    /// Contract bytecode by hash. Empty code hash and zero hash return empty bytes.
    ///
    /// This looks code up by its content, not by block. It also finds code that no account has at
    /// `self.block`, even that of a block that is not published. [`Self::code`] is bound to the block.
    pub async fn code_by_hash(&self, code_hash: B256) -> Result<Bytes, ReadError> {
        let held = self.held_code(code_hash);
        if !is_empty_code(code_hash) {
            self.snapshot.reader().code_lookups().count(held.is_some());
        }
        if let Some(held) = held {
            return Ok(held);
        }
        let mut found = self.load_codes(&[code_hash]).await?;
        found
            .pop()
            .map_or(Err(ReadError::MissingCode(code_hash)), |(_, code)| code)
    }

    /// Bytecode that needs no request, or `None` if it has to be read.
    pub(crate) fn held_code(&self, code_hash: B256) -> Option<Bytes> {
        if is_empty_code(code_hash) {
            return Some(Bytes::new());
        }
        self.snapshot.reader().cached_code(&code_hash)
    }

    /// Reads bytecode from the Store in one request, and caches it. Code that is missing or wrong has
    /// an error of its own.
    pub(crate) async fn load_codes(
        &self,
        hashes: &[B256],
    ) -> Result<Vec<(B256, Result<Bytes, ReadError>)>, ReadError> {
        let reader = self.snapshot.reader();
        let chain_key = schema::meta_chain();
        let mut keys = vec![chain_key.clone()];
        keys.extend(hashes.iter().map(|hash| schema::code(*hash)));
        let mut rows = reader.store().get_many(&keys).await?;
        let marker = rows.remove(&chain_key);
        if reader.verify_chain_marker(marker.as_deref())? == ChainMatch::Uninitialized {
            return Err(self.snapshot.unmarked());
        }
        let codes = hashes.iter().zip(&keys[1..]).map(|(&hash, key)| {
            let check = |row: bytes::Bytes| {
                let actual = keccak256(&row);
                if actual != hash {
                    return Err(Malformed(format!(
                        "code hash mismatch in store: key {hash}, actual {actual}"
                    ))
                    .into());
                }
                // The row is part of a whole frame of the reply, which would stay in memory with it.
                let code = Bytes::copy_from_slice(&row);
                reader.cache_code(hash, code.clone());
                Ok(code)
            };
            let row = rows.get(key).cloned();
            (
                hash,
                row.ok_or(ReadError::MissingCode(hash)).and_then(check),
            )
        });
        Ok(codes.collect())
    }

    /// Account bytecode at `self.block` (empty for EOAs or absent accounts).
    pub async fn code(&self, address: Address) -> Result<Bytes, ReadError> {
        match self.account(address).await? {
            Some(account) => self.code_by_hash(account.code_hash).await,
            None => Ok(Bytes::new()),
        }
    }

    /// Block hash of `number`, or `B256::ZERO` for heights above `self.block`. Fails with
    /// [`ReadError::BeforeFirst`] for a block below the first available one, whose hash is not zero but
    /// unknown.
    pub async fn block_hash(&self, number: u64) -> Result<B256, ReadError> {
        if let Some(held) = self.held_block_hash(number)? {
            return Ok(held);
        }
        let hash = self.snapshot.block_hash(number).await?;
        Ok(hash.unwrap_or(B256::ZERO))
    }
}

impl AsyncDatabase for HistoricalDatabase {
    type Error = ReadError;

    async fn get_account(&mut self, address: Address) -> Result<Option<AccountInfo>, ReadError> {
        self.account(address).await
    }

    async fn get_code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, ReadError> {
        Ok(Bytecode::from_stored(self.code_by_hash(code_hash).await?))
    }

    async fn get_storage(&mut self, address: Address, key: Word) -> Result<Word, ReadError> {
        self.storage(address, key).await
    }

    async fn get_block_hash(&mut self, number: Word) -> Result<B256, ReadError> {
        self.block_hash(number.saturating_to()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(accounts: u8, slots: u8) -> Values {
        let address = Address::repeat_byte;
        Values {
            accounts: (0..accounts).map(|n| (address(n), None)).collect(),
            slots: (0..slots)
                .map(|n| ((address(n), U256::ZERO), U256::from(n)))
                .collect(),
        }
    }

    #[test]
    fn a_full_map_keeps_what_it_has() {
        let map = StateMap::new(3);
        map.add(&values(2, 0));
        map.add(&values(2, 9));
        assert_eq!(map.values.lock().len(), 3);
        assert!(map.holds(&StateKey::Account(Address::repeat_byte(1))));

        let held: Vec<_> = (0..9)
            .filter_map(|n| {
                map.slot(Address::repeat_byte(n), U256::ZERO)
                    .map(|v| (n, v))
            })
            .collect();
        let [(n, value)] = held[..] else {
            panic!("one slot fits: {held:?}");
        };
        assert_eq!(value, U256::from(n));
        map.add(&values(9, 9));
        assert_eq!(map.values.lock().len(), 3);
        assert_eq!(map.slot(Address::repeat_byte(n), U256::ZERO), Some(value));
    }

    /// The clear of a contract decides every slot of it, also one that was never written.
    #[test]
    fn a_malformed_clear_fails_every_slot() {
        let address = Address::repeat_byte(1);
        let row = |key, value: &'static [u8]| vec![(key, bytes::Bytes::from_static(value))];
        let written = row(schema::storage(address, U256::ZERO, 1), &[7]);
        assert_eq!(decode_slot(&Rows::new(), &written).unwrap(), U256::from(7));
        assert_eq!(decode_slot(&Rows::new(), &Rows::new()).unwrap(), U256::ZERO);

        let clear = row(schema::account_clear(address, 1), &[2]);
        assert!(decode_slot(&clear, &written).is_err());
        assert!(decode_slot(&clear, &Rows::new()).is_err());
    }
}
