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

use crate::{
    reader::{last_row_range, ChainMatch, ReadError, Reader},
    schema,
};
use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use evm2::{
    bytecode::Bytecode,
    evm::{r#async::AsyncDatabase, AccountInfo},
    interpreter::Word,
};

/// An `evm2` [`AsyncDatabase`] pinned to the post-state of published block `block`.
///
/// Obtain one from [`Reader::at`] or [`Reader::at_latest`]. Because every query scans only
/// `0..=self.block`, subsequent blocks published while a call is running never bleed into reads
/// made through this handle.
#[derive(Clone, Debug)]
pub struct HistoricalDatabase {
    reader: Reader,
    block: u64,
}

impl HistoricalDatabase {
    pub(crate) const fn new(reader: Reader, block: u64) -> Self {
        Self { reader, block }
    }

    /// Block height whose post-state this database observes.
    pub const fn block(&self) -> u64 {
        self.block
    }

    /// Account state at `self.block`, or `None` if absent/deleted.
    pub async fn account(&self, address: Address) -> Result<Option<AccountInfo>, ReadError> {
        let range = last_row_range(
            schema::account(address, 0),
            schema::account(address, self.block),
        );
        let Some(rows) = self.reader.range_many_checked(&[range]).await? else {
            return Err(self.unavailable());
        };
        match rows.iter().flatten().next() {
            Some((_, value)) => Ok(schema::decode_account(value)?),
            None => Ok(None),
        }
    }

    /// Storage value of `slot` at `self.block` (`0` if untouched, cleared, or account deleted).
    pub async fn storage(&self, address: Address, slot: U256) -> Result<U256, ReadError> {
        let values = self.storage_many(address, &[slot]).await?;
        Ok(values[0])
    }

    /// Batched storage read for `slots` of `address` at `self.block`, in request order.
    pub async fn storage_many(
        &self,
        address: Address,
        slots: &[U256],
    ) -> Result<Vec<U256>, ReadError> {
        if slots.is_empty() {
            return Ok(Vec::new());
        }
        let mut ranges = Vec::with_capacity(slots.len().saturating_add(1));
        ranges.push(last_row_range(
            schema::account_clear(address, 0),
            schema::account_clear(address, self.block),
        ));
        ranges.extend(slots.iter().map(|&slot| {
            last_row_range(
                schema::storage(address, slot, 0),
                schema::storage(address, slot, self.block),
            )
        }));
        let Some(rows) = self.reader.range_many_checked(&ranges).await? else {
            return Err(self.unavailable());
        };

        let mut rows = rows.into_iter().map(|range| range.into_iter().next());
        let clear = rows
            .next()
            .flatten()
            .map(|(key, value)| schema::decode_account_clear(&key, &value))
            .transpose()?;
        rows.map(|row| {
            let Some((key, value)) = row else {
                return Ok(U256::ZERO);
            };
            if let Some((cleared, strict_before)) = clear {
                let written = schema::decode_storage_height(&key)?;
                if written < cleared || (written == cleared && !strict_before) {
                    return Ok(U256::ZERO);
                }
            }
            Ok(schema::decode_storage(&value)?)
        })
        .collect()
    }

    const fn unavailable(&self) -> ReadError {
        ReadError::NotAvailable {
            block: self.block,
            published: None,
        }
    }

    /// Contract bytecode by hash. Empty code hash and zero hash return empty bytes.
    pub async fn code_by_hash(&self, code_hash: B256) -> Result<Bytes, ReadError> {
        if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
            return Ok(Bytes::new());
        }
        if let Some(cached) = self.reader.cached_code(&code_hash) {
            return Ok(cached);
        }
        let chain_key = schema::meta_chain();
        let code_key = schema::code(code_hash);
        let mut rows = self
            .reader
            .store()
            .get_many(&[chain_key.clone(), code_key.clone()])
            .await?;
        if self
            .reader
            .verify_chain_marker(rows.remove(&chain_key).as_deref())?
            == ChainMatch::Uninitialized
        {
            return Err(self.unavailable());
        }
        let code = rows
            .remove(&code_key)
            .map(Bytes::from)
            .ok_or(ReadError::MissingCode(code_hash))?;
        let actual = keccak256(&code);
        if actual != code_hash {
            return Err(schema::Malformed(format!(
                "code hash mismatch in store: key {code_hash}, actual {actual}"
            ))
            .into());
        }
        self.reader.cache_code(code_hash, code.clone());
        Ok(code)
    }

    /// Account bytecode at `self.block` (empty for EOAs or absent accounts).
    pub async fn code(&self, address: Address) -> Result<Bytes, ReadError> {
        match self.account(address).await? {
            Some(account) => self.code_by_hash(account.code_hash).await,
            None => Ok(Bytes::new()),
        }
    }

    /// Block hash of `number`, or `B256::ZERO` for heights above `self.block` or missing.
    pub async fn block_hash(&self, number: u64) -> Result<B256, ReadError> {
        if number > self.block {
            return Ok(B256::ZERO);
        }
        Ok(self.reader.block_hash(number).await?.unwrap_or(B256::ZERO))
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
