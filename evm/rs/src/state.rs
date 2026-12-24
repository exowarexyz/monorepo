//! Historical EVM state at a published block, implementing `evm2`'s [`AsyncDatabase`].
//!
//! Every account and storage slot has one row per block that changed it, keyed `(key, block)`.
//! Reading state at block `N` performs a reverse range scan of limit 1 over `(key, 0)..=(key, N)`.
//! Empty values act as tombstones: an empty account row means the account did not exist at `N`,
//! and an empty storage row means the slot was zero.

use crate::{
    reader::{ChainMatch, ReadError, Reader},
    schema,
};
use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use evm2::{
    bytecode::Bytecode,
    evm::{r#async::AsyncDatabase, AccountInfo},
    interpreter::Word,
};
use exoware_sdk::{RangeManyRange, RangeMode};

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

    /// Returns the newest row in `first..=last`, bound to `META/chain` in the same `RangeMany`
    /// snapshot.
    async fn latest(
        &self,
        first: &schema::Key,
        last: &schema::Key,
    ) -> Result<Option<bytes::Bytes>, ReadError> {
        let Some(mut batches) = self
            .reader
            .range_many_checked(&[RangeManyRange {
                start: first.clone(),
                end: last.clone(),
                limit: 1,
                mode: RangeMode::Reverse,
            }])
            .await?
        else {
            return Err(ReadError::NotAvailable {
                block: self.block,
                published: None,
            });
        };
        Ok(batches
            .pop()
            .unwrap_or_default()
            .into_iter()
            .next()
            .map(|(_, value)| value))
    }

    /// Account state at `self.block`, or `None` if absent/deleted.
    pub async fn account(&self, address: Address) -> Result<Option<AccountInfo>, ReadError> {
        let row = self
            .latest(
                &schema::account(address, 0),
                &schema::account(address, self.block),
            )
            .await?;
        Ok(row
            .map(|value| schema::decode_account(&value))
            .transpose()?
            .flatten())
    }

    /// Storage value of `slot` at `self.block` (`0` if untouched, cleared, or account deleted).
    pub async fn storage(&self, address: Address, slot: U256) -> Result<U256, ReadError> {
        let Some(rows) = self
            .reader
            .range_many_checked(&[
                RangeManyRange {
                    start: schema::account(address, 0),
                    end: schema::account(address, self.block),
                    limit: 1,
                    mode: RangeMode::Reverse,
                },
                RangeManyRange {
                    start: schema::account_clear(address, 0),
                    end: schema::account_clear(address, self.block),
                    limit: 1,
                    mode: RangeMode::Reverse,
                },
                RangeManyRange {
                    start: schema::storage(address, slot, 0),
                    end: schema::storage(address, slot, self.block),
                    limit: 1,
                    mode: RangeMode::Reverse,
                },
            ])
            .await?
        else {
            return Err(ReadError::NotAvailable {
                block: self.block,
                published: None,
            });
        };
        let mut iter = rows.into_iter();
        let account_row = iter.next().and_then(|r| r.into_iter().next());
        let exists = account_row
            .map(|(_, value)| schema::decode_account(&value))
            .transpose()?
            .flatten()
            .is_some();
        if !exists {
            return Ok(U256::ZERO);
        }
        let clear_mark = iter
            .next()
            .and_then(|r| r.into_iter().next())
            .map(|(key, value)| schema::decode_account_clear(&key, &value))
            .transpose()?;
        let Some((slot_key, value)) = iter.next().and_then(|r| r.into_iter().next()) else {
            return Ok(U256::ZERO);
        };
        if let Some((cleared, strict_before)) = clear_mark {
            let slot_height = schema::decode_storage_height(&slot_key)?;
            let hidden = if strict_before {
                slot_height < cleared
            } else {
                slot_height <= cleared
            };
            if hidden {
                return Ok(U256::ZERO);
            }
        }
        Ok(schema::decode_storage(&value)?)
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
        let mut ranges = Vec::with_capacity(slots.len().saturating_add(2));
        ranges.push(RangeManyRange {
            start: schema::account(address, 0),
            end: schema::account(address, self.block),
            limit: 1,
            mode: RangeMode::Reverse,
        });
        ranges.push(RangeManyRange {
            start: schema::account_clear(address, 0),
            end: schema::account_clear(address, self.block),
            limit: 1,
            mode: RangeMode::Reverse,
        });
        for &slot in slots {
            ranges.push(RangeManyRange {
                start: schema::storage(address, slot, 0),
                end: schema::storage(address, slot, self.block),
                limit: 1,
                mode: RangeMode::Reverse,
            });
        }
        let Some(mut rows) = self.reader.range_many_checked(&ranges).await? else {
            return Err(ReadError::NotAvailable {
                block: self.block,
                published: None,
            });
        };
        if rows.len() != ranges.len() {
            return Err(schema::Malformed(format!(
                "range_many returned {} ranges for {} requested",
                rows.len(),
                ranges.len()
            ))
            .into());
        }
        let mut iter = rows.drain(..2);
        let account_rows = iter.next().unwrap_or_default();
        let exists = account_rows
            .into_iter()
            .next()
            .map(|(_, value)| schema::decode_account(&value))
            .transpose()?
            .flatten()
            .is_some();
        if !exists {
            return Ok(vec![U256::ZERO; slots.len()]);
        }
        let clear_mark = iter
            .next()
            .and_then(|r| r.into_iter().next())
            .map(|(key, value)| schema::decode_account_clear(&key, &value))
            .transpose()?;
        drop(iter);
        rows.into_iter()
            .map(|range| {
                let Some((slot_key, value)) = range.into_iter().next() else {
                    return Ok(U256::ZERO);
                };
                if let Some((cleared, strict_before)) = clear_mark {
                    let slot_height = schema::decode_storage_height(&slot_key)?;
                    let hidden = if strict_before {
                        slot_height < cleared
                    } else {
                        slot_height <= cleared
                    };
                    if hidden {
                        return Ok(U256::ZERO);
                    }
                }
                Ok(schema::decode_storage(&value)?)
            })
            .collect()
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
            return Err(ReadError::NotAvailable {
                block: self.block,
                published: None,
            });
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
