//! Converting stored blocks, transactions, and receipts into `alloy_rpc_types_eth` JSON-RPC
//! objects.

use crate::{
    blocks::{Body, MinedReceipt},
    execution::ExecutionRules,
    logs::Emitter,
    rows::{Recipient, Tx},
    schema::Malformed,
    types::HeaderRecord,
};
use alloy_consensus::{transaction::Recovered, TxEnvelope};
use alloy_eips::{
    eip2718::Decodable2718 as _,
    eip4895::{Withdrawal, Withdrawals},
};
use alloy_primitives::{B256, U256};
use alloy_rpc_types_eth::{Block, BlockTransactions, Header, Transaction, TransactionReceipt};

/// Builds the RPC [`Header`].
pub(crate) fn header(record: HeaderRecord) -> Header {
    Header {
        hash: record.hash,
        inner: record.header,
        total_difficulty: Some(U256::ZERO),
        size: Some(U256::from(record.size)),
    }
}

fn block(
    record: HeaderRecord,
    transactions: BlockTransactions<Transaction>,
    withdrawals: Vec<Withdrawal>,
) -> Block {
    Block {
        withdrawals: committed(&record, withdrawals),
        header: header(record),
        uncles: Vec::new(),
        transactions,
    }
}

/// Withdrawals of a block, or `None` before the fork that added them.
fn committed(record: &HeaderRecord, withdrawals: Vec<Withdrawal>) -> Option<Withdrawals> {
    let root = record.header.withdrawals_root;
    root.map(|_| Withdrawals::new(withdrawals))
}

/// Builds the RPC [`Block`] with transaction hashes.
pub(crate) fn hashed_block(
    record: HeaderRecord,
    hashes: Vec<B256>,
    withdrawals: Vec<Withdrawal>,
) -> Block {
    block(record, BlockTransactions::Hashes(hashes), withdrawals)
}

/// Builds the RPC [`Block`] with whole transactions.
pub(crate) fn full_block<R: ExecutionRules>(body: Body, rules: &R) -> Result<Block, Malformed> {
    let transactions = (0u32..)
        .zip(body.txs)
        .map(|(index, tx)| transaction(&body.header, rules, index, tx))
        .collect::<Result<_, _>>()?;
    let transactions = BlockTransactions::Full(transactions);
    Ok(block(body.header, transactions, body.withdrawals))
}

/// Builds the canonical Ethereum consensus block for `debug_getRawBlock`.
pub(crate) fn consensus_block(body: Body) -> Result<alloy_consensus::Block<TxEnvelope>, Malformed> {
    let transactions = body.txs.iter().map(envelope).collect::<Result<_, _>>()?;
    let withdrawals = committed(&body.header, body.withdrawals);
    Ok(alloy_consensus::Block {
        header: body.header.header,
        body: alloy_consensus::BlockBody {
            transactions,
            ommers: Vec::new(),
            withdrawals,
        },
    })
}

fn envelope(tx: &Tx) -> Result<TxEnvelope, Malformed> {
    TxEnvelope::decode_2718_exact(&tx.raw)
        .map_err(|err| Malformed(format!("stored transaction does not decode: {err}")))
}

/// Builds the RPC [`Transaction`] at `index` in the block of `record`.
pub(crate) fn transaction<R: ExecutionRules>(
    record: &HeaderRecord,
    rules: &R,
    index: u32,
    tx: Tx,
) -> Result<Transaction, Malformed> {
    let envelope = envelope(&tx)?;
    let effective_gas_price = rules.effective_gas_price(&envelope, &record.header);
    Ok(Transaction {
        inner: Recovered::new_unchecked(envelope, tx.sender),
        block_hash: Some(record.hash),
        block_number: Some(record.number()),
        transaction_index: Some(index.into()),
        effective_gas_price: Some(effective_gas_price),
        block_timestamp: Some(record.header.timestamp),
    })
}

/// Builds a pending (not yet included) RPC [`Transaction`].
pub(crate) const fn pending_transaction(tx: Recovered<TxEnvelope>) -> Transaction {
    Transaction {
        inner: tx,
        block_hash: None,
        block_number: None,
        transaction_index: None,
        effective_gas_price: None,
        block_timestamp: None,
    }
}

/// Builds the RPC [`TransactionReceipt`] of a stored receipt.
pub(crate) fn receipt(mined: MinedReceipt) -> TransactionReceipt {
    let emitter = Emitter::from(&mined);
    let gas_used = mined.gas_used();
    let receipt = mined.receipt;
    let (to, contract_address) = match receipt.recipient {
        Recipient::Called(to) => (Some(to), None),
        Recipient::Created(contract) => (None, Some(contract)),
    };
    let (from, effective_gas_price, blob) = (receipt.from, receipt.gas_price, receipt.blob);
    let mut indexes = mined.first_log..;
    let inner = receipt
        .into_envelope()
        .map_logs(|log| emitter.log(indexes.next().unwrap_or(u64::MAX), log));
    TransactionReceipt {
        inner,
        transaction_hash: emitter.tx_hash,
        transaction_index: Some(emitter.tx_index),
        block_hash: Some(emitter.block_hash),
        block_number: Some(emitter.block_number),
        gas_used,
        effective_gas_price,
        blob_gas_used: blob.map(|blob| blob.used),
        blob_gas_price: blob.map(|blob| blob.price),
        from,
        to,
        contract_address,
    }
}
