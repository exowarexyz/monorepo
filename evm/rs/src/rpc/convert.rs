//! Converting [`BlockRecord`] entries into `alloy_rpc_types_eth` JSON-RPC objects.

use crate::{execution::ExecutionRules, types::BlockRecord};
use alloy_consensus::{transaction::Recovered, Transaction as _, TxEnvelope};
use alloy_eips::{eip2718::Encodable2718 as _, eip4895::Withdrawals};
use alloy_primitives::{keccak256, Bytes, TxKind, B256, U256};
use alloy_rpc_types_eth::{Block, BlockTransactions, Header, Log, Transaction, TransactionReceipt};

/// Builds the RPC [`Header`] with exact RLP block `size`.
pub(crate) fn header(block: &BlockRecord) -> Header {
    Header {
        hash: block.hash,
        inner: block.header.clone(),
        total_difficulty: Some(U256::ZERO),
        size: Some(U256::from(block_size(block))),
    }
}

fn block_size(block: &BlockRecord) -> usize {
    let list = |payload: usize| alloy_rlp::length_of_length(payload).saturating_add(payload);
    let transactions = block
        .transactions
        .iter()
        .map(|raw| match raw.first() {
            Some(first) if *first >= alloy_rlp::EMPTY_LIST_CODE => raw.len(),
            _ => list(raw.len()),
        })
        .fold(0usize, usize::saturating_add);
    let withdrawals_bytes = if block.header.withdrawals_root.is_some() {
        let items = block
            .withdrawals
            .iter()
            .map(alloy_rlp::Encodable::length)
            .fold(0usize, usize::saturating_add);
        list(items)
    } else {
        0
    };
    let payload = alloy_rlp::Encodable::length(&block.header)
        .saturating_add(list(transactions))
        .saturating_add(1)
        .saturating_add(withdrawals_bytes);
    list(payload)
}

/// Builds the RPC [`Block`] with either full transaction objects or transaction hashes.
pub(crate) fn block<R: ExecutionRules>(block: &BlockRecord, rules: &R, full: bool) -> Block {
    let transactions = if full {
        BlockTransactions::Full(
            (0..block.transactions.len())
                .filter_map(|index| transaction(block, rules, index))
                .collect(),
        )
    } else {
        BlockTransactions::Hashes(block.transactions.iter().map(keccak256).collect())
    };
    let withdrawals = block
        .header
        .withdrawals_root
        .map(|_| Withdrawals::new(block.withdrawals.clone()));
    Block {
        header: header(block),
        uncles: Vec::new(),
        transactions,
        withdrawals,
    }
}

/// Builds the canonical Ethereum consensus block for `debug_getRawBlock`.
pub(crate) fn consensus_block(block: &BlockRecord) -> Option<alloy_consensus::Block<TxEnvelope>> {
    let transactions = (0..block.transactions.len())
        .map(|index| block.transaction(index))
        .collect::<Option<_>>()?;
    let withdrawals = block
        .header
        .withdrawals_root
        .map(|_| Withdrawals::new(block.withdrawals.clone()));
    Some(alloy_consensus::Block {
        header: block.header.clone(),
        body: alloy_consensus::BlockBody {
            transactions,
            ommers: Vec::new(),
            withdrawals,
        },
    })
}

/// Builds the RPC [`Transaction`] at `index` in `block`.
pub(crate) fn transaction<R: ExecutionRules>(
    block: &BlockRecord,
    rules: &R,
    index: usize,
) -> Option<Transaction> {
    let envelope = block.transaction(index)?;
    let sender = *block.senders.get(index)?;
    let effective_gas_price = rules.effective_gas_price(&envelope, &block.header);
    Some(Transaction {
        inner: Recovered::new_unchecked(envelope, sender),
        block_hash: Some(block.hash),
        block_number: Some(block.number()),
        transaction_index: Some(u64::try_from(index).ok()?),
        effective_gas_price: Some(effective_gas_price),
        block_timestamp: Some(block.header.timestamp),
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

fn push_transaction_logs(block: &BlockRecord, index: usize, first: u64, out: &mut Vec<Log>) {
    let Some(receipt) = block.receipts.get(index) else {
        return;
    };
    if receipt.logs().is_empty() {
        return;
    }
    let Some(raw) = block.transactions.get(index) else {
        return;
    };
    let hash = keccak256(raw);
    let tx_index = u64::try_from(index).ok();
    out.extend((0u64..).zip(receipt.logs()).map(|(offset, log)| Log {
        inner: log.clone(),
        block_hash: Some(block.hash),
        block_number: Some(block.number()),
        block_timestamp: Some(block.header.timestamp),
        transaction_hash: Some(hash),
        transaction_index: tx_index,
        log_index: Some(first.saturating_add(offset)),
        removed: false,
    }));
}

/// Every RPC [`Log`] emitted in `block`, in chain order.
pub(crate) fn block_logs(block: &BlockRecord) -> Vec<Log> {
    let total = block
        .receipts
        .iter()
        .map(|receipt| receipt.logs().len())
        .fold(0usize, usize::saturating_add);
    let mut out = Vec::with_capacity(total);
    let mut first = 0u64;
    for (index, receipt) in block.receipts.iter().enumerate() {
        push_transaction_logs(block, index, first, &mut out);
        first = first.saturating_add(u64::try_from(receipt.logs().len()).unwrap_or(u64::MAX));
    }
    out
}

/// Builds the RPC [`TransactionReceipt`] for transaction `index`.
pub(crate) fn receipt<R: ExecutionRules>(
    block: &BlockRecord,
    rules: &R,
    index: usize,
) -> Option<TransactionReceipt> {
    receipt_at(block, rules, index, block.first_log_index(index))
}

fn receipt_at<R: ExecutionRules>(
    block: &BlockRecord,
    rules: &R,
    index: usize,
    first_log: u64,
) -> Option<TransactionReceipt> {
    let envelope = block.transaction(index)?;
    let stored = block.receipts.get(index)?;
    let from = *block.senders.get(index)?;
    let tx_hash = *envelope.tx_hash();
    let tx_index = u64::try_from(index).ok()?;
    let block_number = block.number();
    let mut offset = 0u64;
    let inner = stored.clone().map_logs(|log| {
        let log_index = first_log.saturating_add(offset);
        offset = offset.saturating_add(1);
        Log {
            inner: log,
            block_hash: Some(block.hash),
            block_number: Some(block_number),
            block_timestamp: Some(block.header.timestamp),
            transaction_hash: Some(tx_hash),
            transaction_index: Some(tx_index),
            log_index: Some(log_index),
            removed: false,
        }
    });
    let (to, contract_address) = match envelope.kind() {
        TxKind::Call(to) => (Some(to), None),
        TxKind::Create => (None, Some(from.create(envelope.nonce()))),
    };
    let effective_gas_price = rules.effective_gas_price(&envelope, &block.header);
    let blob_gas_used = envelope.blob_gas_used();
    let blob_gas_price = blob_gas_used.map(|_| rules.blob_base_fee(&block.header));
    Some(TransactionReceipt {
        inner,
        transaction_hash: tx_hash,
        transaction_index: Some(tx_index),
        block_hash: Some(block.hash),
        block_number: Some(block_number),
        gas_used: block.gas_used(index)?,
        effective_gas_price,
        blob_gas_used,
        blob_gas_price,
        from,
        to,
        contract_address,
    })
}

/// Every RPC [`TransactionReceipt`] of `block`, in order.
pub(crate) fn receipts<R: ExecutionRules>(
    block: &BlockRecord,
    rules: &R,
) -> Vec<TransactionReceipt> {
    let mut out = Vec::with_capacity(block.receipts.len());
    let mut first = 0u64;
    for (index, receipt) in block.receipts.iter().enumerate() {
        if let Some(built) = receipt_at(block, rules, index, first) {
            out.push(built);
        }
        first = first.saturating_add(u64::try_from(receipt.logs().len()).unwrap_or(u64::MAX));
    }
    out
}

/// EIP-2718 encodings of all receipts in `block` (`debug_getRawReceipts`).
pub(crate) fn raw_receipts(block: &BlockRecord) -> Vec<Bytes> {
    block
        .receipts
        .iter()
        .map(|receipt| Bytes::from(receipt.encoded_2718()))
        .collect()
}

/// Finds the transaction index of `hash` inside `block`.
pub(crate) fn position(block: &BlockRecord, hash: B256) -> Option<usize> {
    block
        .transactions
        .iter()
        .position(|raw| keccak256(raw) == hash)
}
