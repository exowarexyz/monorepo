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
use alloy_primitives::{keccak256, B256, U256};
use alloy_rlp::Encodable as _;
use alloy_rpc_types_eth::{Block, BlockTransactions, Header, Transaction, TransactionReceipt};

/// Zero-allocation RPC transaction wrapper that streams standard Ethereum [`Transaction`]s
/// directly through the budgeted JSON serializer and uses `serde_json::Value` only for custom
/// EIP-2718 transaction types (e.g. `0x7a`).
#[derive(serde::Serialize)]
#[serde(untagged)]
pub(crate) enum RpcTransaction {
    Standard(Box<Transaction>),
    Custom(serde_json::Value),
}

/// Zero-allocation RPC receipt wrapper that streams standard Ethereum [`TransactionReceipt`]s
/// directly through the budgeted JSON serializer and patches `"type"` only for custom EIP-2718
/// receipt types (e.g. `0x7a`).
#[derive(serde::Serialize)]
#[serde(untagged)]
pub(crate) enum RpcReceipt {
    Standard(Box<TransactionReceipt>),
    Custom(serde_json::Value),
}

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

/// Encodes the canonical RLP consensus block for `debug_getRawBlock` directly from the stored
/// raw transaction bytes so mixed blocks containing custom EIP-2718 transaction types (such as
/// `0x7a`) encode cleanly alongside standard Ethereum `0x00..=0x04` transactions.
pub(crate) fn encode_raw_block_rlp(body: Body) -> Result<Vec<u8>, Malformed> {
    let withdrawals = committed(&body.header, body.withdrawals);

    // Encode transaction list payload: legacy txs (`>= 0xc0`) are embedded directly as RLP lists;
    // typed EIP-2718 envelopes (`<= 0x7f`) are RLP-encoded as byte strings.
    let mut txs_payload = Vec::new();
    for tx in &body.txs {
        let raw = tx.raw.as_ref();
        let Some(&first) = raw.first() else {
            return Err(Malformed("stored transaction has empty bytes".into()));
        };
        if first >= 0xc0 {
            txs_payload.extend_from_slice(raw);
        } else if first <= 0x7f {
            raw.encode(&mut txs_payload);
        } else {
            return Err(Malformed(format!(
                "stored transaction has invalid EIP-2718 leading byte 0x{first:02x}"
            )));
        }
    }
    let mut txs_list = Vec::with_capacity(txs_payload.len() + 9);
    alloy_rlp::Header {
        list: true,
        payload_length: txs_payload.len(),
    }
    .encode(&mut txs_list);
    txs_list.extend_from_slice(&txs_payload);

    let mut body_payload = Vec::new();
    body.header.header.encode(&mut body_payload);
    body_payload.extend_from_slice(&txs_list);
    // Empty ommers list (`0xc0`).
    body_payload.push(alloy_rlp::EMPTY_LIST_CODE);
    if let Some(withdrawals) = withdrawals {
        alloy_rlp::encode_list(withdrawals.as_slice(), &mut body_payload);
    }

    let mut out = Vec::with_capacity(body_payload.len() + 9);
    alloy_rlp::Header {
        list: true,
        payload_length: body_payload.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(&body_payload);
    Ok(out)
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

/// Builds a streaming [`RpcTransaction`] for `tx`, delegating custom EIP-2718 envelopes (such as
/// `0x7a`) to [`ExecutionRules::format_custom_tx_json`] or a canonical raw-metadata JSON fallback,
/// while keeping standard `0x00..=0x04` transactions strongly typed (zero `Value` pre-allocation).
pub(crate) fn transaction_json<R: ExecutionRules>(
    record: &HeaderRecord,
    rules: &R,
    index: u32,
    tx: Tx,
) -> Result<RpcTransaction, Malformed> {
    if let Some(custom) = rules.format_custom_tx_json(record, index, tx.sender, &tx.raw) {
        return Ok(RpcTransaction::Custom(custom?));
    }
    if let Some(&first) = tx.raw.first() {
        if first > 0 && first <= 0x7f && alloy_consensus::TxType::try_from(first).is_err() {
            let hash = keccak256(&tx.raw);
            return Ok(RpcTransaction::Custom(serde_json::json!({
                "type": format!("0x{first:x}"),
                "hash": hash,
                "from": tx.sender,
                "blockHash": record.hash,
                "blockNumber": format!("0x{:x}", record.number()),
                "transactionIndex": format!("0x{index:x}"),
                "input": format!("0x{}", alloy_primitives::hex::encode(&tx.raw)),
            })));
        }
    }
    Ok(RpcTransaction::Standard(Box::new(transaction(
        record, rules, index, tx,
    )?)))
}

/// Builds a streaming full RPC block whose transactions may include custom EIP-2718 types,
/// preserving budgeted JSON serialization for standard Ethereum blocks.
pub(crate) fn full_block_json<R: ExecutionRules>(
    body: Body,
    rules: &R,
) -> Result<Block<RpcTransaction>, Malformed> {
    let mut txs = Vec::with_capacity(body.txs.len());
    for (index, tx) in (0u32..).zip(body.txs) {
        txs.push(transaction_json(&body.header, rules, index, tx)?);
    }
    let withdrawals = committed(&body.header, body.withdrawals);
    Ok(Block {
        withdrawals,
        header: header(body.header),
        uncles: Vec::new(),
        transactions: BlockTransactions::Full(txs),
    })
}

/// Builds a streaming [`RpcReceipt`], serializing standard `0x00..=0x04` receipts directly without
/// pre-allocating a `serde_json::Value` tree, while preserving custom EIP-2718 `type` bytes (e.g.
/// `"0x7a"`) verbatim in the JSON `"type"` field.
pub(crate) fn receipt_json(mined: MinedReceipt) -> RpcReceipt {
    let raw_tx_type = mined.receipt.tx_type;
    let standard = receipt(mined);
    if alloy_consensus::TxType::try_from(raw_tx_type).is_ok() {
        return RpcReceipt::Standard(Box::new(standard));
    }
    let mut value = serde_json::to_value(standard).expect("TransactionReceipt serializes");
    if let Some(obj) = value.as_object_mut() {
        obj.insert(
            "type".to_owned(),
            serde_json::Value::String(format!("0x{raw_tx_type:x}")),
        );
    }
    RpcReceipt::Custom(value)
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
