//! Blocks read back from the Store: whole, narrowly, and with broken rows. Also counts the Store
//! requests of every method.

mod common;

use alloy_consensus::{
    constants::EMPTY_WITHDRAWALS, proofs::calculate_withdrawals_root, Eip658Value, Header, Receipt,
    ReceiptEnvelope, SignableTransaction as _, Transaction as _, TxEip1559, TxEip2930, TxEip4844,
    TxEip7702, TxEnvelope, TxLegacy, TxType,
};
use alloy_eips::{
    eip2718::{Decodable2718 as _, Encodable2718 as _},
    eip4895::{Withdrawal, Withdrawals},
    eip7840::BlobParams,
    BlockId, BlockNumberOrTag,
};
use alloy_primitives::{
    keccak256, logs_bloom, Address, Bloom, Bytes, Log as PrimitiveLog, Signature, TxKind, B256,
    U256,
};
use alloy_rpc_types_eth::{Block, BlockTransactions, Filter, Log, Transaction, TransactionReceipt};
use common::{
    add_calldata, builder, call, config, log_filters, prepare, rules, server, space, until, Chain,
    Recorder, Ws, BLOB_FORK, BOB, CHAIN_ID, CONTRACT_ADDR, RECREATED,
};
use exoware_evm::{
    BlockRecord, ChainIdentity, ReadError, Reader, RpcConfig, RpcServer, StateDiff, Writer,
};
use exoware_sdk::{Key, PrefixedStoreClient, StoreClient, StoreKeyPrefix, StoreWriteBatch};
use futures::future::join_all;
use serde_json::{json, Value};
use std::{collections::BTreeMap, net::IpAddr, time::Duration};

const TXS: u8 = 0x05;
const RECEIPTS: u8 = 0x08;

/// One transaction of a test block, with its outcome.
struct Mined {
    tx: TxEnvelope,
    status: Eip658Value,
    logs: Vec<PrimitiveLog>,
}

/// A transaction of `tx_type` with `input` bytes of calldata.
fn tx(tx_type: TxType, nonce: u64, to: TxKind, input: usize) -> TxEnvelope {
    let input = Bytes::from(vec![0x5a; input]);
    let signature = Signature::test_signature();
    let called = to.to().copied().unwrap_or_default();
    match tx_type {
        TxType::Legacy => TxLegacy {
            nonce,
            to,
            input,
            gas_price: 3_000_000_000,
            ..TxLegacy::default()
        }
        .into_signed(signature)
        .into(),
        TxType::Eip2930 => TxEip2930 {
            nonce,
            to,
            input,
            gas_price: 4_000_000_000,
            ..TxEip2930::default()
        }
        .into_signed(signature)
        .into(),
        TxType::Eip1559 => TxEip1559 {
            nonce,
            to,
            input,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000 + u128::from(nonce),
            ..TxEip1559::default()
        }
        .into_signed(signature)
        .into(),
        TxType::Eip4844 => TxEip4844 {
            nonce,
            to: called,
            input,
            max_fee_per_gas: 1_000_000_001,
            max_priority_fee_per_gas: 1_000_000,
            max_fee_per_blob_gas: 1_000_000,
            blob_versioned_hashes: vec![B256::repeat_byte(1); 2],
            ..TxEip4844::default()
        }
        .into_signed(signature)
        .into(),
        TxType::Eip7702 => TxEip7702 {
            nonce,
            to: called,
            input,
            max_fee_per_gas: 5_000_000_000,
            max_priority_fee_per_gas: 5_000_000,
            ..TxEip7702::default()
        }
        .into_signed(signature)
        .into(),
    }
}

fn logs(topics: usize, data: usize) -> PrimitiveLog {
    let topics = (0..topics).map(|topic| B256::repeat_byte(topic as u8 + 1));
    PrimitiveLog::new_unchecked(
        Address::repeat_byte(0xe0),
        topics.collect(),
        vec![0xda; data].into(),
    )
}

fn mined(tx: TxEnvelope, logs: Vec<PrimitiveLog>) -> Mined {
    Mined {
        tx,
        status: true.into(),
        logs,
    }
}

fn block(header: Header, txs: Vec<Mined>, withdrawals: Vec<Withdrawal>) -> BlockRecord {
    let mut cumulative_gas_used = 0;
    let mut receipts = Vec::new();
    let mut raw = Vec::new();
    let mut senders = Vec::new();
    for (index, mined) in (0u64..).zip(txs) {
        cumulative_gas_used += 21_000 + index;
        let receipt = Receipt {
            status: mined.status,
            cumulative_gas_used,
            logs: mined.logs,
        };
        receipts.push(ReceiptEnvelope::from_typed(
            mined.tx.tx_type(),
            receipt.with_bloom(),
        ));
        raw.push(mined.tx.encoded_2718().into());
        senders.push(Address::left_padding_from(&index.to_be_bytes()));
    }
    let all_logs = receipts.iter().flat_map(|receipt| receipt.logs());
    let header = Header {
        timestamp: 1_700_000_000 + header.number,
        gas_limit: 30_000_000,
        gas_used: cumulative_gas_used,
        logs_bloom: logs_bloom(all_logs),
        ..header
    };
    BlockRecord::new(header, raw, senders, receipts).with_withdrawals(withdrawals)
}

/// Blocks 0 to 7, one for each shape a block can have. Block 7 is the first one after a fork that
/// changes only the blob parameters.
fn blocks() -> Vec<BlockRecord> {
    let call = TxKind::Call(BOB);
    let london = |number| Header {
        number,
        base_fee_per_gas: Some(1_000_000_000),
        ..Header::default()
    };
    let withdrawals: Vec<_> = (0..3)
        .map(|index| Withdrawal {
            index,
            validator_index: 300,
            address: BOB,
            amount: 1 << (20 * index),
        })
        .collect();

    let empty = block(Header::default(), vec![], vec![]);

    // State roots in place of statuses.
    let mut byzantium = vec![
        mined(tx(TxType::Legacy, 0, call, 0), vec![logs(1, 3)]),
        mined(tx(TxType::Legacy, 1, call, 9), vec![]),
    ];
    for (byte, mined) in (1..).zip(&mut byzantium) {
        mined.status = Eip658Value::PostState(B256::repeat_byte(byte));
    }
    let header = Header {
        number: 1,
        ..Header::default()
    };
    let byzantium = block(header, byzantium, vec![]);

    // Every type, a creation, and a failure. The withdrawals root is present, but empty.
    let mut failed = mined(tx(TxType::Eip1559, 6, call, 4), vec![]);
    failed.status = false.into();
    let every_type = vec![
        mined(tx(TxType::Legacy, 0, call, 1), vec![logs(0, 0)]),
        mined(tx(TxType::Eip2930, 1, call, 1), vec![logs(4, 100)]),
        mined(tx(TxType::Eip1559, 2, call, 1), vec![]),
        mined(
            tx(TxType::Eip4844, 3, call, 1),
            vec![logs(1, 1), logs(2, 2)],
        ),
        mined(tx(TxType::Eip7702, 4, call, 1), vec![logs(3, 3)]),
        mined(tx(TxType::Eip1559, 5, TxKind::Create, 50), vec![logs(1, 1)]),
        failed,
    ];
    let header = Header {
        withdrawals_root: Some(EMPTY_WITHDRAWALS),
        blob_gas_used: Some(262_144),
        excess_blob_gas: Some(80_000_000),
        ..london(2)
    };
    let every_type = block(header, every_type, vec![]);

    // Zero blooms despite logs.
    let txs = (0..3).map(|n| mined(tx(TxType::Eip1559, n, call, 0), vec![logs(2, 5)]));
    let mut zero_blooms = block(london(3), txs.collect(), vec![]);
    for receipt in &mut zero_blooms.receipts {
        receipt.as_receipt_with_bloom_mut().unwrap().logs_bloom = Bloom::ZERO;
    }
    zero_blooms.header.logs_bloom = Bloom::ZERO;
    zero_blooms.hash = zero_blooms.header.hash_slow();

    // Several rows in both families, which split at different transactions. No log in the first
    // receipts, so the log index does not follow the transaction index.
    let txs = (0..150u64).map(|n| {
        let logs = (0..n % 4).map(|topics| logs(topics as usize, 40));
        let input = if n < 50 { 400 } else { 20 };
        mined(tx(TxType::Eip1559, n, call, input), logs.collect())
    });
    let header = Header {
        withdrawals_root: Some(calculate_withdrawals_root(&withdrawals)),
        ..london(4)
    };
    let split = block(header, txs.collect(), withdrawals);

    // Entries over the target between small ones.
    let large = vec![
        mined(tx(TxType::Eip1559, 0, call, 5), vec![logs(1, 1)]),
        mined(tx(TxType::Eip1559, 1, call, 20_000), vec![]),
        mined(tx(TxType::Eip1559, 2, call, 5), vec![logs(1, 20_000)]),
        mined(tx(TxType::Eip1559, 3, call, 5), vec![logs(1, 1)]),
    ];
    let large = block(london(5), large, vec![]);

    let before_fork = block(london(6), vec![], vec![]);

    let header = Header {
        withdrawals_root: Some(EMPTY_WITHDRAWALS),
        blob_gas_used: Some(262_144),
        excess_blob_gas: Some(90_000_000),
        ..london(7)
    };
    let blob = mined(tx(TxType::Eip4844, 0, call, 1), vec![]);
    let after_fork = block(header, vec![blob], vec![]);
    assert_eq!(after_fork.header.timestamp, BLOB_FORK);

    vec![
        empty,
        byzantium,
        every_type,
        zero_blooms,
        split,
        large,
        before_fork,
        after_fork,
    ]
}

const fn chain_id() -> ChainIdentity {
    ChainIdentity::new(CHAIN_ID, B256::repeat_byte(1))
}

/// Writes `blocks` under `space`.
async fn write(space: &PrefixedStoreClient, blocks: &[BlockRecord]) -> Writer {
    let mut batch = StoreWriteBatch::new();
    let writer = Writer::create(space.clone(), chain_id(), &mut batch)
        .await
        .unwrap();
    for block in blocks {
        let block = prepare(block, &StateDiff::default());
        writer.stage_block_atomic(&block, &mut batch).unwrap();
    }
    batch.commit(space.client()).await.unwrap();
    writer
}

/// The rows of `block`, without a prefix and without `HEAD`.
async fn rows(url: &str, block: &BlockRecord) -> Vec<(Key, bytes::Bytes)> {
    let space = StoreClient::new(url).prefixed(StoreKeyPrefix::identity());
    let mut batch = StoreWriteBatch::new();
    let writer = Writer::create(space, chain_id(), &mut batch).await.unwrap();
    let mut batch = StoreWriteBatch::new();
    let block = prepare(block, &StateDiff::default());
    writer.stage_block(&block, &mut batch).unwrap();
    batch.entries().to_vec()
}

/// First index of each row of `family`, in order.
fn starts(rows: &[(Key, bytes::Bytes)], family: u8) -> Vec<u32> {
    let rows = rows.iter().filter(|(key, _)| key[0] == family);
    rows.map(|(key, _)| u32::from_be_bytes(key[9..].try_into().unwrap()))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn rebuilt_blocks_equal_their_input() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let blocks = blocks();

    // The blocks cover the splits they are meant to.
    let split = rows(&url, &blocks[4]).await;
    let (txs, receipts) = (starts(&split, TXS), starts(&split, RECEIPTS));
    assert!(
        txs.len() >= 3 && receipts.len() >= 3,
        "{txs:?} {receipts:?}"
    );
    assert!(txs[1..].iter().all(|start| !receipts[1..].contains(start)));
    let large = rows(&url, &blocks[5]).await;
    assert_eq!(starts(&large, TXS), [0, 1, 2]);
    assert_eq!(starts(&large, RECEIPTS), [0, 2, 3]);

    let space = space(&StoreClient::new(&url), "blocks/");
    write(&space, &blocks).await;
    let reader = Reader::from_store(space, chain_id());
    for (number, block) in (0u64..).zip(&blocks) {
        let by_number = reader.block_by_number(number).await.unwrap();
        assert_eq!(by_number.as_ref(), Some(block));
        let by_hash = reader.block_by_hash(block.hash).await.unwrap();
        assert_eq!(by_hash.as_ref(), Some(block));
        for (index, raw) in block.transactions.iter().enumerate() {
            let found = reader.transaction_by_hash(keccak256(raw)).await.unwrap();
            let (found, position) = found.unwrap();
            assert_eq!(position, index);
            assert_eq!(found.number(), number);
        }
    }
}

/// What RPC must serve about a block, computed from the block as it was written.
struct Expected<'a>(&'a BlockRecord);

impl Expected<'_> {
    fn log(&self, tx: usize, index: usize, log: &PrimitiveLog) -> Log {
        Log {
            inner: log.clone(),
            block_hash: Some(self.0.hash),
            block_number: Some(self.0.number()),
            block_timestamp: Some(self.0.header.timestamp),
            transaction_hash: Some(keccak256(&self.0.transactions[tx])),
            transaction_index: Some(tx as u64),
            log_index: Some(index as u64),
            removed: false,
        }
    }

    fn envelope(&self, tx: usize) -> TxEnvelope {
        TxEnvelope::decode_2718_exact(&self.0.transactions[tx]).unwrap()
    }

    /// The fee cap, or less if the base fee and the full tip are below it.
    fn gas_price(&self, tx: usize) -> u128 {
        let tx = self.envelope(tx);
        let cap = tx.max_fee_per_gas();
        let Some(base_fee) = self.0.header.base_fee_per_gas else {
            return cap;
        };
        let tip = tx.max_priority_fee_per_gas();
        tip.map_or(cap, |tip| cap.min(u128::from(base_fee) + tip))
    }

    fn transaction(&self, tx: usize) -> Transaction {
        Transaction {
            inner: alloy_consensus::transaction::Recovered::new_unchecked(
                self.envelope(tx),
                self.0.senders[tx],
            ),
            block_hash: Some(self.0.hash),
            block_number: Some(self.0.number()),
            transaction_index: Some(tx as u64),
            effective_gas_price: Some(self.gas_price(tx)),
            block_timestamp: Some(self.0.header.timestamp),
        }
    }

    fn receipts(&self) -> Vec<TransactionReceipt> {
        let (mut gas, mut logs) = (0, 0);
        let receipts = self.0.receipts.iter().enumerate();
        let receipts = receipts.map(|(index, receipt)| {
            let tx = self.envelope(index);
            let gas_used = receipt.cumulative_gas_used() - gas;
            gas = receipt.cumulative_gas_used();
            let from = self.0.senders[index];
            let is_blob = tx.tx_type() == TxType::Eip4844;
            TransactionReceipt {
                inner: receipt.clone().map_logs(|log| {
                    logs += 1;
                    self.log(index, logs - 1, &log)
                }),
                transaction_hash: keccak256(&self.0.transactions[index]),
                transaction_index: Some(index as u64),
                block_hash: Some(self.0.hash),
                block_number: Some(self.0.number()),
                gas_used,
                effective_gas_price: self.gas_price(index),
                // Two blobs of 2^17 gas each.
                blob_gas_used: is_blob.then_some(262_144),
                blob_gas_price: is_blob.then(|| self.blob_price()),
                from,
                to: tx.to(),
                contract_address: tx.to().is_none().then(|| from.create(tx.nonce())),
            }
        });
        receipts.collect()
    }

    const fn blob_params(&self) -> BlobParams {
        if self.0.number() < 7 {
            BlobParams::osaka()
        } else {
            BlobParams::bpo2()
        }
    }

    fn blob_price(&self) -> u128 {
        let price = self.0.header.blob_fee(self.blob_params());
        price.unwrap_or_default()
    }

    fn block(&self, full: bool) -> Block {
        let count = self.0.transactions.len();
        let root = self.0.header.withdrawals_root;
        let withdrawals = root.map(|_| Withdrawals::new(self.0.withdrawals.clone()));
        let consensus = alloy_consensus::Block {
            header: self.0.header.clone(),
            body: alloy_consensus::BlockBody {
                transactions: (0..count).map(|tx| self.envelope(tx)).collect(),
                ommers: vec![],
                withdrawals: withdrawals.clone(),
            },
        };
        let hashes = self.0.transactions.iter().map(keccak256).collect();
        Block {
            header: alloy_rpc_types_eth::Header {
                hash: self.0.hash,
                inner: self.0.header.clone(),
                total_difficulty: Some(U256::ZERO),
                size: Some(U256::from(alloy_rlp::encode(consensus).len())),
            },
            uncles: vec![],
            transactions: if full {
                BlockTransactions::Full((0..count).map(|tx| self.transaction(tx)).collect())
            } else {
                BlockTransactions::Hashes(hashes)
            },
            withdrawals,
        }
    }

    /// Tips at `percentiles` of the block's gas, cheapest first. A part of a gas is dropped, as in Geth.
    fn rewards(&self, percentiles: &[f64]) -> Vec<u128> {
        let base_fee = u128::from(self.0.header.base_fee_per_gas.unwrap_or_default());
        let receipts = self.receipts().into_iter();
        let mut tips: Vec<_> = receipts
            .map(|receipt| (receipt.effective_gas_price - base_fee, receipt.gas_used))
            .collect();
        tips.sort_unstable();
        let reward = |percentile: &f64| {
            let threshold = (self.0.header.gas_used as f64 * percentile / 100.0) as u64;
            let mut gas = 0;
            let reached = tips.iter().find(|(_, used)| {
                gas += used;
                gas >= threshold
            });
            reached.or(tips.last()).map_or(0, |(tip, _)| *tip)
        };
        percentiles.iter().map(reward).collect()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn narrow_reads_serve_what_was_written() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let blocks = blocks();
    let space = space(&StoreClient::new(&url), "blocks/");
    write(&space, &blocks).await;
    let server = server(space, chain_id());
    let check = async |method: &str, params: Value, expected: Value| {
        let reply = call(&server, method, params.clone()).await;
        assert_eq!(reply.get("result"), Some(&expected), "{method} {params}");
    };

    for block in &blocks {
        let expected = Expected(block);
        let count = block.transactions.len();
        let (hash, number) = (block.hash, BlockNumberOrTag::Number(block.number()));
        let receipts = expected.receipts();

        for full in [false, true] {
            let block = json!(expected.block(full));
            check("eth_getBlockByNumber", json!([number, full]), block.clone()).await;
            check("eth_getBlockByHash", json!([hash, full]), block).await;
        }
        let header = json!(expected.block(false).header);
        check("eth_getHeaderByNumber", json!([number]), header.clone()).await;
        check("eth_getHeaderByHash", json!([hash]), header).await;
        check("eth_getBlockReceipts", json!([number]), json!(receipts)).await;
        let by_hash = json!([{ "blockHash": hash }]);
        check("eth_getBlockReceipts", by_hash.clone(), json!(receipts)).await;
        let logs: Vec<_> = receipts.iter().flat_map(|r| r.inner.logs()).collect();
        check("eth_getLogs", by_hash, json!(logs)).await;
        // Only the logs with at least two topics. The second topic of a test log is this one.
        let second = B256::repeat_byte(2);
        let filter = json!([{ "blockHash": hash, "topics": [null, second] }]);
        let has_second = |log: &&Log| log.inner.topics().get(1) == Some(&second);
        let matching: Vec<_> = logs.iter().copied().filter(has_second).collect();
        check("eth_getLogs", filter, json!(matching)).await;
        let quantity = json!(format!("{count:#x}"));
        check(
            "eth_getBlockTransactionCountByNumber",
            json!([number]),
            quantity.clone(),
        )
        .await;
        check(
            "eth_getBlockTransactionCountByHash",
            json!([hash]),
            quantity,
        )
        .await;
        let raw = Bytes::from(alloy_rlp::encode(&block.header));
        check("debug_getRawHeader", json!([number]), json!(raw)).await;
        let raw = block.receipts.iter().map(|r| Bytes::from(r.encoded_2718()));
        let raw: Vec<_> = raw.collect();
        check("debug_getRawReceipts", json!([number]), json!(raw)).await;

        // Every transaction, so also the first and last of every row.
        for (index, receipt) in receipts.iter().enumerate() {
            let tx = receipt.transaction_hash;
            let transaction = json!(expected.transaction(index));
            let raw = json!(block.transactions[index]);
            let at = json!(format!("{index:#x}"));
            check("eth_getTransactionReceipt", json!([tx]), json!(receipt)).await;
            check("eth_getTransactionByHash", json!([tx]), transaction.clone()).await;
            check("eth_getRawTransactionByHash", json!([tx]), raw.clone()).await;
            check("debug_getRawTransaction", json!([tx]), raw).await;
            let method = "eth_getTransactionByBlockNumberAndIndex";
            check(method, json!([number, at]), transaction.clone()).await;
            let method = "eth_getTransactionByBlockHashAndIndex";
            check(method, json!([hash, at]), transaction).await;
        }
        for past_the_end in [count, u32::MAX as usize, usize::MAX] {
            let at = format!("{past_the_end:#x}");
            let method = "eth_getTransactionByBlockNumberAndIndex";
            check(method, json!([number, at]), Value::Null).await;
        }
    }

    // Fees of all blocks at once.
    let percentiles = [0.0, 10.0, 50.0, 99.5, 100.0];
    let params = json!([format!("{:#x}", blocks.len()), "latest", percentiles]);
    let history = call(&server, "eth_feeHistory", params).await["result"].clone();
    assert_eq!(history["oldestBlock"], "0x0");
    let close = |found: &Value, expected: f64| {
        assert!(
            (found.as_f64().unwrap() - expected).abs() < 1e-12,
            "{found} {expected}"
        );
    };
    for (index, block) in blocks.iter().enumerate() {
        let (header, expected) = (&block.header, Expected(block));
        let base_fee = header.base_fee_per_gas.unwrap_or_default();
        let max_blob_gas = expected.blob_params().max_blob_gas_per_block() as f64;
        let blob_ratio = header.blob_gas_used.unwrap_or_default() as f64 / max_blob_gas;
        let rewards = expected.rewards(&percentiles);
        let rewards: Vec<_> = rewards.iter().map(|tip| format!("{tip:#x}")).collect();
        assert_eq!(history["baseFeePerGas"][index], format!("{base_fee:#x}"));
        close(
            &history["gasUsedRatio"][index],
            header.gas_used as f64 / header.gas_limit as f64,
        );
        assert_eq!(
            history["baseFeePerBlobGas"][index],
            format!("{:#x}", expected.blob_price())
        );
        close(&history["blobGasUsedRatio"][index], blob_ratio);
        assert_eq!(history["reward"][index], json!(rewards), "block {index}");
    }

    // The price now and the next one follow the parameters since the fork.
    let last = Expected(&blocks[7]);
    let price = json!(format!("{:#x}", last.blob_price()));
    check("eth_blobBaseFee", json!([]), price).await;
    let next = last.0.header.next_block_blob_fee(last.blob_params());
    let next = format!("{:#x}", next.unwrap());
    assert_eq!(history["baseFeePerBlobGas"][blocks.len()], next);
}

/// Transactions with a fee cap of zero do not lower the suggested tip.
#[tokio::test(flavor = "multi_thread")]
async fn free_transactions_do_not_count_for_the_suggested_tip() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let free = |nonce| {
        let tx = TxLegacy {
            nonce,
            to: TxKind::Call(BOB),
            ..TxLegacy::default()
        };
        mined(tx.into_signed(Signature::test_signature()).into(), vec![])
    };
    let mut txs: Vec<_> = (0..9).map(free).collect();
    let paying = tx(TxType::Eip1559, 9, TxKind::Call(BOB), 0);
    txs.push(mined(paying, vec![]));
    let header = Header {
        base_fee_per_gas: Some(7),
        ..Header::default()
    };
    let block = block(header, txs, vec![]);
    let space = space(&StoreClient::new(&url), "blocks/");
    write(&space, &[block]).await;
    let server = server(space, chain_id());

    // The tip cap of nonce 9.
    let tip = call(&server, "eth_maxPriorityFeePerGas", json!([])).await;
    assert_eq!(tip["result"], format!("{:#x}", 1_000_009));
    // Plus the next base fee. It is still 7, because an eighth of 7 rounds to nothing.
    let price = call(&server, "eth_gasPrice", json!([])).await;
    assert_eq!(price["result"], format!("{:#x}", 1_000_016));
    // They still count for the history.
    let history = call(&server, "eth_feeHistory", json!(["0x1", "latest", [50.0]])).await;
    assert_eq!(history["result"]["reward"], json!([["0x0"]]));
}

type Rows = BTreeMap<Key, bytes::Bytes>;

/// Key of the row of `family` that starts at `first` in the block of the row tests.
fn chunk_key(family: u8, first: u32) -> Key {
    [&[family][..], &4u64.to_be_bytes(), &first.to_be_bytes()]
        .concat()
        .into()
}

#[tokio::test(flavor = "multi_thread")]
async fn broken_rows_are_malformed() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let blocks = blocks();
    let split = &blocks[4];
    let count = split.transactions.len() as u32;
    let rows: Rows = rows(&url, split).await.into_iter().collect();
    let list: Vec<_> = rows.clone().into_iter().collect();
    let tx_hash = |index: u32| keccak256(&split.transactions[index as usize]);

    // Each change breaks the narrow reads that need the changed rows, and the whole block if it
    // needs them too.
    type Change = Box<dyn Fn(&mut Rows)>;
    type Read = (&'static str, Value);
    let mut cases: Vec<(String, Change, bool, Vec<Read>)> = Vec::new();
    for family in [TXS, RECEIPTS] {
        let starts = starts(&list, family);
        let last = *starts.last().unwrap();
        let (all, one): (&str, fn(B256) -> Read) = if family == TXS {
            ("debug_getRawBlock", |tx| {
                ("eth_getTransactionByHash", json!([tx]))
            })
        } else {
            ("eth_getBlockReceipts", |tx| {
                ("eth_getTransactionReceipt", json!([tx]))
            })
        };
        let all = (all, json!(["0x4"]));

        for (what, first) in [("first", 0), ("middle", starts[1]), ("last", last)] {
            let mut reads = vec![one(tx_hash(first))];
            // Without the count in `HEADER`, receipts end where their rows do.
            if family == TXS || first != last {
                reads.push(all.clone());
            }
            cases.push((
                format!("{what} row of {family} missing"),
                Box::new(move |rows| {
                    rows.remove(&chunk_key(family, first)).unwrap();
                }),
                true,
                reads,
            ));
        }
        let (a, b) = (chunk_key(family, starts[1]), chunk_key(family, starts[2]));
        cases.push((
            format!("rows of {family} swapped"),
            Box::new(move |rows| {
                let (first, second) = (rows[&a].clone(), rows[&b].clone());
                rows.insert(a.clone(), second);
                rows.insert(b.clone(), first);
            }),
            true,
            // Only receipts say where they belong. A transaction is checked against its hash.
            if family == TXS {
                vec![one(tx_hash(starts[1]))]
            } else {
                vec![all.clone(), one(tx_hash(starts[1]))]
            },
        ));
        for (what, at) in [("after the end", count), ("inside another", 1)] {
            cases.push((
                format!("extra row of {family} {what}"),
                Box::new(move |rows| {
                    let value = rows[&chunk_key(family, last)].clone();
                    rows.insert(chunk_key(family, at), value);
                }),
                true,
                vec![all.clone()],
            ));
        }
        cases.push((
            format!("row of {family} truncated"),
            Box::new(move |rows| {
                let value = rows.get_mut(&chunk_key(family, last)).unwrap();
                value.truncate(value.len() - 1);
            }),
            true,
            vec![all.clone(), one(tx_hash(count - 1))],
        ));
    }
    // The whole block needs neither the hash list nor the fees.
    for (what, key, whole, reads) in [
        (
            "header",
            [&[2][..], &4u64.to_be_bytes()].concat(),
            true,
            vec![
                ("eth_getHeaderByNumber", json!(["0x4"])),
                ("eth_getTransactionByHash", json!([tx_hash(0)])),
            ],
        ),
        (
            "withdrawals",
            [&[6, 2][..], &4u64.to_be_bytes(), &[0, 0]].concat(),
            true,
            vec![
                ("eth_getBlockByNumber", json!(["0x4", false])),
                ("eth_getBlockByNumber", json!(["0x4", true])),
            ],
        ),
        (
            "hash list",
            [&[6, 1][..], &4u64.to_be_bytes(), &[0, 0]].concat(),
            false,
            vec![("eth_getBlockByNumber", json!(["0x4", false]))],
        ),
        (
            "fees",
            [&[7][..], &4u64.to_be_bytes()].concat(),
            false,
            vec![("eth_feeHistory", json!(["0x3", "latest", []]))],
        ),
    ] {
        cases.push((
            format!("{what} missing"),
            Box::new(move |rows| {
                rows.remove(key.as_slice()).unwrap();
            }),
            whole,
            reads,
        ));
    }

    // Other blocks whose rows sit under this block's keys.
    let mut other = split.clone();
    other.header.extra_data = Bytes::from_static(&[1]);
    other.hash = other.header.hash_slow();
    for (what, family, read) in [
        ("header", 2, ("eth_getHeaderByNumber", json!(["0x4"]))),
        (
            "receipts",
            RECEIPTS,
            ("eth_getBlockReceipts", json!(["0x4"])),
        ),
    ] {
        let others: Vec<_> = self::rows(&url, &other)
            .await
            .into_iter()
            .filter(|(key, _)| key[0] == family)
            .collect();
        cases.push((
            format!("{what} of another block"),
            Box::new(move |rows| rows.extend(others.clone())),
            true,
            vec![read],
        ));
    }

    for (index, (what, change, whole, reads)) in cases.into_iter().enumerate() {
        let space = space(&client, &format!("case-{index}/"));
        let writer = write(&space, &blocks[..4]).await;
        let mut changed = rows.clone();
        change(&mut changed);
        assert_ne!(changed, rows, "{what}");
        let mut batch = StoreWriteBatch::new();
        for (key, value) in changed {
            batch.push(&space, &key, value).unwrap();
        }
        writer.stage_head(4, split.hash, &mut batch).unwrap();
        batch.commit(&client).await.unwrap();

        let reader = Reader::from_store(space.clone(), chain_id());
        let block = reader.block_by_number(4).await;
        let malformed = matches!(block, Err(ReadError::Malformed(_)));
        assert_eq!(malformed, whole, "{what}: {block:?}");
        let server = server(space, chain_id());
        for (method, params) in reads {
            let reply = call(&server, method, params).await;
            assert_eq!(reply["error"]["code"], -32603, "{what}, {method}: {reply}");
        }
    }
}

/// A hash finds no block if another block is published at its number.
#[tokio::test(flavor = "multi_thread")]
async fn a_hash_does_not_find_another_block() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let blocks = blocks();
    let space = space(&StoreClient::new(&url), "blocks/");
    write(&space, &blocks).await;
    let other = B256::repeat_byte(0x77);
    let key = [&[3][..], other.as_slice(), &4u64.to_be_bytes()].concat();
    let mut batch = StoreWriteBatch::new();
    batch.push(&space, &key.into(), b"".as_slice()).unwrap();
    batch.commit(space.client()).await.unwrap();

    let reader = Reader::from_store(space.clone(), chain_id());
    assert_eq!(reader.block_number_by_hash(other).await.unwrap(), None);
    assert_eq!(reader.block_by_hash(other).await.unwrap(), None);
    let header = call(
        &server(space, chain_id()),
        "eth_getHeaderByHash",
        json!([other]),
    )
    .await;
    assert_eq!(header.get("result"), Some(&Value::Null), "{header}");
}

/// The context of a custom method reads the head and the state as narrowly as the built-in methods.
#[tokio::test(flavor = "multi_thread")]
async fn store_requests_of_a_method_context() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    chain
        .write(&space(&StoreClient::new(&url), "chain/"), 4)
        .await;
    let recorder = Recorder::new(&url);
    for (method, answer, reads) in [
        ("test_head", json!(3), ["TIP", "HEAD HEADER"]),
        ("test_balance", json!(9), ["TIP", "ACCOUNT"]),
        (
            "test_block",
            json!(3),
            ["TIP", "HEAD HEADER TXS ITEM RECEIPTS"],
        ),
    ] {
        let server = builder(recorder.space("chain/"), chain.id, config())
            .method("test_head", async |ctx, ()| Ok(ctx.head().await?.number()))
            .method("test_balance", async |ctx, ()| {
                let (_, state) = ctx.state_at(BlockId::latest()).await?;
                let account = state.account(RECREATED).await?;
                Ok(account.map(|account| account.balance.to::<u64>()))
            })
            .method("test_block", async |ctx, ()| {
                let block = ctx.block(BlockId::latest()).await?;
                Ok(block.map(|block| block.number()))
            })
            .build();
        let reply = call(&server, method, json!([])).await;
        assert_eq!(reply.get("result"), Some(&answer), "{method}: {reply}");
        assert_eq!(recorder.take("chain/").reads(), reads, "{method}");
    }
}

/// A block with more than 1,024 rows of transactions or receipts is not kept in memory, but its
/// header still is, as part of the head. Clients hear of it too, and only for them is it read whole.
#[tokio::test(flavor = "multi_thread")]
async fn large_blocks_stay_in_the_store() {
    // Each transaction is over the target size of a row, so it gets its own.
    let of = |number, count| {
        let call = TxKind::Call(BOB);
        let txs = (0..count).map(|n| mined(tx(TxType::Eip1559, n, call, 8_192), vec![]));
        let header = Header {
            number,
            base_fee_per_gas: Some(7),
            ..Header::default()
        };
        block(header, txs.collect(), vec![])
    };
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let blocks = [of(0, 1), of(1, 1_024), of(2, 1_025), of(3, 1_025)];
    for (block, count) in blocks.iter().zip([1, 1_024, 1_025, 1_025]) {
        assert_eq!(starts(&rows(&url, block).await, TXS).len(), count);
    }
    let client = StoreClient::new(&url);
    let writer = write(&space(&client, "blocks/"), &blocks[..1]).await;
    let recorder = Recorder::new(&url);
    let follow = recorder.follow("blocks/", chain_id(), 0, 64 * 1024 * 1024);
    let (server, _streams, stream) = follow.await;

    // Somebody listens to the last block only.
    let mut ws = None;
    for (block, kept, loads) in [
        (&blocks[1], true, 1),
        (&blocks[2], false, 1),
        (&blocks[3], false, 2),
    ] {
        if loads == 2 {
            let mut client = Ws::connect(&server).await;
            client.call("eth_subscribe", json!(["newHeads"])).await;
            ws = Some(client);
        }
        let mut batch = StoreWriteBatch::new();
        let prepared = prepare(block, &StateDiff::default());
        writer.stage_block_atomic(&prepared, &mut batch).unwrap();
        let sequence = batch.commit(&client).await.unwrap();
        stream.heads("blocks/", sequence, &[block]);
        let number = json!(format!("{:#x}", block.number()));
        until("the head moves", async || {
            call(&server, "eth_blockNumber", json!([])).await["result"] == number
        })
        .await;
        if let Some(ws) = &mut ws {
            assert_eq!(ws.heads(1).await, std::slice::from_ref(&number));
        }
        // A block that is too large is read once for its header, and once more to be announced.
        let found = recorder.take("blocks/").loads();
        assert_eq!(found, vec![block.number(); loads]);

        let header = call(&server, "eth_getHeaderByNumber", json!(["latest"])).await;
        assert_eq!(header["result"]["number"], number);
        assert!(recorder.take("blocks/").requests.is_empty());
        let receipts = call(&server, "eth_getBlockReceipts", json!(["latest"])).await;
        let count = block.transactions.len();
        assert_eq!(receipts["result"].as_array().unwrap().len(), count);
        let expected: &[&str] = if kept { &[] } else { &["HEAD RECEIPTS"] };
        assert_eq!(recorder.take("blocks/").reads(), expected);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn store_requests_of_every_method() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    chain
        .write(&space(&StoreClient::new(&url), "chain/"), 4)
        .await;

    // Requests of a call with cold caches and without a head task, so it looks up the head first.
    let recorder = Recorder::new(&url);
    let requests = async |method: &str, params: Value| {
        let server = server(recorder.space("chain/"), chain.id);
        let reply = call(&server, method, params.clone()).await;
        assert!(!reply["result"].is_null(), "{method} {params}: {reply}");
        recorder.take("chain/")
    };

    let hash = chain.blocks[3].hash;
    let old_hash = chain.blocks[1].hash;
    let tx = chain.tx(3, 1);
    let by_hash = json!([{ "blockHash": hash }]);
    let slot = "ACCOUNT_CLEAR STORAGE";
    let header = "HEAD HEADER";
    let body = "HEAD HEADER TXS ITEM";
    let whole = "HEAD HEADER TXS ITEM RECEIPTS";

    for (method, params, expected) in [
        // The head.
        ("eth_blockNumber", json!([]), vec!["TIP"]),
        ("eth_blobBaseFee", json!([]), vec!["TIP", header]),
        ("eth_coinbase", json!([]), vec!["TIP", header]),
        // Fees.
        ("eth_gasPrice", json!([]), vec!["TIP", "HEAD HEADER EXEC"]),
        (
            "eth_maxPriorityFeePerGas",
            json!([]),
            vec!["TIP", "HEAD HEADER EXEC"],
        ),
        (
            "eth_feeHistory",
            json!(["0x4", "latest", [50.0]]),
            vec!["TIP", "HEAD HEADER EXEC"],
        ),
        // State.
        (
            "eth_getBalance",
            json!([BOB, "latest"]),
            vec!["TIP", "ACCOUNT"],
        ),
        (
            "eth_getBalance",
            json!([BOB, "0x1"]),
            vec!["TIP", "ACCOUNT"],
        ),
        (
            "eth_getBalance",
            json!([BOB, { "blockHash": old_hash }]),
            vec!["TIP", "BLOCK_HASH", "HEAD", "ACCOUNT"],
        ),
        (
            "eth_getTransactionCount",
            json!([BOB, "latest"]),
            vec!["TIP", "ACCOUNT"],
        ),
        (
            "eth_getCode",
            json!([RECREATED, "latest"]),
            vec!["TIP", "ACCOUNT", "CODE"],
        ),
        (
            "eth_getStorageAt",
            json!([RECREATED, "0x1", "latest"]),
            vec!["TIP", slot],
        ),
        // Blocks.
        (
            "eth_getBlockByNumber",
            json!(["latest", false]),
            vec!["TIP", "HEAD HEADER ITEM"],
        ),
        (
            "eth_getBlockByHash",
            json!([hash, false]),
            vec!["TIP", "BLOCK_HASH", "HEAD HEADER ITEM"],
        ),
        (
            "eth_getBlockByNumber",
            json!(["latest", true]),
            vec!["TIP", body],
        ),
        (
            "eth_getBlockByHash",
            json!([hash, true]),
            vec!["TIP", "BLOCK_HASH", body],
        ),
        ("eth_getHeaderByNumber", json!(["0x1"]), vec!["TIP", header]),
        (
            "eth_getHeaderByHash",
            json!([hash]),
            vec!["TIP", "BLOCK_HASH", header],
        ),
        (
            "eth_getBlockTransactionCountByNumber",
            json!(["latest"]),
            vec!["TIP", header],
        ),
        (
            "eth_getBlockTransactionCountByHash",
            json!([hash]),
            vec!["TIP", "BLOCK_HASH", header],
        ),
        (
            "eth_getUncleCountByBlockNumber",
            json!(["latest"]),
            vec!["TIP"],
        ),
        (
            "eth_getUncleCountByBlockHash",
            json!([hash]),
            vec!["TIP", "BLOCK_HASH"],
        ),
        (
            "eth_getBlockReceipts",
            json!(["latest"]),
            vec!["TIP", "HEAD RECEIPTS"],
        ),
        (
            "eth_getBlockReceipts",
            by_hash.clone(),
            vec!["TIP", "BLOCK_HASH", "HEAD RECEIPTS"],
        ),
        ("debug_getRawHeader", json!(["latest"]), vec!["TIP", header]),
        ("debug_getRawBlock", json!(["latest"]), vec!["TIP", body]),
        (
            "debug_getRawReceipts",
            json!(["latest"]),
            vec!["TIP", "HEAD RECEIPTS"],
        ),
        // Transactions.
        (
            "eth_getTransactionByHash",
            json!([tx]),
            vec!["TIP", "TX", "HEAD HEADER TXS:1"],
        ),
        (
            "eth_getRawTransactionByHash",
            json!([tx]),
            vec!["TIP", "TX", "HEAD HEADER TXS:1"],
        ),
        (
            "debug_getRawTransaction",
            json!([tx]),
            vec!["TIP", "TX", "HEAD HEADER TXS:1"],
        ),
        (
            "eth_getTransactionByBlockNumberAndIndex",
            json!(["latest", "0x1"]),
            vec!["TIP", "HEAD HEADER TXS:1"],
        ),
        (
            "eth_getTransactionByBlockHashAndIndex",
            json!([hash, "0x1"]),
            vec!["TIP", "BLOCK_HASH", "HEAD HEADER TXS:1"],
        ),
        (
            "eth_getTransactionReceipt",
            json!([tx]),
            vec!["TIP", "TX", "HEAD RECEIPTS:1"],
        ),
        // Logs.
        (
            "eth_getLogs",
            by_hash.clone(),
            vec!["TIP", "BLOCK_HASH", "HEAD RECEIPTS"],
        ),
        ("eth_newBlockFilter", json!([]), vec!["TIP"]),
        ("eth_newFilter", json!([{}]), vec!["TIP"]),
    ] {
        let found = requests(method, params.clone()).await;
        assert_eq!(found.reads(), expected, "{method} {params}");
    }

    for (filter, expected) in log_filters(&chain) {
        let found = requests("eth_getLogs", json!([filter])).await;
        let expected = [&["TIP"], &expected[..]].concat();
        assert_eq!(found.reads(), expected, "{filter}");
    }

    // Calls read the header with the sender and the contract, then the contract's code. Then they take
    // one request for all slots and the hash of an older block. A pending call has the hash of the
    // head.
    let read = json!({"to": RECREATED});
    let add = json!({"to": CONTRACT_ADDR, "data": add_calldata(1)});
    let slots_and_hash = &format!("{slot} HEAD")[..];
    let (reads, without_hash) = (["CODE", slots_and_hash], ["CODE", slot]);
    let known = "HEAD HEADER ACCOUNT";
    let latest = &["TIP", known][..];
    let named = &["TIP", "BLOCK_HASH", known][..];
    for (method, params, block, state) in [
        ("eth_call", json!([read, "latest"]), latest, &reads[..]),
        ("eth_call", json!([read, "pending"]), latest, &without_hash),
        (
            "eth_call",
            json!([read, { "blockHash": hash }]),
            named,
            &reads,
        ),
        (
            "eth_estimateGas",
            json!([add, "latest"]),
            latest,
            &without_hash,
        ),
        (
            "eth_createAccessList",
            json!([read, "latest"]),
            latest,
            &reads,
        ),
        ("debug_traceCall", json!([read, "latest"]), latest, &reads),
    ] {
        let found = requests(method, params.clone()).await;
        let found = found.reads();
        let (first, rest) = found.split_at(block.len());
        assert_eq!(first, block, "{method} {params}");
        assert_eq!(rest, state, "{method} {params}");
    }

    // Replays read the whole block once, then only state: first what the block names, with its code.
    for (method, params, block) in [
        (
            "debug_traceTransaction",
            json!([tx]),
            vec!["TIP", "TX", whole],
        ),
        ("trace_transaction", json!([tx]), vec!["TIP", "TX", whole]),
        (
            "debug_traceBlockByNumber",
            json!(["latest"]),
            vec!["TIP", whole],
        ),
        (
            "debug_traceBlockByHash",
            json!([hash]),
            vec!["TIP", "BLOCK_HASH", whole],
        ),
        ("trace_block", json!(["latest"]), vec!["TIP", whole]),
        (
            "trace_filter",
            json!([{"fromBlock": "0x3"}]),
            vec!["TIP", whole],
        ),
        ("trace_filter", by_hash, vec!["TIP", "BLOCK_HASH", whole]),
    ] {
        let found = requests(method, params.clone()).await;
        let found = found.reads();
        let (first, state) = found.split_at(block.len());
        assert_eq!(first, block, "{method} {params}");
        assert_eq!(state[..2], ["ACCOUNT", "CODE"], "{method} {params}");
        let is_state = |read: &&str| ["ACCOUNT", "CODE", slot].contains(read);
        assert!(state.iter().all(is_state), "{method} {params}: {state:?}");
    }

    // Lookups that find nothing stop at the first request after the head.
    let server = server(recorder.space("chain/"), chain.id);
    let unknown = json!([B256::repeat_byte(9)]);
    for method in [
        "eth_getTransactionReceipt",
        "eth_getTransactionByHash",
        "eth_getRawTransactionByHash",
        "eth_getHeaderByHash",
        "eth_getBlockByHash",
    ] {
        let reply = call(&server, method, unknown.clone()).await;
        assert_eq!(reply.get("result"), Some(&Value::Null), "{method}: {reply}");
    }
    assert_eq!(
        recorder.take("chain/").reads(),
        [
            ["TIP", "TX"],
            ["TIP", "TX"],
            ["TIP", "TX"],
            ["TIP", "BLOCK_HASH"],
            ["TIP", "BLOCK_HASH"]
        ]
        .concat()
    );
}

/// A log query fails if one of its replies has no chain marker, whichever it is.
#[tokio::test(flavor = "multi_thread")]
async fn log_queries_need_the_marker_in_every_reply() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    chain
        .write(&space(&StoreClient::new(&url), "chain/"), 4)
        .await;
    let recorder = Recorder::new(&url);
    for (filter, reads) in log_filters(&chain) {
        // The first request is for the head.
        for unmarked in 1..=reads.len() {
            let mut sent = 0;
            recorder.unmark("chain/", move |_| {
                sent += 1;
                sent - 1 == unmarked
            });
            let server = server(recorder.space("chain/"), chain.id);
            let reply = call(&server, "eth_getLogs", json!([filter])).await;
            assert!(reply.get("error").is_some(), "{filter}: {reply}");
            let sent = recorder.take("chain/").requests.len();
            assert_eq!(sent, unmarked + 1, "{filter}");
        }
    }
}

/// The log queries of one client hold at most half of the log memory, however it asks for logs. A
/// call without a client has all of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_gets_half_of_the_log_memory() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    let space = space(&StoreClient::new(&url), "chain/");
    chain.write(&space, 4).await;

    // What the logs of block 3 take: a fixed size, their topics, and their data.
    let by_number = json!([{"fromBlock": "0x3"}]);
    let logs = call(
        &server(space.clone(), chain.id),
        "eth_getLogs",
        by_number.clone(),
    )
    .await;
    let held = |log: &Value| {
        let topics = log["topics"].as_array().unwrap().len();
        let data = (log["data"].as_str().unwrap().len() - 2) / 2;
        size_of::<Log>() + 32 * topics + data
    };
    let need: usize = logs["result"].as_array().unwrap().iter().map(held).sum();

    // One byte short of the half for a client.
    let reader = Reader::from_store(space, chain.id).with_log_memory(2 * need - 2);
    let server = RpcServer::new(reader, rules(), config());
    let client = IpAddr::from([10, 0, 0, 1]);
    let ask = async |method: &str, params: Value, from: Option<IpAddr>| {
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let request = request.to_string();
        let reply = match from {
            Some(ip) => server.handle_from(request.as_bytes(), ip).await,
            None => server.handle(request.as_bytes()).await,
        };
        serde_json::from_str::<Value>(&reply.unwrap()).unwrap()
    };
    let by_hash = json!([{ "blockHash": chain.blocks[3].hash }]);
    for params in [by_number.clone(), by_hash] {
        let reply = ask("eth_getLogs", params.clone(), None).await;
        assert_eq!(reply["result"], logs["result"], "{params}");
        let reply = ask("eth_getLogs", params.clone(), Some(client)).await;
        let message = format!("query returns more than {} bytes of logs", need - 1);
        let found = reply["error"]["message"].as_str().unwrap_or_default();
        assert!(found.starts_with(&message), "{params}: {reply}");
    }
    for from in [None, Some(client)] {
        let id = ask("eth_newFilter", by_number.clone(), from).await["result"].clone();
        let reply = ask("eth_getFilterChanges", json!([id]), from).await;
        match from {
            None => assert_eq!(reply["result"], logs["result"]),
            Some(_) => assert_eq!(reply["error"]["code"], -32005, "{reply}"),
        }
    }
}

/// Requests of log queries over 300 blocks, after the one for the head.
#[tokio::test(flavor = "multi_thread")]
async fn store_requests_of_log_queries() {
    const BUSY: Address = Address::repeat_byte(0xb1);
    const QUIET: Address = Address::repeat_byte(0xb2);
    const COMMON: B256 = B256::repeat_byte(0xc1);
    const SPARSE: B256 = B256::repeat_byte(0xc2);
    const RARE: B256 = B256::repeat_byte(0xc3);
    const ABSENT: B256 = B256::repeat_byte(0xc4);
    let blocks: Vec<_> = (0..300)
        .map(|number| {
            let log = |address, topics: &[B256]| {
                PrimitiveLog::new_unchecked(address, topics.to_vec(), Bytes::new())
            };
            let mut logs = vec![log(BUSY, &[COMMON])];
            if number % 10 == 0 {
                logs.push(log(BUSY, &[SPARSE]));
            }
            if number % 100 == 7 {
                logs.push(log(BUSY, &[COMMON, RARE]));
                logs.push(log(QUIET, &[COMMON]));
            }
            let header = Header {
                number,
                ..Header::default()
            };
            let tx = tx(TxType::Legacy, number, TxKind::Call(BOB), 0);
            block(header, vec![mined(tx, logs)], vec![])
        })
        .collect();
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    write(&space(&StoreClient::new(&url), "logs/"), &blocks).await;
    let recorder = Recorder::new(&url);
    let ask = async |filter: &Value, max_log_results| {
        let config = RpcConfig {
            max_log_results,
            ..config()
        };
        let reader = Reader::from_store(recorder.space("logs/"), chain_id());
        let server = RpcServer::new(reader, rules(), config);
        let reply = call(&server, "eth_getLogs", json!([filter])).await;
        let log = recorder.take("logs/");
        let reads: Vec<_> = log.reads().into_iter().map(str::to_owned).collect();
        assert_eq!(reads[0], "TIP");
        (reply, reads[1..].to_vec())
    };

    // The last column is the number of requests it takes to refuse one log fewer. A complete topic
    // list tells before any log is read, if the filter has no other topic.
    let (rows, list, both) = ("LOG_ADDRESS", "LOG_TOPIC", "LOG_ADDRESS LOG_TOPIC");
    for (address, topics, logs, expected, refused) in [
        // A quiet contract.
        (json!(QUIET), json!([]), 3, vec![rows], 1),
        (json!(QUIET), json!([COMMON]), 3, vec![both], 1),
        // A busy contract, with a rare topic, with one that it always has, and with one that has
        // more rows than are read at first, but fewer than the contract.
        (json!(BUSY), json!([]), 333, vec![rows], 1),
        (json!(BUSY), json!([null, RARE]), 3, vec![both, rows], 1),
        (json!(BUSY), json!([COMMON]), 303, vec![both, rows], 2),
        (json!(BUSY), json!([SPARSE]), 30, vec![both, list, rows], 2),
        // Topics alone. The first list names 303 rows, which are read with four requests.
        (
            json!([]),
            json!([COMMON]),
            306,
            vec![list, rows, rows, rows, rows],
            1,
        ),
        (json!([]), json!([COMMON, RARE]), 3, vec![list, rows], 2),
        // Nothing matches.
        (json!(BOB), json!([]), 0, vec![rows], 0),
        (json!([]), json!([ABSENT]), 0, vec![list], 0),
        (json!(BUSY), json!([null, ABSENT]), 0, vec![both], 0),
        (json!(QUIET), json!([null, RARE]), 0, vec![both], 0),
        // Everything.
        (json!([]), json!([]), 336, vec!["RECEIPTS"], 1),
    ] {
        let filter = json!({"fromBlock": "0x0", "address": address, "topics": topics});
        let (reply, reads) = ask(&filter, logs).await;
        let found = reply["result"].as_array().map(Vec::len);
        assert_eq!(found, Some(logs), "{filter}");
        assert_eq!(reads, expected, "{filter}");
        if logs > 0 {
            let (reply, reads) = ask(&filter, logs - 1).await;
            let message = format!("query returns more than {} logs", logs - 1);
            assert_eq!(reply["error"]["message"], message, "{filter}");
            assert_eq!(reads, expected[..refused], "{filter}");
        }
    }
}

/// Two blocks in which 130 contracts each emit one log with the topic [`WIDE`]. So its list names 260
/// rows, which are read with four requests of 65.
fn wide_blocks(count: u64) -> Vec<BlockRecord> {
    let contract = |n: u8| Address::repeat_byte(n);
    let logs = (0..130).map(|n| PrimitiveLog::new_unchecked(contract(n), vec![WIDE], Bytes::new()));
    let logs: Vec<_> = logs.collect();
    let blocks = (0..count).map(|number| {
        let header = Header {
            number,
            ..Header::default()
        };
        let tx = tx(TxType::Legacy, number, TxKind::Call(BOB), 0);
        block(header, vec![mined(tx, logs.clone())], vec![])
    });
    blocks.collect()
}

const WIDE: B256 = B256::repeat_byte(0xe1);

/// The block and the index of each log.
fn places(logs: &[Log]) -> Vec<(u64, u64)> {
    let place = |log: &Log| (log.block_number.unwrap(), log.log_index.unwrap());
    logs.iter().map(place).collect()
}

fn wide_places() -> Vec<(u64, u64)> {
    let blocks = 0..2;
    blocks.flat_map(|n| (0..130).map(move |i| (n, i))).collect()
}

/// Many rows are read with a few requests at once, and few rows with one. A query has at most four of
/// them, and at most an eighth of the reads that are allowed.
#[tokio::test(flavor = "multi_thread")]
async fn many_log_rows_are_read_with_a_few_requests() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    write(&space(&StoreClient::new(&url), "wide/"), &wide_blocks(2)).await;
    let recorder = Recorder::new(&url);
    let reader = Reader::from_store(recorder.space("wide/"), chain_id());
    for (contracts, reads, requests) in [
        (32, 128, 1),
        (33, 128, 2),
        (130, 1_000, 4),
        (130, 128, 4),
        (130, 16, 2),
        (130, 15, 1),
        (130, 1, 1),
    ] {
        // The addresses are too many to look up. So the list is read, and joined with them.
        let addresses = (0..=u8::MAX).filter(|n| *n < contracts || *n >= 130);
        let more = (0u64..1_000).map(|n| Address::left_padding_from(&(n + 1).to_be_bytes()));
        let addresses: Vec<_> = addresses.map(Address::repeat_byte).chain(more).collect();
        let filter = Filter::new().event_signature(WIDE).address(addresses);
        let reader = reader.clone().with_read_concurrency(reads);
        let logs = reader.get_logs(&filter, 0, 1).await.unwrap();
        assert_eq!(logs.len(), 2 * usize::from(contracts));
        let log = recorder.take("wide/");
        let mut expected = vec!["TIP", "LOG_TOPIC"];
        expected.extend(vec!["LOG_ADDRESS"; requests]);
        assert_eq!(
            log.reads(),
            expected,
            "{contracts} contracts, {reads} reads"
        );
    }
}

/// The logs of each request are taken as they arrive, whatever the others do, and are in chain order
/// in the end.
#[tokio::test(flavor = "multi_thread")]
async fn log_rows_arrive_in_any_order() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    write(&space(&StoreClient::new(&url), "wide/"), &wide_blocks(2)).await;
    let recorder = Recorder::new(&url);
    let reader = Reader::from_store(recorder.space("wide/"), chain_id());
    let filter = Filter::new().event_signature(WIDE);
    let ask = || {
        let (reader, filter) = (reader.clone(), filter.clone());
        tokio::spawn(async move { reader.get_logs(&filter, 0, 1).await })
    };
    let four_reads = async || {
        let rows = |log: &common::Log| log.reads().iter().filter(|r| **r == "LOG_ADDRESS").count();
        recorder
            .until("wide/", "four requests at once", |log| rows(log) == 4)
            .await;
    };

    // While all are held, a query holds only its list.
    let gate = recorder.hold("wide/", |request| request.reads == "LOG_ADDRESS");
    let query = ask();
    four_reads().await;
    let list = reader.log_memory_used();
    assert!(list > 0);
    gate.close();
    assert_eq!(places(&query.await.unwrap().unwrap()), wide_places());
    recorder.take("wide/");

    // The first request has the first logs, and is answered last.
    let mut first = true;
    let gate = recorder.hold("wide/", move |request| {
        request.reads == "LOG_ADDRESS" && std::mem::take(&mut first)
    });
    let query = ask();
    four_reads().await;
    let others = 195 * (size_of::<Log>() + 32);
    until("the logs of the other three", async || {
        reader.log_memory_used() == list + others
    })
    .await;
    gate.close();
    assert_eq!(places(&query.await.unwrap().unwrap()), wide_places());
    assert_eq!(reader.log_memory_used(), 0);
}

/// If one of the requests for rows fails, or the query is given up, the others end too. Nothing is
/// held after that, neither memory nor the right to read.
#[tokio::test(flavor = "multi_thread")]
async fn requests_for_log_rows_end_together() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    write(&space(&StoreClient::new(&url), "wide/"), &wide_blocks(2)).await;
    let recorder = Recorder::new(&url);
    let filter = Filter::new().event_signature(WIDE);
    // Two for each query, so eight queries have them all.
    let reader = Reader::from_store(recorder.space("wide/"), chain_id()).with_read_concurrency(16);
    let is_row = |request: &common::StoreRequest| request.reads == "LOG_ADDRESS";
    let works = async |reader: &Reader| {
        recorder.stall("wide/", |_| false);
        recorder.refuse("wide/", |_| false);
        assert_eq!(reader.log_memory_used(), 0);
        // All at once, so most wait for others to end.
        let queries = (0..32).map(|_| reader.get_logs(&filter, 0, 1));
        for logs in join_all(queries).await {
            assert_eq!(places(&logs.unwrap()), wide_places());
        }
        recorder.take("wide/");
    };

    // Of the two requests of each query, one gets no answer and one is refused.
    for _ in 0..8 {
        let (mut stalled, mut refused) = (0, 0);
        recorder.stall("wide/", move |request| {
            stalled += usize::from(is_row(request));
            is_row(request) && stalled == 1
        });
        recorder.refuse("wide/", move |request| {
            refused += usize::from(is_row(request));
            is_row(request) && refused == 1
        });
        let err = reader.get_logs(&filter, 0, 1).await.unwrap_err();
        assert!(matches!(err, ReadError::Store(_)), "{err}");
        assert!(!err.to_string().contains("timed out"), "{err}");
    }
    works(&reader).await;

    // One request without an answer is enough to miss the deadline.
    let mut stalled = 0;
    recorder.stall("wide/", move |request| {
        stalled += usize::from(is_row(request));
        is_row(request) && stalled == 2
    });
    let hasty = reader.clone().with_read_timeout(Duration::from_secs(1));
    let err = hasty.get_logs(&filter, 0, 1).await.unwrap_err();
    assert!(err.to_string().contains("get_many timed out"), "{err}");
    works(&reader).await;

    // Eight queries that wait for rows are dropped.
    recorder.stall("wide/", is_row);
    let queries = (0..8).map(|_| {
        let (reader, filter) = (reader.clone(), filter.clone());
        tokio::spawn(async move { reader.get_logs(&filter, 0, 1).await })
    });
    let queries: Vec<_> = queries.collect();
    recorder
        .until("wide/", "every read is taken", |log| {
            log.requests
                .iter()
                .filter(|request| is_row(request))
                .count()
                == 16
        })
        .await;
    assert!(reader.log_memory_used() > 0);
    for query in queries {
        query.abort();
        assert!(query.await.unwrap_err().is_cancelled());
    }
    works(&reader).await;
}

/// All requests for rows are at the head that the query started with, also if a block is published
/// before any of them, and each one checks the chain marker.
#[tokio::test(flavor = "multi_thread")]
async fn requests_for_log_rows_have_one_head() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let (client, recorder) = (&StoreClient::new(&url), &Recorder::new(&url));
    let blocks = wide_blocks(3);
    // The head, the list, and the rows.
    for k in 1..=6 {
        let prefix = &format!("wide-{k}/");
        let writer = write(&space(client, prefix), &blocks[..2]).await;
        let mut third = StoreWriteBatch::new();
        let block = prepare(&blocks[2], &StateDiff::default());
        writer.stage_block_atomic(&block, &mut third).unwrap();
        recorder.write_before(prefix, k, vec![third]);

        let server = server(recorder.space(prefix), chain_id());
        let filter = json!([{"fromBlock": "0x0", "topics": [WIDE]}]);
        let reply = call(&server, "eth_getLogs", filter.clone()).await;
        let logs: Vec<Log> = serde_json::from_value(reply["result"].clone()).unwrap();
        let expected = if k == 1 { 390 } else { 260 };
        assert_eq!(logs.len(), expected, "k = {k}");
        let requests = recorder.take(prefix).requests;
        assert_eq!(requests.len(), 6);
        let at = requests[1].min_sequence;
        assert!(at.is_some());
        assert!(
            requests[1..].iter().all(|r| r.min_sequence == at),
            "k = {k}"
        );

        // Without a marker in the reply to request k, the query fails.
        let mut sent = 0;
        recorder.unmark(prefix, move |_| {
            sent += 1;
            sent == k
        });
        let reply = call(&server, "eth_getLogs", filter).await;
        assert!(k == 1 || reply.get("error").is_some(), "k = {k}: {reply}");
    }
}
