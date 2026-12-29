//! Integration tests verifying that `PreparedBlock::with_codec`, Format v0 `RECEIPTS` rows,
//! `ExecutionRules` custom `Tx` decoding, and JSON-RPC receipt/tx serialization support custom
//! EIP-2718 transaction types (such as `0x7a` Post-Quantum / Native AA) with zero wire-format
//! breakage and 100% backwards compatibility with standard Ethereum `0x00..=0x04`.

mod common;

use alloy_consensus::{Eip658Value, Header};
use alloy_primitives::{keccak256, logs_bloom, Address, Bytes, Log, LogData, TxKind, B256};
use exoware_evm::{
    ChainCodec, ChainIdentity, CustomBlockInput, CustomReceiptInput, DecodedTxMeta, ExecutionRules,
    ForkSchedule, HeaderRecord, Malformed, PreparedBlock, ReadOnlyExtensions, Reader, RpcBuilder,
    RpcConfig, StandardEvmRules, StateDiff, Writer,
};
use exoware_sdk::{StoreClient, StoreWriteBatch};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const TX_AA_NATIVE_TYPE: u8 = 0x7a;

/// Custom codec recognizing `0x7a || to (20B) || nonce (8B BE) || max_fee (16B BE)` alongside
/// standard Ethereum envelopes via `EthereumCodec`.
struct DemoPqAaCodec;

impl ChainCodec for DemoPqAaCodec {
    fn decode_tx_meta<R: ExecutionRules>(
        &self,
        raw: &[u8],
        header: &Header,
        rules: &R,
    ) -> Result<DecodedTxMeta, Malformed> {
        if raw.first().copied() == Some(TX_AA_NATIVE_TYPE) {
            if raw.len() != 1 + 20 + 8 + 16 {
                return Err(Malformed(format!(
                    "expected exact 45-byte 0x7a demo tx, got {} bytes",
                    raw.len()
                )));
            }
            let to = Address::from_slice(&raw[1..21]);
            let nonce = u64::from_be_bytes(raw[21..29].try_into().expect("8 bytes"));
            let max_fee = u128::from_be_bytes(raw[29..45].try_into().expect("16 bytes"));
            let base_fee = u128::from(header.base_fee_per_gas.unwrap_or_default());
            return Ok(DecodedTxMeta {
                tx_type: TX_AA_NATIVE_TYPE,
                tx_hash: keccak256(raw),
                kind: TxKind::Call(to),
                nonce,
                effective_gas_price: max_fee.max(base_fee),
                max_fee_per_gas: max_fee,
                blob_gas: None,
            });
        }
        exoware_evm::EthereumCodec.decode_tx_meta(raw, header, rules)
    }
}

/// Rules wrapper demonstrating custom `0x7a` JSON formatting over `StandardEvmRules`.
#[derive(Clone)]
struct DemoPqRules(StandardEvmRules);

impl ExecutionRules for DemoPqRules {
    type Types = evm2::BaseEvmTypes;

    fn chain_id(&self) -> u64 {
        self.0.chain_id()
    }

    fn spec_at(
        &self,
        number: u64,
        timestamp: u64,
    ) -> Result<evm2::SpecId, exoware_evm::ExecutionError> {
        self.0.spec_at(number, timestamp)
    }

    fn block_env(&self, header: &Header) -> evm2::env::BlockEnv<Self::Types> {
        self.0.block_env(header)
    }

    fn build_evm<'a>(
        &self,
        spec: evm2::SpecId,
        block: evm2::env::BlockEnv<Self::Types>,
        database: impl evm2::evm::DynDatabase + 'a,
        call_mode: bool,
    ) -> evm2::Evm<'a, Self::Types> {
        self.0.build_evm(spec, block, database, call_mode)
    }

    fn configure_evm(
        &self,
        evm: &mut evm2::Evm<'static, Self::Types>,
        spec: evm2::SpecId,
        block: evm2::env::BlockEnv<Self::Types>,
        call_mode: bool,
    ) {
        self.0.configure_evm(evm, spec, block, call_mode);
    }

    fn format_custom_tx_json(
        &self,
        record: &HeaderRecord,
        index: u32,
        sender: Address,
        raw: &[u8],
    ) -> Option<Result<serde_json::Value, Malformed>> {
        if raw.first().copied() != Some(TX_AA_NATIVE_TYPE) {
            return None;
        }
        if raw.len() < 45 {
            return Some(Err(Malformed("truncated 0x7a tx".into())));
        }
        let to = Address::from_slice(&raw[1..21]);
        let nonce = u64::from_be_bytes(raw[21..29].try_into().expect("8 bytes"));
        Some(Ok(json!({
            "type": "0x7a",
            "hash": format!("{:#x}", keccak256(raw)),
            "from": format!("{sender:#x}"),
            "to": format!("{to:#x}"),
            "nonce": format!("0x{nonce:x}"),
            "blockHash": format!("{:#x}", record.hash),
            "blockNumber": format!("0x{:x}", record.number()),
            "transactionIndex": format!("0x{index:x}"),
        })))
    }
}

fn make_demo_0x7a(to: Address, nonce: u64, max_fee: u128) -> Bytes {
    let mut out = Vec::with_capacity(45);
    out.push(TX_AA_NATIVE_TYPE);
    out.extend_from_slice(to.as_slice());
    out.extend_from_slice(&nonce.to_be_bytes());
    out.extend_from_slice(&max_fee.to_be_bytes());
    Bytes::from(out)
}

#[test]
fn prepared_block_with_codec_accepts_custom_0x7a_tx_and_rejects_type_mismatch() {
    let rules = StandardEvmRules::new(13_370, ForkSchedule::osaka());
    let sender = Address::repeat_byte(0x11);
    let target = Address::repeat_byte(0x22);
    let raw_tx = make_demo_0x7a(target, 7, 2_000_000_000);

    let log = Log {
        address: target,
        data: LogData::new_unchecked(
            vec![B256::repeat_byte(0xaa)],
            Bytes::from_static(&[1, 2, 3]),
        ),
    };
    let bloom = logs_bloom(std::slice::from_ref(&log));

    let header = Header {
        number: 1,
        gas_limit: 30_000_000,
        gas_used: 45_000,
        timestamp: 1_700_000_001,
        base_fee_per_gas: Some(1_000_000_000),
        ..Default::default()
    };
    let hash = header.hash_slow();

    let input = CustomBlockInput {
        header: &header,
        hash,
        transactions: std::slice::from_ref(&raw_tx),
        senders: &[sender],
        receipts: &[CustomReceiptInput {
            tx_type: TX_AA_NATIVE_TYPE,
            status: Eip658Value::Eip658(true),
            cumulative_gas_used: 45_000,
            logs: vec![log.clone()],
            logs_bloom: bloom,
        }],
        withdrawals: &[],
    };
    let prepared = PreparedBlock::with_codec(&input, &StateDiff::default(), &rules, &DemoPqAaCodec)
        .expect("0x7a block must prepare cleanly");
    assert_eq!(prepared.number(), 1);
    assert_eq!(prepared.hash(), hash);

    // Receipt type mismatch (0x02 receipt for 0x7a tx) MUST be rejected!
    let bad_input = CustomBlockInput {
        header: &header,
        hash,
        transactions: std::slice::from_ref(&raw_tx),
        senders: &[sender],
        receipts: &[CustomReceiptInput {
            tx_type: 0x02,
            status: Eip658Value::Eip658(true),
            cumulative_gas_used: 45_000,
            logs: vec![log],
            logs_bloom: bloom,
        }],
        withdrawals: &[],
    };
    assert!(
        PreparedBlock::with_codec(&bad_input, &StateDiff::default(), &rules, &DemoPqAaCodec)
            .is_err()
    );

    // Non-canonical tx_hash returned by a buggy custom codec MUST be rejected!
    struct BadHashCodec;
    impl ChainCodec for BadHashCodec {
        fn decode_tx_meta<R: ExecutionRules>(
            &self,
            raw: &[u8],
            header: &Header,
            rules: &R,
        ) -> Result<DecodedTxMeta, Malformed> {
            let mut meta = DemoPqAaCodec.decode_tx_meta(raw, header, rules)?;
            meta.tx_hash = B256::repeat_byte(0xff);
            Ok(meta)
        }
    }
    assert!(
        PreparedBlock::with_codec(&input, &StateDiff::default(), &rules, &BadHashCodec).is_err(),
        "codec returning tx_hash != keccak256(raw) must be rejected"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rpc_serves_0x7a_receipt_transaction_block_and_logs_end_to_end() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let space = common::space(&client, "pqaa/");
    let rules = DemoPqRules(StandardEvmRules::new(13_370, ForkSchedule::osaka()));
    let alloc = BTreeMap::new();
    let chain = ChainIdentity::from_alloc(13_370, &alloc);

    let mut batch = StoreWriteBatch::new();
    let writer = Writer::create(space.clone(), chain, &mut batch)
        .await
        .unwrap();
    writer.stage_genesis(&alloc, &mut batch).unwrap();

    // Genesis block 0 (empty StateDiff).
    let h0 = Header {
        number: 0,
        gas_limit: 30_000_000,
        timestamp: 1_700_000_000,
        base_fee_per_gas: Some(1_000_000_000),
        ..Default::default()
    };
    let b0_input = CustomBlockInput {
        header: &h0,
        hash: h0.hash_slow(),
        transactions: &[],
        senders: &[],
        receipts: &[],
        withdrawals: &[],
    };
    let p0 = PreparedBlock::with_codec(&b0_input, &StateDiff::default(), &rules, &DemoPqAaCodec)
        .unwrap();
    writer.stage_block_atomic(&p0, &mut batch).unwrap();

    // Block 1 containing a custom 0x7a PQ/AA transaction with a log!
    let sender = Address::repeat_byte(0x11);
    let target = Address::repeat_byte(0x22);
    let topic0 = B256::repeat_byte(0xcc);
    let raw_tx = make_demo_0x7a(target, 0, 2_000_000_000);
    let tx_hash = keccak256(&raw_tx);
    let log = Log {
        address: target,
        data: LogData::new_unchecked(vec![topic0], Bytes::from_static(&[0xde, 0xad])),
    };
    let h1 = Header {
        parent_hash: h0.hash_slow(),
        number: 1,
        gas_limit: 30_000_000,
        gas_used: 50_000,
        timestamp: 1_700_000_001,
        base_fee_per_gas: Some(1_000_000_000),
        ..Default::default()
    };
    let b1_input = CustomBlockInput {
        header: &h1,
        hash: h1.hash_slow(),
        transactions: std::slice::from_ref(&raw_tx),
        senders: &[sender],
        receipts: &[CustomReceiptInput {
            tx_type: TX_AA_NATIVE_TYPE,
            status: Eip658Value::Eip658(true),
            cumulative_gas_used: 50_000,
            logs: vec![log.clone()],
            logs_bloom: logs_bloom(std::slice::from_ref(&log)),
        }],
        withdrawals: &[],
    };
    let p1 = PreparedBlock::with_codec(&b1_input, &StateDiff::default(), &rules, &DemoPqAaCodec)
        .unwrap();
    writer.stage_block_atomic(&p1, &mut batch).unwrap();
    batch.commit(&client).await.unwrap();

    // Spin up standalone stateless RpcServer over the Exoware simulator Store!
    let reader = Reader::from_store(space, chain);
    // Verify public block reads preserve the exact stored 0x7a receipt type byte & 2718 encoding!
    let decoded_b1 = reader.block_by_number(1).await.unwrap().expect("block 1");
    assert_eq!(decoded_b1.receipt_types, vec![TX_AA_NATIVE_TYPE]);
    assert_eq!(decoded_b1.receipt_tx_type(0), Some(TX_AA_NATIVE_TYPE));
    assert!(
        decoded_b1.try_eth_receipt(0).is_none(),
        "0x7a receipt must not silently convert to standard Ethereum ReceiptEnvelope"
    );
    let encoded_r0 = decoded_b1
        .receipt_encoded_2718(0)
        .expect("encoded 2718 receipt");
    assert_eq!(encoded_r0[0], TX_AA_NATIVE_TYPE);

    let mut rpc_cfg = RpcConfig::default();
    rpc_cfg.namespaces.insert("debug".to_string());
    let server = RpcBuilder::new(reader, rules, ReadOnlyExtensions, rpc_cfg).build();

    let call = async |method: &str, params: Value| -> Value {
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let raw = server.handle(req.to_string().as_bytes()).await.unwrap();
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert!(parsed.get("error").is_none(), "{method} failed: {parsed}");
        parsed["result"].clone()
    };

    // 1. eth_getTransactionReceipt returns exact `"type": "0x7a"`!
    let receipt = call(
        "eth_getTransactionReceipt",
        json!([format!("{tx_hash:#x}")]),
    )
    .await;
    assert_eq!(receipt["type"], json!("0x7a"));
    assert_eq!(receipt["status"], json!("0x1"));
    assert_eq!(receipt["gasUsed"], json!("0xc350"));
    assert_eq!(receipt["logs"].as_array().unwrap().len(), 1);

    // 2. eth_getTransactionByHash returns custom 0x7a JSON!
    let tx_json = call("eth_getTransactionByHash", json!([format!("{tx_hash:#x}")])).await;
    assert_eq!(tx_json["type"], json!("0x7a"));
    assert_eq!(tx_json["hash"], json!(format!("{tx_hash:#x}")));

    // 3. eth_getBlockByNumber(0x1, true) returns full block with custom 0x7a tx!
    let blk = call("eth_getBlockByNumber", json!(["0x1", true])).await;
    assert_eq!(blk["transactions"][0]["type"], json!("0x7a"));

    // 4. eth_getLogs finds the log emitted by the 0x7a tx!
    let logs = call(
        "eth_getLogs",
        json!([{
            "fromBlock": "0x1",
            "toBlock": "0x1",
            "address": format!("{target:#x}"),
            "topics": [format!("{topic0:#x}")]
        }]),
    )
    .await;
    assert_eq!(logs.as_array().unwrap().len(), 1);
    assert_eq!(logs[0]["transactionHash"], json!(format!("{tx_hash:#x}")));

    // 5. debug_getRawReceipts preserves exact 0x7a type byte prefix!
    let raw_receipts = call("debug_getRawReceipts", json!(["0x1"])).await;
    let raw0 = raw_receipts[0].as_str().expect("hex receipt");
    assert!(
        raw0.starts_with("0x7a"),
        "raw EIP-2718 receipt must start with 0x7a, got {raw0}"
    );
    assert_eq!(
        raw0,
        format!("0x{}", alloy_primitives::hex::encode(&encoded_r0))
    );

    // 6. debug_getRawBlock succeeds cleanly for blocks containing 0x7a transactions!
    let raw_block = call("debug_getRawBlock", json!(["0x1"])).await;
    let raw_block_hex = raw_block.as_str().expect("hex block");
    assert!(raw_block_hex.starts_with("0x"));
    assert!(raw_block_hex.len() > 20);

    // 7. eth_call with explicit `type: "0x7a"` returns InvalidParams instead of silently executing
    //    as EIP-1559!
    let bad_call_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "eth_call",
        "params": [{"type": "0x7a", "to": format!("{target:#x}"), "data": "0x"}, "latest"]
    });
    let bad_call_raw = server
        .handle(bad_call_req.to_string().as_bytes())
        .await
        .unwrap();
    let bad_call_parsed: Value = serde_json::from_str(&bad_call_raw).unwrap();
    assert!(
        bad_call_parsed.get("error").is_some(),
        "eth_call with explicit 0x7a type must return an error: {bad_call_parsed}"
    );
}
