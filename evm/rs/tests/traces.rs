//! Traces of mined transactions and of calls, over RPC and with an `Executor`.

mod common;

use alloy_primitives::{bytes, keccak256, Address, Bytes, B256, U256};
use alloy_rpc_types_eth::TransactionRequest;
use alloy_rpc_types_trace::geth::{
    CallConfig, GethDebugTracingCallOptions, GethDebugTracingOptions, GethTrace, TraceResult,
};
use alloy_signer_local::PrivateKeySigner;
use common::{
    builder, call, config, execute_block_directly, prepare, rules, sign_tx, space, CHAIN_ID,
};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, InMemoryDB},
};
use exoware_evm::{
    BlockRecord, ChainIdentity, ExecutionError, Executor, GenesisAccount, Reader, RpcConfig,
    StandardEvmRules, StateDiff, Writer,
};
use exoware_sdk::{PrefixedStoreClient, StoreClient, StoreWriteBatch};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const PREFIX: &str = "chain/";
/// Reads as many slots as its input says, one after the other, and emits a log.
const READER: Address = Address::repeat_byte(0x4e);
/// Sets slot 0, which has a value, to zero.
const CLEARER: Address = Address::repeat_byte(0xc1);
/// Gas limits of the transactions.
const GAS: [u64; 4] = [2_000_000, 21_000, 100_000, 100_000];
const READS: u64 = 200;
/// The error of a trace that has no room.
const TOO_LARGE: &str = "trace exceeds the response size limit";

/// Publishes a genesis block, and one with four transactions: a call of [`READER`] with many reads and a
/// long input, a transfer, a call with one read, and a call of [`CLEARER`].
async fn publish(space: &PrefixedStoreClient) -> (ChainIdentity, BlockRecord) {
    let signer = PrivateKeySigner::from_bytes(&B256::repeat_byte(1)).unwrap();
    let account = |balance: u128, code: Bytes, slot: u64| GenesisAccount {
        balance: U256::from(balance),
        code,
        storage: BTreeMap::from([(U256::ZERO, U256::from(slot))]),
        ..GenesisAccount::default()
    };
    let alloc = BTreeMap::from([
        (
            signer.address(),
            account(10_000_000_000_000_000_000, Bytes::new(), 0),
        ),
        (
            READER,
            account(0, bytes!("5f5b80545060010180" "5f3511600157" "5f5fa000"), 0),
        ),
        (CLEARER, account(0, bytes!("5f5f5500"), 5)),
    ]);
    let mut db = InMemoryDB::default();
    for (address, account) in &alloc {
        let code = Bytecode::from_stored(account.code.clone());
        let hash = keccak256(&account.code);
        let info = AccountInfo::new(account.balance, 0, hash, Some(code.clone()));
        db.insert_account_info(address, info);
        db.cache.contracts.insert(hash, code);
        for (slot, value) in &account.storage {
            db.insert_account_storage(address, slot, value);
        }
    }

    let id = ChainIdentity::from_alloc(CHAIN_ID, &alloc);
    let mut batch = StoreWriteBatch::new();
    let writer = Writer::create(space.clone(), id, &mut batch).await.unwrap();
    writer.stage_genesis(&alloc, &mut batch).unwrap();
    let mut execute = |number, parent, txs: &[_]| {
        let (time, miner) = (1_700_000_000 + number, Address::ZERO);
        execute_block_directly(&rules(), &mut db, number, parent, time, miner, 7, txs)
    };
    let (genesis, ..) = execute(0, B256::ZERO, &[]);
    let long = [word(READS).to_vec(), vec![1; 3_000]].concat();
    let txs = [
        (READER, Bytes::from(long)),
        (Address::repeat_byte(0xb0), Bytes::new()),
        (READER, word(1)),
        (CLEARER, Bytes::new()),
    ];
    let txs = (0..).zip(txs).map(|(nonce, (to, input))| {
        let gas = GAS[nonce as usize];
        sign_tx(&signer, nonce, to, U256::ZERO, input, gas, 1_000, 1)
    });
    let (block, diff, ..) = execute(1, genesis.hash, &txs.collect::<Vec<_>>());
    for (block, diff) in [(&genesis, &StateDiff::default()), (&block, &diff)] {
        let block = prepare(block, diff);
        writer.stage_block_atomic(&block, &mut batch).unwrap();
    }
    batch.commit(space.client()).await.unwrap();
    (id, block)
}

fn word(value: u64) -> Bytes {
    U256::from(value).to_be_bytes::<32>().into()
}

fn tx(block: &BlockRecord, index: usize) -> B256 {
    keccak256(&block.transactions[index])
}

fn executor(space: &PrefixedStoreClient, id: ChainIdentity) -> Executor<StandardEvmRules> {
    Executor::new(Reader::from_store(space.clone(), id), rules())
}

/// The trace of transaction `index` in the traces of its block.
fn traced(traces: &[TraceResult], index: usize) -> &GethTrace {
    match &traces[index] {
        TraceResult::Success { result, .. } => result,
        TraceResult::Error { error, .. } => panic!("transaction {index}: {error}"),
    }
}

/// The index of a log is that in its block, as in its receipt, whatever became of the traces before it.
/// A call that is not in a block starts at 0.
#[tokio::test(flavor = "multi_thread")]
async fn logs_have_their_index_in_the_block() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let space = space(&StoreClient::new(&url), PREFIX);
    let (id, block) = publish(&space).await;
    let server = builder(space.clone(), id, config()).build();
    let config_of_calls = json!({"withLog": true});
    let calls = json!({"tracer": "callTracer", "tracerConfig": config_of_calls});
    let mux = json!({"tracer": "muxTracer", "tracerConfig": {"callTracer": config_of_calls}});
    for (index, expected) in [(0, "0x0"), (2, "0x1")] {
        let hash = tx(&block, index);
        let receipt = call(&server, "eth_getTransactionReceipt", json!([hash])).await;
        assert_eq!(receipt["result"]["logs"][0]["logIndex"], expected);
        let reply = call(&server, "debug_traceTransaction", json!([hash, calls])).await;
        assert_eq!(reply["result"]["logs"][0]["index"], expected, "{index}");
        let reply = call(&server, "debug_traceTransaction", json!([hash, mux])).await;
        let logs = &reply["result"]["callTracer"]["logs"];
        assert_eq!(logs[0]["index"], expected, "{index}");
        for (method, name) in [
            ("debug_traceBlockByNumber", json!("0x1")),
            ("debug_traceBlockByHash", json!(block.hash)),
        ] {
            let reply = call(&server, method, json!([name, calls])).await;
            let logs = &reply["result"][index]["result"]["logs"];
            assert_eq!(logs[0]["index"], expected, "{method}: {index}");
        }

        let options = GethDebugTracingOptions::call_tracer(CallConfig::default().with_log());
        let executor = executor(&space, id);
        let trace = executor.trace_transaction(hash, options.clone()).await;
        let traces = executor.trace_block_geth(block.clone(), options).await;
        for trace in [&trace.unwrap(), traced(&traces.unwrap(), index)] {
            assert_eq!(json!(trace)["logs"][0]["index"], expected, "{index}");
        }
    }
    let request = json!({"to": READER, "data": word(1)});
    let reply = call(
        &server,
        "debug_traceCall",
        json!([request, "latest", calls]),
    )
    .await;
    assert_eq!(reply["result"]["logs"][0]["index"], "0x0", "{reply}");

    // The reply has no room for the long input of the first transaction.
    let small = RpcConfig {
        max_response_bytes: 4_096,
        ..config()
    };
    let server = builder(space, id, small).build();
    let reply = call(&server, "debug_traceBlockByNumber", json!(["0x1", calls])).await;
    assert_eq!(reply["result"][0]["error"], TOO_LARGE, "{reply}");
    let logs = &reply["result"][2]["result"]["logs"];
    assert_eq!(logs[0]["index"], "0x1", "{reply}");
}

/// The gas of a Parity trace is that of its frame. So what a transaction pays before its first frame is
/// in neither number, and a refund does not lower the gas used.
#[tokio::test(flavor = "multi_thread")]
async fn parity_traces_have_the_gas_of_their_frame() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let space = space(&StoreClient::new(&url), PREFIX);
    let (id, block) = publish(&space).await;
    let server = builder(space.clone(), id, config()).build();

    // Each transaction pays 21,000 before its frame, and the input of one read 140 for 31 zeros and a
    // one. Then the read takes 2,100 for the slot, 36 for the rest of the loop, and 381 for the log.
    // Clearing a slot takes 5,000, and 4 for what comes before it. It gives back 4,800.
    let expected = [
        (1, GAS[1] - 21_000, 0),
        (2, GAS[2] - 21_140, 2_517),
        (3, GAS[3] - 21_000, 5_004),
    ];
    for (index, paid) in [
        (1, 21_000),
        (2, 21_140 + 2_517),
        (3, 21_000 + 5_004 - 4_800),
    ] {
        assert_eq!(block.gas_used(index), Some(paid));
    }

    let of_block = call(&server, "trace_block", json!(["0x1"])).await;
    let range = json!([{"fromBlock": "0x1", "toBlock": "0x1"}]);
    let filtered = call(&server, "trace_filter", range).await;
    let traces = executor(&space, id).trace_block_parity(block.clone()).await;
    let traces = json!(traces.unwrap());
    for (index, gas, used) in expected {
        let hash = json!([tx(&block, index)]);
        let one = call(&server, "trace_transaction", hash).await;
        for (what, trace) in [
            ("transaction", &one["result"][0]),
            ("block", &of_block["result"][index]),
            ("filter", &filtered["result"][index]),
            ("executor", &traces[index]),
        ] {
            let what = format!("{what}, transaction {index}: {trace}");
            assert_eq!(trace["action"]["gas"], json!(U256::from(gas)), "{what}");
            assert_eq!(
                trace["result"]["gasUsed"],
                json!(U256::from(used)),
                "{what}"
            );
        }
    }
}

/// A trace that is too large is an error for its transaction only, in a block that an `Executor` traces
/// as in one over RPC. A trace is never shorter than the caller asked for without an error.
#[tokio::test(flavor = "multi_thread")]
async fn one_large_trace_does_not_fail_the_block() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let space = space(&StoreClient::new(&url), PREFIX);
    let (id, block) = publish(&space).await;
    let without_stack = json!({"disableStack": true});
    for (options, bytes) in [
        // The steps have no room.
        (json!({}), 100_000),
        // The steps do, but not the copies of the slots that they read.
        (without_stack.clone(), 1_000_000),
        (json!({"disableStack": true, "limit": 0}), 1_000_000),
        (json!({"disableStack": true, "limit": 2_000_000}), 1_000_000),
    ] {
        let parsed: GethDebugTracingOptions = serde_json::from_value(options.clone()).unwrap();
        let executor = executor(&space, id).with_max_trace_bytes(bytes);
        let traces = executor.trace_block_geth(block.clone(), parsed.clone());
        let traces = traces.await.unwrap();
        let TraceResult::Error { error, tx_hash } = &traces[0] else {
            panic!("{options}: the first trace fits");
        };
        assert_eq!((error.as_str(), *tx_hash), (TOO_LARGE, Some(tx(&block, 0))));
        assert_eq!(traces.len(), 4);
        for index in 1..4 {
            traced(&traces, index);
        }

        let refused = |trace: Result<GethTrace, ExecutionError>| match trace {
            Err(ExecutionError::Execution(error)) => assert_eq!(error, TOO_LARGE, "{options}"),
            other => panic!("{options}: {other:?}"),
        };
        refused(
            executor
                .trace_transaction(tx(&block, 0), parsed.clone())
                .await,
        );
        let request = TransactionRequest::default()
            .to(READER)
            .input(word(READS).into());
        let of_call = GethDebugTracingCallOptions::new(parsed);
        refused(executor.trace_call(request, 1, of_call).await);

        let config = RpcConfig {
            max_response_bytes: bytes,
            ..config()
        };
        let server = builder(space.clone(), id, config).build();
        let reply = call(&server, "debug_traceBlockByNumber", json!(["0x1", options])).await;
        assert_eq!(reply["result"][0]["error"], TOO_LARGE, "{options}");
        for index in 1..4 {
            let trace = &reply["result"][index]["result"];
            assert_eq!(*trace, json!(traced(&traces, index)), "{options}: {index}");
        }
    }

    // A caller that asks for less gets that.
    let options = json!({"disableStack": true, "limit": 1_000});
    let options = serde_json::from_value(options).unwrap();
    let executor = executor(&space, id).with_max_trace_bytes(1_000_000);
    let trace = executor.trace_transaction(tx(&block, 0), options).await;
    let GethTrace::Default(trace) = trace.unwrap() else {
        panic!("another tracer");
    };
    assert!((2..30).contains(&trace.struct_logs.len()));
}

/// An `Executor` ends a trace at the timeout of its options, and refuses one that it cannot read.
#[tokio::test(flavor = "multi_thread")]
async fn an_executor_honors_the_timeout_of_a_tracer() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let space = space(&StoreClient::new(&url), PREFIX);
    let (id, block) = publish(&space).await;
    let executor = executor(&space, id);
    for (timeout, in_time) in [("1ns", false), ("1h", true)] {
        let options: GethDebugTracingOptions =
            serde_json::from_value(json!({"tracer": "callTracer", "timeout": timeout})).unwrap();
        let request = TransactionRequest::default().to(READER);
        let of_call = GethDebugTracingCallOptions::new(options.clone());
        for result in [
            executor.trace_call(request, 1, of_call).await.map(drop),
            executor
                .trace_transaction(tx(&block, 1), options.clone())
                .await
                .map(drop),
            executor
                .trace_block_geth(block.clone(), options)
                .await
                .map(drop),
        ] {
            if in_time {
                result.unwrap();
            } else {
                assert!(
                    matches!(result, Err(ExecutionError::TimedOut)),
                    "{result:?}"
                );
            }
        }
    }
    let wrong = serde_json::from_value(json!({"timeout": "soon"})).unwrap();
    let result = executor.trace_block_geth(block, wrong).await;
    assert!(
        matches!(result, Err(ExecutionError::InvalidParams(_))),
        "{result:?}"
    );
}

/// The struct logger has no limit within a mux tracer, and another mux tracer multiplies the limit.
#[tokio::test(flavor = "multi_thread")]
async fn a_mux_tracer_has_no_struct_logger_and_no_mux_tracer() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let space = space(&StoreClient::new(&url), PREFIX);
    let (id, _) = publish(&space).await;
    let server = builder(space, id, config()).build();
    let ask = async |tracers: Value| {
        let options = json!({"tracer": "muxTracer", "tracerConfig": tracers});
        let params = json!([{"to": READER}, "latest", options]);
        call(&server, "debug_traceCall", params).await
    };
    for refused in [json!({"": {}}), json!({"muxTracer": {"callTracer": {}}})] {
        assert_eq!(ask(refused).await["error"]["code"], -32_602);
    }
    let reply = ask(json!({"callTracer": {}, "4byteTracer": {}})).await;
    assert!(reply["result"]["callTracer"].is_object(), "{reply}");
}
