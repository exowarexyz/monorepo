//! A chain that starts from a snapshot of the state after some block. What is before its first block
//! is refused, and everything from there on is as on a chain that has all blocks.

mod common;

use alloy_eips::BlockId;
use alloy_primitives::{bytes, keccak256, Address, Bytes, B256, U256};
use alloy_rpc_types_eth::{Filter, TransactionRequest};
use alloy_rpc_types_trace::geth::GethDebugTracingOptions;
use alloy_signer_local::PrivateKeySigner;
use common::{
    builder, call, config, execute_block_directly, log_filters, prepare, rules, sign_tx, space,
    Chain, Recorder, Scraper, Ws, BOB, CHAIN_ID, CONTRACT_ADDR, DELETED, RECREATED,
};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, InMemoryDB},
};
use exoware_evm::{
    BlockRecord, CallTx, ChainIdentity, ExecutionError, Executor, GenesisAccount, Outcome,
    ReadError, Reader, RpcConfig, RpcServer, Runner, StandardEvmRules, Writer,
};
use exoware_sdk::{PrefixedStoreClient, StoreClient, StoreWriteBatch};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fmt::Debug};

type Call = (&'static str, Value);
type Server = RpcServer<StandardEvmRules>;

const PREFIX: &str = "snapshot/";
/// The first block of a [`Chain`] that is written. The one after it is the head.
const FIRST: usize = 2;
const MEMORY: usize = 64 << 20;

/// Fails unless `reply` says that `block` is before `first`.
#[track_caller]
fn assert_refused(reply: &Value, block: u64, first: u64, what: &dyn Debug) {
    let message = format!(
        "pruned history unavailable: block {block} is before the first available block {first}"
    );
    let expected = json!({"code": 4444, "message": message});
    assert_eq!(reply["error"], expected, "{what:?}: {reply}");
}

#[track_caller]
fn assert_before<T: Debug>(result: Result<T, ReadError>, wanted: u64) {
    match result {
        Err(ReadError::BeforeFirst { block, first }) => {
            assert_eq!((block, first), (wanted, FIRST as u64));
        }
        other => panic!("block {wanted}: {other:?}"),
    }
}

/// Starts a server whose head task holds the head, and waits until it has read all it will read by
/// itself, which is `loads` blocks. The oldest block is in memory then, unless `bytes` is 0.
async fn follow(recorder: &Recorder, id: ChainIdentity, loads: usize, bytes: usize) -> Server {
    let mut streams = recorder.streams(PREFIX);
    let config = RpcConfig {
        recent_block_bytes: bytes,
        ..config()
    };
    let server = RpcServer::new(
        Reader::from_store(recorder.space(PREFIX), id),
        rules(),
        config,
    );
    server.start_head_task();
    // Never closed, because the task would open another one.
    let stream = streams.recv().await.unwrap();
    std::mem::forget((streams, stream));
    let loaded = |log: &common::Log| log.loads().len() == loads;
    recorder
        .until(PREFIX, "all blocks are loaded", loaded)
        .await;
    if bytes > 0 {
        common::until("the oldest block is in memory", async || {
            recorder.take(PREFIX);
            call(&server, "debug_getRawHeader", json!(["earliest"])).await;
            recorder.take(PREFIX).requests.is_empty()
        })
        .await;
    }
    recorder.take(PREFIX);
    server
}

/// Calls at the block that `tag` names whose answer does not depend on the hash of its parent.
fn calls_at(chain: &Chain, tag: &str) -> Vec<Call> {
    let tracer = json!({"tracer": "callTracer"});
    // Returns slot 0.
    let read = json!({"to": CONTRACT_ADDR, "data": "0x02"});
    let mut calls = vec![
        ("eth_getBalance", json!([BOB, tag])),
        ("eth_getBalance", json!([DELETED, tag])),
        ("eth_getTransactionCount", json!([chain.alice, tag])),
        ("eth_getCode", json!([RECREATED, tag])),
        ("eth_getStorageAt", json!([CONTRACT_ADDR, "0x0", tag])),
        ("eth_getStorageAt", json!([RECREATED, "0x2", tag])),
        ("eth_call", json!([read, tag])),
        ("eth_estimateGas", json!([read, tag])),
        ("eth_createAccessList", json!([read, tag])),
        ("debug_traceCall", json!([read, tag, tracer])),
        ("eth_getBlockByNumber", json!([tag, false])),
        ("eth_getBlockByNumber", json!([tag, true])),
        ("eth_getHeaderByNumber", json!([tag])),
        ("eth_getBlockReceipts", json!([tag])),
        ("eth_getBlockTransactionCountByNumber", json!([tag])),
        ("eth_getUncleCountByBlockNumber", json!([tag])),
        (
            "eth_getTransactionByBlockNumberAndIndex",
            json!([tag, "0x1"]),
        ),
        ("debug_getRawHeader", json!([tag])),
        ("debug_getRawBlock", json!([tag])),
        ("debug_getRawReceipts", json!([tag])),
        ("debug_traceBlockByNumber", json!([tag, tracer])),
        ("trace_block", json!([tag])),
        ("eth_feeHistory", json!(["0x1", tag, [50.0]])),
    ];
    calls.extend(log_filters(chain).into_iter().map(|(mut filter, _)| {
        filter["fromBlock"] = json!(tag);
        ("eth_getLogs", json!([filter]))
    }));
    // It takes no tags.
    if tag.starts_with("0x") {
        calls.push(("trace_filter", json!([{ "fromBlock": tag }])));
    }
    calls
}

/// Calls at the same block of a contract that returns the hash of its parent.
fn hash_calls_at(tag: &str) -> Vec<Call> {
    let read = json!({ "to": RECREATED });
    let tracer = json!({"tracer": "callTracer"});
    vec![
        ("eth_call", json!([read, tag])),
        ("eth_estimateGas", json!([read, tag])),
        ("eth_createAccessList", json!([read, tag])),
        ("debug_traceCall", json!([read, tag, tracer])),
    ]
}

/// Calls that name block `number` and its transactions by hash.
fn calls_by_hash(chain: &Chain, number: usize) -> Vec<Call> {
    let hash = chain.blocks[number].hash;
    let tx = chain.tx(number, 1);
    let tracer = json!({"tracer": "callTracer"});
    vec![
        ("eth_getBlockByHash", json!([hash, true])),
        ("eth_getHeaderByHash", json!([hash])),
        ("eth_getBlockTransactionCountByHash", json!([hash])),
        ("eth_getUncleCountByBlockHash", json!([hash])),
        ("eth_getBlockReceipts", json!([{ "blockHash": hash }])),
        (
            "eth_getTransactionByBlockHashAndIndex",
            json!([hash, "0x0"]),
        ),
        ("debug_getRawBlock", json!([{ "blockHash": hash }])),
        ("eth_getTransactionByHash", json!([tx])),
        ("eth_getRawTransactionByHash", json!([tx])),
        ("eth_getTransactionReceipt", json!([tx])),
        ("trace_transaction", json!([tx])),
        // From here on, a hash that is not known is an error.
        ("eth_getLogs", json!([{ "blockHash": hash }])),
        ("eth_getBalance", json!([BOB, { "blockHash": hash }])),
        ("debug_traceTransaction", json!([tx, tracer])),
        ("debug_traceBlockByHash", json!([hash, tracer])),
        ("trace_filter", json!([{ "blockHash": hash }])),
    ]
}

/// Every method that names a block: before the first one, at it, and after it. The right answers are
/// those of a chain with all blocks. No request is added.
#[tokio::test(flavor = "multi_thread")]
async fn answers_start_at_the_first_block() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let chain = Chain::new();
    chain.write(&space(&client, "full/"), 4).await;
    chain.write_from(&space(&client, PREFIX), FIRST, 4).await;
    let recorder = Recorder::new(&url);
    let cold = |prefix: &str| common::server(recorder.space(prefix), chain.id);
    let right = async |(method, params): &Call| {
        let answer = call(&cold("full/"), method, params.clone()).await;
        assert!(answer.get("result").is_some(), "{method}: {answer}");
        (answer, recorder.take("full/"))
    };

    // Without a head task, with one, and with one that keeps no blocks.
    let held = follow(&recorder, chain.id, 4 - FIRST, MEMORY).await;
    let no_blocks = follow(&recorder, chain.id, 4 - FIRST, 0).await;
    for held in [None, Some(&held), Some(&no_blocks)] {
        let mut metrics = held.map(Scraper::new);
        let ask = async |(method, params): &Call| {
            let server = held.cloned().unwrap_or_else(|| cold(PREFIX));
            let answer = call(&server, method, params.clone()).await;
            (answer, recorder.take(PREFIX))
        };
        for (tag, number) in [("0x0", 0), ("0x1", 1)] {
            for asked in calls_at(&chain, tag).into_iter().chain(hash_calls_at(tag)) {
                let (answer, log) = ask(&asked).await;
                assert_refused(&answer, number, FIRST as u64, &asked);
                // The head tells the first block too.
                let lookup: &[&str] = if held.is_some() { &[] } else { &["TIP"] };
                assert_eq!(log.reads(), lookup, "{asked:?}");
            }
        }

        // Only the hash of the first block is known.
        for asked in hash_calls_at("0x2") {
            let (answer, _) = ask(&asked).await;
            assert_refused(&answer, 1, FIRST as u64, &asked);
        }
        let first = calls_at(&chain, "0x2").into_iter();
        let mut same: Vec<_> = first.map(|call| (call.clone(), call)).collect();
        let earliest = calls_at(&chain, "earliest").into_iter();
        let earliest = earliest.zip(calls_at(&chain, "0x2"));
        same.extend(earliest);
        let after = calls_at(&chain, "0x3").into_iter();
        let after = after.chain(hash_calls_at("0x3"));
        let after = after.chain(calls_by_hash(&chain, 2));
        let after = after.chain(calls_by_hash(&chain, 3));
        same.extend(after.map(|call| (call.clone(), call)));
        // A window that reaches below the first block starts there.
        let fees = |count| ("eth_feeHistory", json!([count, "latest", [0.0, 100.0]]));
        same.push((fees("0xa"), fees("0x2")));
        // The tip at the 60th percentile of these blocks is the same as that of all blocks.
        same.push((("eth_gasPrice", json!([])), ("eth_gasPrice", json!([]))));
        let tip = "eth_maxPriorityFeePerGas";
        same.push(((tip, json!([])), (tip, json!([]))));
        for (asked, oracle) in same {
            let (answer, log) = ask(&asked).await;
            let (expected, requests) = right(&oracle).await;
            assert_eq!(answer, expected, "{asked:?}");
            if held.is_none() {
                assert_eq!(log.reads(), requests.reads(), "{asked:?}");
            }
        }

        // Nobody can tell a hash from before the first block from one that does not exist.
        for (index, asked) in calls_by_hash(&chain, 1).into_iter().enumerate() {
            let (answer, _) = ask(&asked).await;
            if index < 11 {
                assert_eq!(answer.get("result"), Some(&Value::Null), "{asked:?}");
            } else {
                assert_eq!(answer["error"]["code"], -32000, "{asked:?}: {answer}");
            }
        }

        // A block that the server cannot have is not a failure.
        if let Some(metrics) = &mut metrics {
            metrics.moved(&["requests_failed", "requests_refused"], &[], "refused");
        }
    }
}

/// Asks a contract for a slot, or if `parent`, for the hash of the parent block.
fn request(parent: bool) -> TransactionRequest {
    let to = if parent { RECREATED } else { CONTRACT_ADDR };
    let input = bytes!("02").into();
    TransactionRequest::default().to(to).input(input)
}

/// What a method reads through its context starts at the first block too.
#[tokio::test(flavor = "multi_thread")]
async fn a_method_context_starts_at_the_first_block() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    let full = space(&StoreClient::new(&url), PREFIX);
    chain.write_from(&full, FIRST, 4).await;
    let recorder = Recorder::new(&url);
    let ask = async |method: &str, params: Value| {
        let server = builder(recorder.space(PREFIX), chain.id, config())
            .method("test_block", async |ctx, (block,)| {
                let block: BlockId = block;
                Ok(ctx.block(block).await?.map(|block| block.number()))
            })
            .method("test_state", async |ctx, (block,)| {
                let block: BlockId = block;
                let (number, state) = ctx.state_at(block).await?;
                state.account(BOB).await?;
                Ok(number)
            })
            .method("test_call", async |ctx, (block, parent)| {
                let (block, parent): (BlockId, bool) = (block, parent);
                ctx.call(request(parent), block, None, None).await?;
                Ok(())
            })
            .method("test_simulate", async |ctx, (block, parent)| {
                let (block, parent): (BlockId, bool) = (block, parent);
                let run = move |runner: &mut Runner<_>| {
                    let chain = runner.chain_id();
                    let tx = CallTx::new(request(parent), chain, 1_000_000, runner.db_mut()?)?;
                    runner.call(&tx.build(tx.gas())?)?;
                    Ok(())
                };
                ctx.simulate(block, None, run).await
            })
            .build();
        let answer = call(&server, method, params).await;
        (answer, recorder.take(PREFIX))
    };

    let first = FIRST as u64;
    for (method, more) in [
        ("test_block", None),
        ("test_state", None),
        ("test_call", Some(false)),
        ("test_simulate", Some(false)),
    ] {
        let params = |block: &str| match more {
            Some(more) => json!([block, more]),
            None => json!([block]),
        };
        for (block, number) in [("0x0", 0), ("0x1", 1)] {
            let (answer, log) = ask(method, params(block)).await;
            assert_refused(&answer, number, first, &method);
            assert_eq!(log.reads(), ["TIP"], "{method}");
        }
        for block in ["earliest", "0x2", "latest"] {
            let (answer, _) = ask(method, params(block)).await;
            assert!(answer.get("result").is_some(), "{method}: {answer}");
        }
    }
    // The hash of the block before the first one is not known.
    for method in ["test_call", "test_simulate"] {
        let (answer, _) = ask(method, json!(["0x2", true])).await;
        assert_refused(&answer, 1, first, &method);
    }
}

/// The library refuses the same blocks as the server.
#[tokio::test(flavor = "multi_thread")]
async fn the_library_starts_at_the_first_block() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let chain = Chain::new();
    // Block 3 is not published.
    let space = space(&client, PREFIX);
    chain.write_from(&space, FIRST, 3).await;
    let reader = Reader::from_store(space, chain.id);
    let hash = |number: usize| chain.blocks[number].hash;

    for number in [0, 1] {
        assert_before(reader.ensure_published(number).await, number);
        assert_before(reader.header_by_number(number).await, number);
        assert_before(reader.block_by_number(number).await, number);
        assert_before(reader.block_hash(number).await, number);
        assert_before(reader.block_hashes(&[2, number]).await, number);
        assert_before(reader.at(number).await, number);
        assert_before(reader.balance_at(BOB, number).await, number);
        assert_before(reader.nonce_at(BOB, number).await, number);
        assert_before(reader.code_at(RECREATED, number).await, number);
        let slot = reader.storage_at(RECREATED, U256::ONE, number).await;
        assert_before(slot, number);
        assert_before(reader.get_logs(&Filter::new(), number, 2).await, number);
    }
    assert_eq!(reader.block_by_hash(hash(1)).await.unwrap(), None);
    let block = reader.block_by_number(2).await.unwrap();
    assert_eq!(block.as_ref(), Some(&chain.blocks[2]));
    assert_eq!(reader.block_hash(3).await.unwrap(), None);
    assert_eq!(reader.block_hash(2).await.unwrap(), Some(hash(2)));
    assert_eq!(
        reader.get_logs(&Filter::new(), 2, 2).await.unwrap().len(),
        1
    );

    let (_, state) = reader.at_latest().await.unwrap().unwrap();
    assert_before(state.block_hash(1).await, 1);
    assert_eq!(state.block_hash(2).await.unwrap(), hash(2));
    assert_eq!(state.block_hash(3).await.unwrap(), B256::ZERO);

    let executor = Executor::new(reader, rules());
    let read = || TransactionRequest::default().to(CONTRACT_ADDR);
    let refused = |result: Result<(), ExecutionError>, block| match result {
        Err(ExecutionError::Read(err)) => assert_before(Err::<(), _>(err), block),
        other => panic!("block {block}: {other:?}"),
    };
    let called = executor.call(read(), 1, None, None).await;
    refused(called.map(drop), 1);
    // This contract asks for the hash of block 1.
    let parent = TransactionRequest::default().to(RECREATED);
    let called = executor.call(parent, 2, None, None).await;
    refused(called.map(drop), 1);
    let called = executor.call(read(), 2, None, None).await.unwrap();
    assert!(matches!(called, Outcome::Success { .. }), "{called:?}");

    // A block that the caller has needs only the state before it.
    let options = || GethDebugTracingOptions::call_tracer(Default::default());
    let of = |number: usize| chain.blocks[number].clone();
    let traced = executor.trace_block_geth(of(1), options()).await;
    refused(traced.map(drop), 1);
    refused(executor.trace_block_parity(of(1)).await.map(drop), 1);
    for (number, txs) in [(2, 2), (3, 3)] {
        let traced = executor.trace_block_geth(of(number), options()).await;
        assert_eq!(traced.unwrap().len(), txs);
        let traced = executor.trace_block_parity(of(number)).await;
        assert!(traced.unwrap().len() >= txs);
    }
    executor
        .trace_transaction(chain.tx(2, 1), options())
        .await
        .unwrap();
}

/// Returns the hash of the block that its input names.
const HASHER: Address = Address::repeat_byte(0x4a);
/// Returns the hash of block 999 + 1. The 1 is in a slot, so the first run asks for block 999.
const NEXT_HASHER: Address = Address::repeat_byte(0x4b);
/// Hash of block 999, which only the header of block 1,000 tells.
const PARENT: B256 = B256::repeat_byte(0x99);

/// Blocks 1,000 and 1,001 with calls of [`HASHER`], and the state before them. Block 1,000 asks for its
/// parent, and block 1,001 for its parent and then for block 999.
async fn hashers(space: &PrefixedStoreClient) -> (ChainIdentity, Vec<BlockRecord>) {
    let signer = PrivateKeySigner::from_bytes(&B256::repeat_byte(1)).unwrap();
    let account = |balance: u64, code: Bytes, slot: u64| GenesisAccount {
        balance: U256::from(balance),
        code,
        storage: BTreeMap::from([(U256::ZERO, U256::from(slot))]),
        ..GenesisAccount::default()
    };
    let rich = account(10_000_000_000_000_000_000, Bytes::new(), 0);
    let alloc = BTreeMap::from([
        (signer.address(), rich),
        (HASHER, account(0, bytes!("5f35405f5260205ff3"), 0)),
        (
            NEXT_HASHER,
            account(0, bytes!("5f546103e701405f5260205ff3"), 1),
        ),
    ]);
    let mut db = InMemoryDB::default();
    for (address, account) in &alloc {
        let code = Bytecode::from_stored(account.code.clone());
        let hash = keccak256(&account.code);
        let info = AccountInfo::new(account.balance, 0, hash, Some(code.clone()));
        db.insert_account_info(address, info);
        db.cache.contracts.insert(hash, code);
    }

    let id = ChainIdentity::from_alloc(CHAIN_ID, &alloc);
    let mut batch = StoreWriteBatch::new();
    let writer = Writer::create(space.clone(), id, &mut batch).await.unwrap();
    writer.stage_genesis(&alloc, &mut batch).unwrap();
    let mut nonces = 0..;
    let mut parent = PARENT;
    let mut blocks = Vec::new();
    for (number, asked) in [(1_000, &[999][..]), (1_001, &[1_000, 999])] {
        let sign = |asked: &u64| {
            let (nonce, input) = (nonces.next().unwrap(), word(*asked));
            let fee = 2_000_000_000;
            sign_tx(&signer, nonce, HASHER, U256::ZERO, input, 100_000, fee, 1)
        };
        let txs: Vec<_> = asked.iter().map(sign).collect();
        let (block, diff, _, _) = execute_block_directly(
            &rules(),
            &mut db,
            number,
            parent,
            1_700_000_000 + number,
            Address::ZERO,
            7,
            &txs,
        );
        let prepared = prepare(&block, &diff);
        writer.stage_block_atomic(&prepared, &mut batch).unwrap();
        parent = block.hash;
        blocks.push(block);
    }
    batch.commit(space.client()).await.unwrap();
    (id, blocks)
}

fn word(value: u64) -> Bytes {
    U256::from(value).to_be_bytes::<32>().into()
}

/// A contract gets the right hash or none at all. Zero is only for blocks that it may not ask for.
#[tokio::test(flavor = "multi_thread")]
async fn blockhash_is_never_wrong() {
    const EARLIER: u64 = 999;
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let (id, blocks) = hashers(&space(&StoreClient::new(&url), PREFIX)).await;
    let recorder = Recorder::new(&url);
    let held = follow(&recorder, id, blocks.len(), MEMORY).await;
    let no_blocks = follow(&recorder, id, 2, 0).await;
    let cold = common::server(recorder.space(PREFIX), id);
    let hash = |index: usize| json!(blocks[index].hash);
    let zero = json!(B256::ZERO);
    let tracer = json!({"tracer": "callTracer"});

    let ask = |number| json!({ "to": HASHER, "data": word(number) });
    for server in [&held, &no_blocks, &cold] {
        let mut metrics = Scraper::new(server);
        // The EVM may ask for the last 256 blocks.
        for (tag, number, expected) in [
            ("latest", 1_000, Some(hash(0))),
            ("pending", 1_001, Some(hash(1))),
            ("latest", 1_001, Some(zero.clone())),
            ("latest", 744, Some(zero.clone())),
            ("latest", 745, None),
            ("latest", EARLIER, None),
            ("pending", EARLIER, None),
            ("0x3e8", 743, Some(zero.clone())),
            ("0x3e8", 744, None),
            ("0x3e8", EARLIER, None),
        ] {
            let params = json!([ask(number), tag]);
            let reply = call(server, "eth_call", params.clone()).await;
            match expected {
                Some(expected) => assert_eq!(reply["result"], expected, "{params}: {reply}"),
                None => assert_refused(&reply, number, 1_000, &params),
            }
        }
        for method in ["eth_estimateGas", "eth_createAccessList", "debug_traceCall"] {
            let reply = call(server, method, json!([ask(EARLIER), "latest"])).await;
            assert_refused(&reply, EARLIER, 1_000, &method);
            let reply = call(server, method, json!([ask(1_000), "latest"])).await;
            assert!(reply.get("result").is_some(), "{method}: {reply}");
        }
        // A hash that the caller gives is as good as a stored one.
        let given = json!([ask(EARLIER), "latest", {}, {"blockHash": {"999": PARENT}}]);
        let reply = call(server, "eth_call", given).await;
        assert_eq!(reply["result"], json!(PARENT), "{reply}");
        // What a run asks for because of a guess decides nothing.
        let guessed = json!([{ "to": NEXT_HASHER }, "latest"]);
        let reply = call(server, "eth_call", guessed).await;
        assert_eq!(reply["result"], hash(0), "{reply}");

        // The header of a block names its parent, also that of the first one.
        let tx = |block: usize, index: usize| keccak256(&blocks[block].transactions[index]);
        for (tx, expected) in [
            (tx(0, 0), Some(json!(PARENT))),
            (tx(1, 0), Some(hash(0))),
            (tx(1, 1), None),
        ] {
            let geth = call(server, "debug_traceTransaction", json!([tx, tracer])).await;
            let parity = call(server, "trace_transaction", json!([tx])).await;
            if let Some(expected) = expected {
                assert_eq!(geth["result"]["output"], expected, "{geth}");
                let output = &parity["result"][0]["result"]["output"];
                assert_eq!(*output, expected, "{parity}");
            } else {
                assert_refused(&geth, EARLIER, 1_000, &"debug_traceTransaction");
                assert_refused(&parity, EARLIER, 1_000, &"trace_transaction");
            }
        }
        for (method, params) in [
            ("debug_traceBlockByNumber", json!(["latest", tracer])),
            ("trace_block", json!(["latest"])),
            ("trace_filter", json!([{ "fromBlock": "0x3e8" }])),
        ] {
            let reply = call(server, method, params).await;
            assert_refused(&reply, EARLIER, 1_000, &method);
        }
        metrics.moved(&["requests_failed", "requests_refused"], &[], "refused");
    }
}

/// The head task reads the hashes that there are, though it cannot have 256 of them.
#[tokio::test(flavor = "multi_thread")]
async fn hashes_are_in_memory_soon_after_a_snapshot() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    let store = space(&StoreClient::new(&url), PREFIX);
    chain.write_from(&store, 1, 4).await;
    let recorder = Recorder::new(&url);
    // The task loads block 2, and then no more, because there is no room for it.
    let server = follow(&recorder, chain.id, 2, 0).await;
    let hash = server.reader().block_hash(1).await.unwrap();
    assert_eq!(hash, Some(chain.blocks[1].hash));
    assert!(recorder.take(PREFIX).requests.is_empty());
}

/// Filters cannot start before the first block. One that is older than the chain starts with it.
#[tokio::test(flavor = "multi_thread")]
async fn filters_start_at_the_first_block() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let chain = Chain::new();
    let server = common::server(space(&client, PREFIX), chain.id);
    let install = async |method: &str, params: Value| {
        let reply = call(&server, method, params).await;
        assert!(reply.get("result").is_some(), "{method}: {reply}");
        json!([reply["result"]])
    };

    // Before there is a block.
    let blocks = install("eth_newBlockFilter", json!([])).await;
    let from_now = install("eth_newFilter", json!([{}])).await;
    let from_earliest = install("eth_newFilter", json!([{"fromBlock": "earliest"}])).await;
    let from_zero = install("eth_newFilter", json!([{"fromBlock": "0x0"}])).await;

    chain.write_from(&space(&client, PREFIX), FIRST, 4).await;
    let later = json!([{"fromBlock": "earliest"}]);
    let later = install("eth_newFilter", later).await;
    // It may still come.
    install("eth_newFilter", json!([{"fromBlock": "0x9"}])).await;
    let reply = call(&server, "eth_newFilter", json!([{"fromBlock": "0x1"}])).await;
    assert_refused(&reply, 1, FIRST as u64, &"eth_newFilter");

    let changes = "eth_getFilterChanges";
    let reply = call(&server, changes, blocks).await;
    let hashes = [chain.blocks[2].hash, chain.blocks[3].hash];
    assert_eq!(reply["result"], json!(hashes), "{reply}");
    let logs = json!([{"fromBlock": "0x2"}]);
    let logs = call(&server, "eth_getLogs", logs).await["result"].clone();
    assert_eq!(logs.as_array().unwrap().len(), 3);
    for method in [changes, "eth_getFilterLogs"] {
        for filter in [&from_earliest, &later] {
            let reply = call(&server, method, filter.clone()).await;
            assert_eq!(reply["result"], logs, "{method}: {reply}");
        }
        let reply = call(&server, method, from_zero.clone()).await;
        assert_refused(&reply, 0, FIRST as u64, &method);
    }
    let reply = call(&server, changes, from_now).await;
    assert_eq!(reply["result"], logs, "{reply}");

    // A range that is also too long is refused for what no shorter one from there has.
    let limits = RpcConfig {
        max_log_blocks: 1,
        max_trace_blocks: 1,
        ..config()
    };
    let reader = Reader::from_store(space(&client, PREFIX), chain.id);
    let server = RpcServer::new(reader, rules(), limits);
    for method in ["eth_getLogs", "trace_filter"] {
        let reply = call(&server, method, json!([{"fromBlock": "0x1"}])).await;
        assert_refused(&reply, 1, FIRST as u64, &method);
        let reply = call(&server, method, json!([{"fromBlock": "0x2"}])).await;
        assert_eq!(reply["error"]["code"], -32005, "{method}: {reply}");
    }
}

/// A server that runs before the chain has a block learns the first one from the write that has it, or
/// from the Store if it is told of a later block before that. Its clients hear of each block.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_can_start_before_the_snapshot() {
    for notified in [false, true] {
        let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
        let chain = Chain::new();
        let recorder = Recorder::new(&url);
        let mut streams = recorder.streams(PREFIX);
        let reader = Reader::from_store(recorder.space(PREFIX), chain.id);
        let server = RpcServer::new(reader, rules(), config());
        server.start_head_task();
        let stream = streams.recv().await.unwrap();
        let mut ws = Ws::connect(&server).await;
        ws.call("eth_subscribe", json!(["newHeads"])).await;

        let store = space(&StoreClient::new(&url), PREFIX);
        let sequence = chain.write_from(&store, FIRST, 4).await;
        let earliest = async || call(&server, "eth_getHeaderByNumber", json!(["earliest"])).await;
        if notified {
            server.notify_block(&chain.prepared[3], sequence);
            let latest = call(&server, "eth_blockNumber", json!([])).await;
            assert_eq!(latest["result"], "0x3");
            assert_eq!(earliest().await["result"]["number"], "0x2");
        }
        stream.heads(PREFIX, sequence, &[&chain.blocks[2], &chain.blocks[3]]);
        assert_eq!(ws.heads(2).await, ["0x2", "0x3"]);
        assert_eq!(earliest().await["result"]["number"], "0x2");
        recorder.take(PREFIX);
        let reply = call(&server, "eth_getBalance", json!([BOB, "0x1"])).await;
        assert_refused(&reply, 1, FIRST as u64, &notified);
        assert!(recorder.take(PREFIX).requests.is_empty());
    }
}
