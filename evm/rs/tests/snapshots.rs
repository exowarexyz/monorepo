//! Every method answers from one snapshot, whatever is written between its Store requests.
//!
//! ```text
//! request of a call    1        2        ...   k                    k + 1
//! written before it    -        -              block 3              -
//! or                   -        a third        the last rows, HEAD  -
//! ```
//!
//! The answer must be the whole answer at block 2 or the whole answer at block 3.

mod common;

use alloy_eips::BlockId;
use alloy_primitives::{bytes, keccak256, Address, Bytes, TxKind, B256, U256};
use alloy_rpc_types_eth::TransactionRequest;
use common::{
    builder, call, config, log_filters, rules, space, Chain, Log, Recorder, StoreRequest, BOB,
    CONTRACT_ADDR, DELETED, RECREATED,
};
use evm2::evm::DynDatabase as _;
use exoware_evm::{
    rpc::methods, ChainIdentity, ExtensionError, Override, Reader, RpcConfig, RpcError,
    RpcExtensions, RpcServer, StandardEvmRules, Writer,
};
use exoware_sdk::{PrefixedStoreClient, StoreClient, StoreWriteBatch};
use futures::{
    future::{join_all, BoxFuture},
    stream, StreamExt as _,
};
use serde_json::{json, Value};
use std::num::NonZeroUsize;

type Call = (&'static str, Value);

/// The wrapper of `eth_call` answers a call to this address with what it reads itself, and with what
/// the built-in method then reads.
const WRAPPED: Address = Address::repeat_byte(0xaa);

/// Init code that returns `words`, what each of `contracts` returns, and the balance of `account`.
fn create(words: &[B256], contracts: &[Address], account: Address) -> Bytes {
    let mut code = Vec::new();
    let mut size = 0;
    for word in words {
        code.push(0x7f);
        code.extend(word);
        code.extend([0x60, size, 0x52]);
        size += 0x20;
    }
    // The size so far stays on the stack.
    code.extend([0x60, size]);
    for contract in contracts {
        // Calls it, copies what it returned to the end, and adds its size.
        code.extend(bytes!("5f5f5f5f73"));
        code.extend(contract);
        code.extend(bytes!("5afa503d5f823e3d01"));
    }
    code.push(0x73);
    code.extend(account);
    code.extend(bytes!("3181526020015ff3"));
    code.into()
}

/// A server with cold caches, whose `eth_call` is wrapped, and with a method that reads through its
/// context.
fn server_with(
    space: PrefixedStoreClient,
    id: ChainIdentity,
    config: RpcConfig,
) -> RpcServer<StandardEvmRules> {
    builder(space, id, config)
        .wrap(
            methods::EthCall,
            async |ctx, (mut tx, block, state, overrides)| {
                if tx.from == Some(WRAPPED) {
                    ctx.head().await?;
                    return Ok(Override::Continue);
                }
                if tx.to != Some(TxKind::Call(WRAPPED)) {
                    return Ok(Override::Continue);
                }
                let head = ctx.head().await?;
                let (_, database) = ctx.state_at(BlockId::latest()).await?;
                let slot = database.storage(CONTRACT_ADDR, U256::ZERO).await?;
                tx.to = Some(TxKind::Create);
                tx.input = create(&[slot.into(), head.hash], &[RECREATED], BOB).into();
                Ok(Override::Rewrite((tx, block, state, overrides)))
            },
        )
        .method("test_context", async |ctx, ()| {
            let latest = BlockId::latest();
            let block = ctx.block(latest).await?.map(|block| block.hash);
            let (_, database) = ctx.state_at(latest).await?;
            let slot = database.storage(CONTRACT_ADDR, U256::ZERO).await?;
            let request = TransactionRequest {
                to: Some(TxKind::Call(RECREATED)),
                ..TransactionRequest::default()
            };
            let outcome = ctx.call(request, latest, None, None).await?;
            let balance = ctx.simulate(latest, None, |runner| {
                let account = runner.db_mut()?.get_account(&BOB);
                let account = account.map_err(RpcError::internal)?;
                Ok(account.map(|account| account.balance))
            });
            let balance = balance.await?;
            let head = ctx.head().await?.hash;
            Ok((block, slot, format!("{outcome:?}"), balance, head))
        })
        .build()
}

fn server(space: PrefixedStoreClient, id: ChainIdentity) -> RpcServer<StandardEvmRules> {
    server_with(space, id, config())
}

/// A call of every method that reads the Store, on a chain whose first block is `first`.
fn calls(chain: &Chain, first: usize) -> Vec<Call> {
    let hash = chain.blocks[3].hash;
    let tx = chain.tx(3, 1);
    let at_hash = json!({ "blockHash": hash });
    let tracer = json!({"tracer": "callTracer"});
    let read = json!({"to": RECREATED});
    let deleted = json!({"to": DELETED});
    // Creates a contract whose code is what both contracts return, one after the other, and the balance
    // of an account. The call runs more than once, for it first misses the contracts and the account,
    // and then their slots and the hash of the parent block.
    let both = json!({"data": create(&[], &[DELETED, RECREATED], BOB)});
    let changed =
        json!({ RECREATED.to_string(): {"balance": "0x1"}, BOB.to_string(): {"nonce": "0x1"} });
    // Creates a contract from the hash of block 3 and the balance of an account, in a block whose
    // number is said to be 16. A call at block 2 gets no hash.
    let ahead = [
        &bytes!("6003405f5273")[..],
        &BOB[..],
        &bytes!("3160205260405ff3"),
    ]
    .concat();
    let ahead = json!({"data": Bytes::from(ahead)});
    let slots = [1, 2].map(B256::with_last_byte);
    let listed = json!({"to": RECREATED, "accessList": [
        {"address": DELETED, "storageKeys": slots},
        {"address": RECREATED, "storageKeys": slots},
    ]});
    let mut calls = vec![
        // The head.
        ("eth_blockNumber", json!([])),
        ("eth_blobBaseFee", json!([])),
        ("eth_coinbase", json!([])),
        ("eth_gasPrice", json!([])),
        ("eth_maxPriorityFeePerGas", json!([])),
        (
            "eth_feeHistory",
            json!(["0x3", "latest", [0.0, 50.0, 100.0]]),
        ),
        // State.
        ("eth_getBalance", json!([BOB, "latest"])),
        ("eth_getBalance", json!([DELETED, "latest"])),
        ("eth_getBalance", json!([RECREATED, at_hash])),
        ("eth_getTransactionCount", json!([chain.alice, "latest"])),
        ("eth_getCode", json!([RECREATED, "latest"])),
        ("eth_getCode", json!([DELETED, "latest"])),
        ("eth_getStorageAt", json!([CONTRACT_ADDR, "0x0", "latest"])),
        ("eth_getStorageAt", json!([DELETED, "0x1", "latest"])),
        ("eth_getStorageAt", json!([RECREATED, "0x1", "latest"])),
        ("eth_getStorageAt", json!([RECREATED, "0x2", "latest"])),
        // Execution.
        ("eth_call", json!([read, "latest"])),
        ("eth_call", json!([read, "pending"])),
        ("eth_call", json!([read, at_hash])),
        ("eth_call", json!([deleted, "latest"])),
        // Handlers of the server's own.
        ("eth_call", json!([{"to": WRAPPED}, "latest"])),
        (
            "eth_call",
            json!([{"from": WRAPPED, "to": RECREATED}, "latest"]),
        ),
        ("test_context", json!([])),
        ("eth_call", json!([listed, "latest"])),
        ("eth_call", json!([both, "latest"])),
        ("eth_call", json!([both, "latest", changed])),
        ("eth_call", json!([ahead, "latest", {}, {"number": "0x10"}])),
        ("eth_estimateGas", json!([both, "latest"])),
        ("eth_createAccessList", json!([both, "latest"])),
        ("debug_traceCall", json!([both, "latest", tracer])),
        ("eth_estimateGas", json!([deleted, "latest"])),
        ("eth_createAccessList", json!([deleted, "latest"])),
        ("debug_traceCall", json!([read, "latest", tracer])),
        // Blocks.
        ("eth_getBlockByNumber", json!(["latest", false])),
        ("eth_getBlockByNumber", json!(["latest", true])),
        ("eth_getBlockByNumber", json!(["0x3", true])),
        ("eth_getBlockByHash", json!([hash, false])),
        ("eth_getBlockByHash", json!([hash, true])),
        ("eth_getHeaderByNumber", json!(["latest"])),
        ("eth_getHeaderByHash", json!([hash])),
        ("eth_getBlockReceipts", json!(["latest"])),
        ("eth_getBlockReceipts", json!([at_hash])),
        ("eth_getBlockTransactionCountByNumber", json!(["latest"])),
        ("eth_getBlockTransactionCountByHash", json!([hash])),
        ("eth_getUncleCountByBlockNumber", json!(["0x3"])),
        ("eth_getUncleCountByBlockHash", json!([hash])),
        ("debug_getRawHeader", json!(["latest"])),
        ("debug_getRawBlock", json!(["latest"])),
        ("debug_getRawReceipts", json!(["latest"])),
        // Transactions.
        ("eth_getTransactionByHash", json!([tx])),
        ("eth_getRawTransactionByHash", json!([tx])),
        ("debug_getRawTransaction", json!([tx])),
        (
            "eth_getTransactionByBlockNumberAndIndex",
            json!(["latest", "0x1"]),
        ),
        (
            "eth_getTransactionByBlockHashAndIndex",
            json!([hash, "0x1"]),
        ),
        ("eth_getTransactionReceipt", json!([tx])),
        // Logs of one block.
        ("eth_getLogs", json!([at_hash])),
        // Replays.
        ("debug_traceTransaction", json!([tx, tracer])),
        ("debug_traceBlockByNumber", json!(["latest", tracer])),
        ("debug_traceBlockByHash", json!([hash, tracer])),
        ("trace_block", json!(["latest"])),
        ("trace_transaction", json!([tx])),
        // From block 1, or from the first one if that is later.
        (
            "trace_filter",
            json!([{"fromBlock": format!("{:#x}", first.max(1))}]),
        ),
        ("trace_filter", json!([{ "blockHash": hash }])),
    ];
    let filters = log_filters(chain).into_iter();
    calls.extend(filters.map(|(mut filter, _)| {
        filter["fromBlock"] = json!(format!("{first:#x}"));
        ("eth_getLogs", json!([filter]))
    }));
    calls
}

/// Answers every call with cold caches from what is written under `space` now.
async fn answers(space: &PrefixedStoreClient, chain: &Chain, calls: &[Call]) -> Vec<Value> {
    let answers = calls.iter().map(|(method, params)| async {
        let server = server(space.clone(), chain.id);
        call(&server, method, params.clone()).await
    });
    join_all(answers).await
}

/// The writes that publish block 3: at once, or in four batches with `HEAD` last.
fn publication(chain: &Chain, writer: &Writer, split: bool) -> Vec<StoreWriteBatch> {
    let block = &chain.prepared[3];
    let mut rows = StoreWriteBatch::new();
    if !split {
        writer.stage_block_atomic(block, &mut rows).unwrap();
        return vec![rows];
    }
    writer.stage_block(block, &mut rows).unwrap();
    let third = NonZeroUsize::new(rows.len().div_ceil(3)).unwrap();
    let mut batches = rows.split(third, NonZeroUsize::MAX).unwrap();
    let mut head = StoreWriteBatch::new();
    writer
        .stage_head(block.number(), block.hash(), &mut head)
        .unwrap();
    batches.push(head);
    batches
}

/// Makes one call with cold caches, or if `warm`, with what the same call has left behind. Then makes
/// `writes` before a request of the call. Returns the answer and the requests it took.
async fn record(
    recorder: &Recorder,
    prefix: &str,
    chain: &Chain,
    ((method, params), warm): &(Call, bool),
    writes: Option<(usize, Vec<StoreWriteBatch>)>,
) -> (Value, Log) {
    let server = server(recorder.space(prefix), chain.id);
    if *warm {
        call(&server, method, params.clone()).await;
        recorder.take(prefix);
    }
    if let Some((k, writes)) = writes {
        recorder.write_before(prefix, k, writes);
    }
    let answer = call(&server, method, params.clone()).await;
    (answer, recorder.take(prefix))
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_are_whole_when_a_block_is_published_during_the_call() {
    whole_answers(0).await;
}

/// The same on a chain that starts from a snapshot of the state after block 1. Block 2 is the first
/// available one, so a call at it that needs the hash of block 1 is refused.
#[tokio::test(flavor = "multi_thread")]
async fn answers_are_whole_on_a_chain_from_a_snapshot() {
    whole_answers(2).await;
}

/// Publishes block 3 before every request of every call, on a chain whose first block is `first`.
async fn whole_answers(first: usize) {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let (client, recorder) = (&StoreClient::new(&url), &Recorder::new(&url));
    let chain = &Chain::new();
    chain.write_from(&space(client, "old/"), first, 3).await;
    chain.write_from(&space(client, "new/"), first, 4).await;

    // The two answers each call may give, and a run for every request it may make.
    let mut runs = Vec::new();
    let mut base = StoreWriteBatch::new();
    // Only simulated calls remember what they read.
    let simulated = |(method, _): &Call| {
        [
            "eth_call",
            "eth_estimateGas",
            "eth_createAccessList",
            "debug_traceCall",
            "test_context",
        ]
        .contains(method)
    };
    let cold = calls(chain, first).into_iter().map(|call| (call, false));
    let warm = calls(chain, first).into_iter().filter(simulated);
    let calls = cold.chain(warm.map(|call| (call, true)));
    for (index, call) in calls.enumerate() {
        let (old, before) = record(recorder, "old/", chain, &call, None).await;
        let (new, after) = record(recorder, "new/", chain, &call, None).await;
        assert!(new.get("result").is_some(), "{call:?}: {new}");
        assert_ne!(old, new, "{call:?}");
        let most = before.requests.len().max(after.requests.len());
        // A call that knew nothing of the next block starts over there.
        let cold = record(recorder, "new/", chain, &(call.0.clone(), false), None).await;
        let most = most.max(cold.1.requests.len());
        for (split, k) in [false, true]
            .into_iter()
            .flat_map(|split| (1..=most).map(move |k| (split, k)))
        {
            let prefix = format!("{index}-{split}-{k}/");
            let staged = space(client, &prefix);
            let writer = chain.stage_from(&staged, first, 3, &mut base).await;
            let answers = (old.clone(), new.clone());
            runs.push((call.clone(), split, k, most, prefix, writer, answers));
        }
    }
    let written = base.commit(client).await.unwrap();

    let runs = runs.into_iter().map(async |run| {
        let (call, split, k, most, prefix, writer, (old, new)) = run;
        let writes = Some((k, publication(chain, &writer, split)));
        let (answer, log) = record(recorder, &prefix, chain, &call, writes).await;
        let requests = log.requests;

        let what = format!("{call:?}, k = {k}, split = {split}: {answer}\n{requests:#?}");
        assert!(answer == new || (k > 1 && answer == old), "mixed: {what}");
        assert!(requests.len() <= most, "a request was not covered: {what}");
        let tips = requests.iter().filter(|r| r.reads.contains("TIP")).count();
        assert!(tips <= 1, "looked for the head twice: {what}");
        // No request may go to a replica without the head that an earlier one saw. After a new
        // answer, that is block 3 from the first request after its publication that read a head.
        let reads_head = |request: &StoreRequest| {
            let mut reads = request.reads.split(' ');
            reads.any(|family| family == "TIP" || family == "HEAD")
        };
        let saw_new = requests.iter().skip(k - 1).position(reads_head);
        let saw_new = saw_new.filter(|_| answer == new).map(|at| k - 1 + at);
        for (index, request) in requests.iter().enumerate().skip(1) {
            let after_new = saw_new.is_some_and(|saw_new| index > saw_new);
            let seen = if k == 1 || after_new {
                log.committed
            } else {
                written
            };
            assert!(request.min_sequence >= Some(seen), "older replica: {what}");
        }
    });
    stream::iter(runs).buffer_unordered(64).count().await;
}

/// The same with the head and recent blocks in memory. The server learns of block 3 as soon as it is
/// written, before the request `k` of a call. A call that started at block 2 stays there.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_head_does_not_reach_a_running_call() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let (client, recorder) = (&StoreClient::new(&url), &Recorder::new(&url));
    let chain = &Chain::new();
    chain.write(&space(client, "old/"), 3).await;
    chain.write(&space(client, "new/"), 4).await;

    // With every block in memory, and with none.
    let runs = calls(chain, 0).into_iter().enumerate();
    let runs = runs.flat_map(|run| [(run.clone(), 64 << 20), (run, 0)]);
    let runs = runs.map(async |((index, call), bytes)| {
        let what = format!("{call:?}, {bytes} bytes");
        let old = answers(&space(client, "old/"), chain, std::slice::from_ref(&call)).await;
        let new = answers(&space(client, "new/"), chain, std::slice::from_ref(&call)).await;
        let mut k = 1;
        loop {
            let prefix = format!("{index}-{bytes}-{k}/");
            let writer = chain.write(&space(client, &prefix), 3).await;
            let config = RpcConfig {
                recent_block_bytes: bytes,
                ..config()
            };
            let server = server_with(recorder.space(&prefix), chain.id, config);
            let follow = recorder.follow_server(&prefix, server, 2, bytes);
            let (server, _streams, _stream) = follow.await;
            recorder.write_before(&prefix, k, publication(chain, &writer, k % 2 == 0));
            let (swapped, block) = (server.clone(), chain.prepared[3].clone());
            recorder.when_written(&prefix, move |sequence| {
                Box::pin(async move { swapped.notify_block(&block, sequence) })
            });

            let (method, params) = &call;
            let answer = common::call(&server, method, params.clone()).await;
            assert_eq!([answer], old[..], "k = {k}: {what}");
            let log = recorder.take(&prefix);
            // Every request demands the write of block 2, and none looks for the head.
            let head = log.requests.first().and_then(|r| r.min_sequence);
            for request in &log.requests {
                assert!(request.min_sequence.is_some(), "k = {k}: {what}");
                assert_eq!(request.min_sequence, head, "k = {k}: {what}");
                assert!(!request.reads.contains("TIP"), "k = {k}: {what}");
            }
            if k > log.requests.len() {
                break;
            }
            // The next call starts at block 3.
            let answer = common::call(&server, method, params.clone()).await;
            assert_eq!([answer], new[..], "after k = {k}: {what}");
            let after = recorder.take(&prefix).requests;
            assert!(
                after.iter().all(|r| r.min_sequence == Some(log.committed)),
                "{what}"
            );
            k += 1;
        }
    });
    stream::iter(runs).buffer_unordered(64).count().await;
}

/// Each call of a batch looks for the head itself.
#[tokio::test(flavor = "multi_thread")]
async fn calls_of_a_batch_have_heads_of_their_own() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let (client, recorder) = (&StoreClient::new(&url), &Recorder::new(&url));
    let chain = &Chain::new();
    chain.write(&space(client, "batch/"), 1).await;
    let server = server(recorder.space("batch/"), chain.id);
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber"});
    let batch = json!([request, request]).to_string();
    let reply = server.handle(batch.as_bytes()).await;
    let reply: Value = serde_json::from_str(&reply.unwrap()).unwrap();
    assert_eq!([&reply[0]["result"], &reply[1]["result"]], ["0x0", "0x0"]);
    assert_eq!(recorder.take("batch/").reads(), ["TIP", "TIP"]);
}

/// Publishes a block when a transaction is submitted.
struct Publisher {
    client: StoreClient,
    block: StoreWriteBatch,
}

impl RpcExtensions for Publisher {
    fn supports_submit(&self) -> bool {
        true
    }

    fn submit_raw_transaction(&self, raw: Bytes) -> BoxFuture<'_, Result<B256, ExtensionError>> {
        Box::pin(async move {
            self.block.commit(&self.client).await.unwrap();
            Ok(keccak256(raw))
        })
    }
}

/// A request that waits for its transaction finds it in a block after the head that its handler saw.
#[tokio::test(flavor = "multi_thread")]
async fn a_submitted_transaction_is_found_after_the_head() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let chain = Chain::new();
    let space = space(&client, "submit/");
    let writer = chain.write(&space, 3).await;
    let block = publication(&chain, &writer, false).remove(0);
    let publisher = Publisher { client, block };
    let reader = Reader::from_store(space, chain.id);
    let server = RpcServer::builder(reader, rules(), publisher, config())
        .wrap(methods::EthSendRawTransactionSync, async |ctx, _| {
            assert_eq!(ctx.head().await?.number(), 2);
            Ok(Override::Continue)
        })
        .build();
    let method = "eth_sendRawTransactionSync";
    let params = json!([chain.blocks[3].transactions[0]]);
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let reply = server.handle(request.to_string().as_bytes()).await;
    let reply: Value = serde_json::from_str(&reply.unwrap()).unwrap();
    assert_eq!(reply["result"]["blockNumber"], "0x3", "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn half_written_blocks_are_invisible() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let chain = Chain::new();
    let calls = calls(&chain, 0);
    chain.write(&space(&client, "new/"), 4).await;
    let new = answers(&space(&client, "new/"), &chain, &calls).await;

    // Stop after every row.
    let space = space(&client, "split/");
    let writer = chain.write(&space, 3).await;
    let old = answers(&space, &chain, &calls).await;
    let block = &chain.prepared[3];
    let mut rows = StoreWriteBatch::new();
    writer.stage_block(block, &mut rows).unwrap();
    for (row, batch) in (0..).zip(rows.split(NonZeroUsize::MIN, NonZeroUsize::MAX).unwrap()) {
        batch.commit(&client).await.unwrap();
        let answers = answers(&space, &chain, &calls).await;
        for ((call, answer), old) in calls.iter().zip(answers).zip(&old) {
            assert_eq!(answer, *old, "{call:?} after row {row}");
        }
    }

    // A retry writes every row again, then publishes.
    let mut retry = StoreWriteBatch::new();
    writer.stage_block(block, &mut retry).unwrap();
    retry.commit(&client).await.unwrap();
    assert_eq!(answers(&space, &chain, &calls).await, old);
    let mut head = StoreWriteBatch::new();
    writer
        .stage_head(block.number(), block.hash(), &mut head)
        .unwrap();
    head.commit(&client).await.unwrap();
    assert_eq!(answers(&space, &chain, &calls).await, new);
}

/// A server that has answered at one head answers at the next one like a server that has not.
#[tokio::test(flavor = "multi_thread")]
async fn warm_servers_follow_the_head() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let chain = Chain::new();
    let calls = calls(&chain, 0);
    let space = space(&client, "warm/");
    let writer = chain.write(&space, 3).await;
    let server = server(space.clone(), chain.id);
    let ask = async || {
        let mut answers = Vec::new();
        for (method, params) in &calls {
            answers.push(call(&server, method, params.clone()).await);
        }
        answers
    };

    let old = ask().await;
    for batch in publication(&chain, &writer, false) {
        batch.commit(&client).await.unwrap();
    }
    let new = ask().await;
    assert_ne!(new, old);
    assert_eq!(new, answers(&space, &chain, &calls).await);
}

/// A filter reports every block and log once and in order, whatever is published during a poll.
#[tokio::test(flavor = "multi_thread")]
async fn filters_report_a_block_once() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let chain = Chain::new();

    // What a filter installed at block 0 reports in all, and how much of it is in block 3.
    let hashes: Vec<_> = chain.blocks[1..].iter().map(|b| json!(b.hash)).collect();
    let logs = {
        chain.write(&space(&client, "new/"), 4).await;
        let server = server(space(&client, "new/"), chain.id);
        let logs = call(&server, "eth_getLogs", json!([{"fromBlock": "0x1"}])).await;
        logs["result"].as_array().unwrap().clone()
    };
    let last = logs
        .iter()
        .filter(|log| log["blockNumber"] == "0x3")
        .count();
    assert!(0 < last && last < logs.len());

    let recorder = Recorder::new(&url);
    let runs = [
        ("eth_newBlockFilter", json!([]), hashes, 1),
        ("eth_newFilter", json!([{}]), logs, last),
    ]
    .into_iter()
    .flat_map(|run| [(false, run.clone()), (true, run)])
    .flat_map(|run| (1..=6).map(move |k| (k, run.clone())))
    .map(async |(k, (split, (install, params, expected, last)))| {
        // The first poll has blocks 1 and 2 to report. Block 3 is published before its request
        // `k`, or else before the second poll.
        let prefix = format!("{install}-{split}-{k}/");
        let writer = chain.write(&space(&client, &prefix), 1).await;
        let server = server(recorder.space(&prefix), chain.id);
        let id = call(&server, install, params).await["result"].clone();
        let mut blocks = StoreWriteBatch::new();
        for block in &chain.prepared[1..3] {
            writer.stage_block_atomic(block, &mut blocks).unwrap();
        }
        blocks.commit(&client).await.unwrap();
        recorder.take(&prefix);
        recorder.write_before(&prefix, k, publication(&chain, &writer, split));

        let first = call(&server, "eth_getFilterChanges", json!([id])).await;
        recorder.flush(&prefix).await;
        let second = call(&server, "eth_getFilterChanges", json!([id])).await;

        let what = format!("{install}, k = {k}, split = {split}");
        let mut reported = first["result"].as_array().expect(&what).clone();
        let stop = reported.len();
        assert!(
            stop == expected.len() || stop == expected.len() - last,
            "part of a block: {what}"
        );
        reported.extend(second["result"].as_array().expect(&what).clone());
        assert_eq!(reported, expected, "{what}");
    });
    stream::iter(runs).buffer_unordered(64).count().await;
}
