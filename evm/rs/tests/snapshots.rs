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

use common::{
    call, server, space, Chain, Log, Recorder, StoreRequest, BOB, CONTRACT_ADDR, DELETED,
    EVENT_TOPIC, RECREATED,
};
use exoware_evm::Writer;
use exoware_sdk::{PrefixedStoreClient, StoreClient, StoreWriteBatch};
use futures::{future::join_all, stream, StreamExt as _};
use serde_json::{json, Value};
use std::num::NonZeroUsize;

type Call = (&'static str, Value);

/// A call of every method that reads the Store.
fn calls(chain: &Chain) -> Vec<Call> {
    let hash = chain.blocks[3].hash;
    let tx = chain.tx(3, 1);
    let at_hash = json!({ "blockHash": hash });
    let tracer = json!({"tracer": "callTracer"});
    let read = json!({"to": RECREATED});
    let deleted = json!({"to": DELETED});
    vec![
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
        // Logs.
        ("eth_getLogs", json!([{"fromBlock": "0x0"}])),
        (
            "eth_getLogs",
            json!([{"fromBlock": "0x0", "address": CONTRACT_ADDR}]),
        ),
        (
            "eth_getLogs",
            json!([{"fromBlock": "0x0", "topics": [EVENT_TOPIC]}]),
        ),
        (
            "eth_getLogs",
            json!([{"fromBlock": "0x0", "address": CONTRACT_ADDR, "topics": [EVENT_TOPIC]}]),
        ),
        ("eth_getLogs", json!([at_hash])),
        // Replays.
        ("debug_traceTransaction", json!([tx, tracer])),
        ("debug_traceBlockByNumber", json!(["latest", tracer])),
        ("debug_traceBlockByHash", json!([hash, tracer])),
        ("trace_block", json!(["latest"])),
        ("trace_transaction", json!([tx])),
        ("trace_filter", json!([{"fromBlock": "0x1"}])),
        ("trace_filter", json!([{ "blockHash": hash }])),
    ]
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

/// Makes one call with cold caches. Returns the answer and the requests it took.
async fn record(
    recorder: &Recorder,
    prefix: &str,
    chain: &Chain,
    (method, params): &Call,
) -> (Value, Log) {
    let server = server(recorder.space(prefix), chain.id);
    let answer = call(&server, method, params.clone()).await;
    (answer, recorder.take(prefix))
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_are_whole_when_a_block_is_published_during_the_call() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let (client, recorder) = (&StoreClient::new(&url), &Recorder::new(&url));
    let chain = &Chain::new();
    chain.write(&space(client, "old/"), 3).await;
    chain.write(&space(client, "new/"), 4).await;

    // The two answers each call may give, and a run for every request it may make.
    let mut runs = Vec::new();
    let mut base = StoreWriteBatch::new();
    for (index, call) in calls(chain).into_iter().enumerate() {
        let (old, before) = record(recorder, "old/", chain, &call).await;
        let (new, after) = record(recorder, "new/", chain, &call).await;
        assert!(new.get("result").is_some(), "{call:?}: {new}");
        assert_ne!(old, new, "{call:?}");
        let most = before.requests.len().max(after.requests.len());
        for (split, k) in [false, true]
            .into_iter()
            .flat_map(|split| (1..=most).map(move |k| (split, k)))
        {
            let prefix = format!("{index}-{split}-{k}/");
            let writer = chain.stage(&space(client, &prefix), 3, &mut base).await;
            let answers = (old.clone(), new.clone());
            runs.push((call.clone(), split, k, most, prefix, writer, answers));
        }
    }
    let written = base.commit(client).await.unwrap();

    let runs = runs.into_iter().map(async |run| {
        let (call, split, k, most, prefix, writer, (old, new)) = run;
        recorder.write_before(&prefix, k, publication(chain, &writer, split));
        let (answer, log) = record(recorder, &prefix, chain, &call).await;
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

#[tokio::test(flavor = "multi_thread")]
async fn half_written_blocks_are_invisible() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let chain = Chain::new();
    let calls = calls(&chain);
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
    let calls = calls(&chain);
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
