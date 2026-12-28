//! A server that holds the head and recent blocks: what it still asks the Store, and how the task
//! that keeps them current handles what a subscription can do.

mod common;

use axum::{
    body::{Body, Bytes},
    extract::Request,
    http::StatusCode,
    response::Response,
    Router,
};
use buffa::Message as _;
use common::{
    add_calldata, binary, call, config, rules, space, until, Chain, Recorder, StoreRequest, Ws,
    BOB, CONTRACT_ADDR, DELETED, EVENT_TOPIC, LOAD, RECREATED,
};
use exoware_evm::{Reader, RpcConfig, RpcServer, StandardEvmRules, StoreConfig};
use exoware_sdk::{proto::query::RangeManyRequest, Key, StoreClient, StoreWriteBatch};
use futures::FutureExt as _;
use serde_json::{json, Value};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

const PREFIX: &str = "chain/";
const MEMORY: usize = 64 * 1024 * 1024;

type Server = RpcServer<StandardEvmRules>;

/// The block that `server` answers `latest` at.
async fn latest(server: &Server) -> Value {
    call(server, "eth_blockNumber", json!([])).await["result"].clone()
}

/// Waits until `server` holds block `number`.
async fn until_head(server: &Server, number: u64) {
    let number = json!(format!("{number:#x}"));
    until("the head moves", async || latest(server).await == number).await;
}

/// Writes blocks `from..to` of `chain` in one batch, with their heads. Returns its sequence.
async fn publish(url: &str, chain: &Chain, from: usize, to: usize) -> u64 {
    let client = StoreClient::new(url);
    let mut batch = StoreWriteBatch::new();
    let writer = chain.write(&space(&client, PREFIX), 0).await;
    for block in &chain.prepared[from..to] {
        writer.stage_block_atomic(block, &mut batch).unwrap();
    }
    batch.commit(&client).await.unwrap()
}

/// The Store requests of each call, with the head at block 3 and either every block or none in
/// memory. The answers do not depend on it.
#[tokio::test(flavor = "multi_thread")]
async fn requests_with_a_held_head() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    let written = publish(&url, &chain, 0, 4).await;
    let recorder = Recorder::new(&url);
    let bare = common::server(space(&StoreClient::new(&url), PREFIX), chain.id);

    let hash = chain.blocks[3].hash;
    let tx = chain.tx(3, 1);
    let by_hash = json!([{ "blockHash": hash }]);
    let slot = "ACCOUNT_CLEAR STORAGE";
    let header = "HEAD HEADER";
    let body = "HEAD HEADER TXS ITEM";
    let receipts = "HEAD RECEIPTS";
    let fees = "HEAD HEADER EXEC";
    let read = json!({"to": RECREATED});
    let add = json!({"to": CONTRACT_ADDR, "data": add_calldata(1)});
    let ranged = json!([{"fromBlock": "0x0"}]);
    let filtered = json!([{"fromBlock": "0x0", "address": CONTRACT_ADDR, "topics": [EVENT_TOPIC]}]);
    let absent = json!([{"fromBlock": "0x0", "address": BOB}]);

    // The third column is for a server without blocks in memory. Hashes of recent blocks are held
    // apart from them, so no call reads one for `BLOCKHASH`.
    let calls: Vec<(&str, Value, Vec<&str>)> = vec![
        // The head, which has its header.
        ("eth_blockNumber", json!([]), vec![]),
        ("eth_blobBaseFee", json!([]), vec![]),
        ("eth_coinbase", json!([]), vec![]),
        ("eth_getHeaderByNumber", json!(["latest"]), vec![]),
        ("debug_getRawHeader", json!(["latest"]), vec![]),
        (
            "eth_getBlockTransactionCountByNumber",
            json!(["latest"]),
            vec![],
        ),
        ("eth_getUncleCountByBlockNumber", json!(["0x1"]), vec![]),
        // Fees.
        ("eth_gasPrice", json!([]), vec![fees]),
        ("eth_maxPriorityFeePerGas", json!([]), vec![fees]),
        (
            "eth_feeHistory",
            json!(["0x4", "latest", [50.0]]),
            vec![fees],
        ),
        ("eth_feeHistory", json!(["0x2", "0x2", [50.0]]), vec![fees]),
        // Blocks.
        (
            "eth_getBlockByNumber",
            json!(["latest", false]),
            vec!["HEAD HEADER ITEM"],
        ),
        ("eth_getBlockByNumber", json!(["0x1", true]), vec![body]),
        (
            "eth_getBlockByHash",
            json!([hash, false]),
            vec!["BLOCK_HASH", "HEAD HEADER ITEM"],
        ),
        (
            "eth_getBlockByHash",
            json!([hash, true]),
            vec!["BLOCK_HASH", body],
        ),
        ("eth_getHeaderByNumber", json!(["0x1"]), vec![header]),
        (
            "eth_getHeaderByHash",
            json!([chain.blocks[1].hash]),
            vec!["BLOCK_HASH", header],
        ),
        (
            "eth_getBlockTransactionCountByNumber",
            json!(["0x1"]),
            vec![header],
        ),
        (
            "eth_getBlockTransactionCountByHash",
            json!([hash]),
            vec!["BLOCK_HASH"],
        ),
        (
            "eth_getUncleCountByBlockHash",
            json!([hash]),
            vec!["BLOCK_HASH"],
        ),
        ("eth_getBlockReceipts", json!(["latest"]), vec![receipts]),
        (
            "eth_getBlockReceipts",
            by_hash.clone(),
            vec!["BLOCK_HASH", receipts],
        ),
        ("debug_getRawBlock", json!(["0x2"]), vec![body]),
        ("debug_getRawReceipts", json!(["0x2"]), vec![receipts]),
        // Transactions.
        (
            "eth_getTransactionReceipt",
            json!([tx]),
            vec!["TX", "HEAD RECEIPTS:1"],
        ),
        (
            "eth_getTransactionByHash",
            json!([tx]),
            vec!["TX", "HEAD HEADER TXS:1"],
        ),
        (
            "eth_getRawTransactionByHash",
            json!([tx]),
            vec!["TX", "HEAD HEADER TXS:1"],
        ),
        (
            "debug_getRawTransaction",
            json!([tx]),
            vec!["TX", "HEAD HEADER TXS:1"],
        ),
        (
            "eth_getTransactionByBlockNumberAndIndex",
            json!(["latest", "0x1"]),
            vec!["HEAD HEADER TXS:1"],
        ),
        (
            "eth_getTransactionByBlockHashAndIndex",
            json!([hash, "0x1"]),
            vec!["BLOCK_HASH", "HEAD HEADER TXS:1"],
        ),
        // Logs.
        ("eth_getLogs", by_hash, vec!["BLOCK_HASH", receipts]),
        ("eth_getLogs", ranged, vec!["RECEIPTS"]),
        ("eth_getLogs", filtered, vec!["LOG_ADDRESS LOG_TOPIC"]),
        ("eth_getLogs", absent, vec!["LOG_ADDRESS"]),
    ];
    // Neither server has read any state yet.
    let state: Vec<(&str, Value, Vec<&str>)> = vec![
        ("eth_getBalance", json!([BOB, "latest"]), vec!["ACCOUNT"]),
        ("eth_getBalance", json!([BOB, "0x1"]), vec!["ACCOUNT"]),
        (
            "eth_getTransactionCount",
            json!([chain.alice, "latest"]),
            vec!["ACCOUNT"],
        ),
        (
            "eth_getStorageAt",
            json!([RECREATED, "0x1", "latest"]),
            vec![slot],
        ),
        (
            "eth_getCode",
            json!([DELETED, "0x2"]),
            vec!["ACCOUNT", "CODE"],
        ),
        (
            "eth_call",
            json!([read, "latest"]),
            vec!["ACCOUNT", "CODE", slot],
        ),
        (
            "eth_estimateGas",
            json!([add, "latest"]),
            vec!["ACCOUNT", "CODE", slot],
        ),
    ];

    for bytes in [MEMORY, 0] {
        let calls = calls.iter().map(|call| (call, bytes > 0));
        let state = state.iter().map(|call| (call, false));
        for ((method, params, expected), in_memory) in calls.chain(state) {
            // A new server for each call, since bytecode stays cached.
            let (server, _streams, _stream) = recorder.follow(PREFIX, chain.id, 3, bytes).await;
            let answer = call(&server, method, params.clone()).await;
            let log = recorder.take(PREFIX);
            let what = format!("{method} {params}, {bytes} bytes");
            let expected = if in_memory { &[][..] } else { expected };
            assert_eq!(log.reads(), expected, "{what}");
            for request in &log.requests {
                assert!(
                    request.min_sequence >= Some(written),
                    "older replica: {what}"
                );
            }
            assert!(answer.get("result").is_some(), "{what}: {answer}");
            assert_eq!(answer, call(&bare, method, params.clone()).await, "{what}");
        }
    }
}

/// A filter goes past a block with more logs than a reply may have, and says so once. Blocks in memory
/// are not read for that.
#[tokio::test(flavor = "multi_thread")]
async fn filters_pass_over_blocks_with_too_many_logs() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    publish(&url, &chain, 0, 4).await;
    let recorder = Recorder::new(&url);
    for bytes in [MEMORY, 0] {
        let config = RpcConfig {
            max_log_results: 1,
            recent_block_bytes: bytes,
            ..config()
        };
        let follow = recorder.follow_with(PREFIX, chain.id, 3, config);
        let (server, _streams, _stream) = follow.await;
        let from_first = json!([{"fromBlock": "0x1"}]);
        let id = call(&server, "eth_newFilter", from_first).await["result"].clone();
        let poll = async || call(&server, "eth_getFilterChanges", json!([id])).await;

        // Blocks 1 and 3 have two logs, and block 2 has one.
        for number in [1, 2, 3] {
            let reply = poll().await;
            if number == 2 {
                let logs = reply["result"].as_array().unwrap();
                assert_eq!(logs.len(), 1, "{reply}");
                assert_eq!(logs[0]["blockNumber"], "0x2");
            } else {
                let error = &reply["error"];
                assert_eq!(error["code"], -32005, "{reply}");
                let message = error["message"].as_str().unwrap();
                let start = format!("block {number} alone matches more logs");
                assert!(message.starts_with(&start), "{message}");
            }
        }
        assert_eq!(poll().await["result"], json!([]));
        assert_eq!(recorder.take(PREFIX).requests.is_empty(), bytes > 0);
    }
}

/// A range of as many blocks as allowed is answered, and of one more is refused, from memory and
/// from the Store alike.
#[tokio::test(flavor = "multi_thread")]
async fn log_ranges_are_limited() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    publish(&url, &chain, 0, 4).await;
    let recorder = Recorder::new(&url);
    for bytes in [MEMORY, 0] {
        let config = RpcConfig {
            max_log_blocks: 2,
            recent_block_bytes: bytes,
            ..config()
        };
        let follow = recorder.follow_with(PREFIX, chain.id, 3, config);
        let (server, _streams, _stream) = follow.await;
        let ask = async |from: &str| {
            let filter = json!([{ "fromBlock": from }]);
            call(&server, "eth_getLogs", filter).await
        };
        // Block 2 has one log, and block 3 has two.
        let logs = ask("0x2").await["result"].as_array().map(Vec::len);
        assert_eq!(logs, Some(3));
        let reply = ask("0x1").await;
        assert_eq!(reply["error"]["code"], -32005, "{reply}");
        let message = "query exceeds max block range 2";
        assert_eq!(reply["error"]["message"], message);
    }
}

/// A block whose logs do not fit next to the other replies of a batch is reported by the next poll.
#[tokio::test(flavor = "multi_thread")]
async fn filters_keep_blocks_that_a_batch_has_no_room_for() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    publish(&url, &chain, 0, 2).await;
    let config = RpcConfig {
        // Block 1 has two logs of about 600 bytes.
        max_response_bytes: 1_800,
        ..config()
    };
    let reader = Reader::from_store(space(&StoreClient::new(&url), PREFIX), chain.id);
    let server = RpcServer::new(reader, rules(), config);
    let mut filters = Vec::new();
    for _ in 0..2 {
        let from_first = json!([{"fromBlock": "0x1"}]);
        filters.push(call(&server, "eth_newFilter", from_first).await["result"].clone());
    }
    let polls: Vec<_> = filters
        .iter()
        .map(|id| json!({"jsonrpc": "2.0", "id": 1, "method": "eth_getFilterChanges", "params": [id]}))
        .collect();
    let replies = server.handle(json!(polls).to_string().as_bytes()).await;
    let replies: Vec<Value> = serde_json::from_str(&replies.unwrap()).unwrap();
    assert_eq!(replies.len(), 2);

    let mut refused = 0;
    for (id, reply) in filters.iter().zip(&replies) {
        let next = call(&server, "eth_getFilterChanges", json!([id])).await;
        let left = next["result"].as_array().unwrap().len();
        match reply["result"].as_array() {
            Some(logs) => assert_eq!((logs.len(), left), (2, 0)),
            None => {
                assert_eq!(reply["error"]["code"], -32005, "{reply}");
                assert_eq!(left, 2, "{next}");
                refused += 1;
            }
        }
    }
    assert_eq!(refused, 1, "{replies:?}");
}

/// Filters report new blocks and logs from memory.
#[tokio::test(flavor = "multi_thread")]
async fn filter_polls_need_no_requests() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    publish(&url, &chain, 0, 2).await;
    let recorder = Recorder::new(&url);
    let (server, _streams, stream) = recorder.follow(PREFIX, chain.id, 1, MEMORY).await;

    let blocks = call(&server, "eth_newBlockFilter", json!([])).await["result"].clone();
    let logs = call(&server, "eth_newFilter", json!([{}])).await["result"].clone();
    assert!(recorder.take(PREFIX).requests.is_empty());
    let sequence = publish(&url, &chain, 2, 4).await;
    let [_, _, second, third] = &chain.blocks[..] else {
        panic!("four blocks");
    };
    stream.heads(PREFIX, sequence, &[second]);
    stream.heads(PREFIX, sequence, &[third]);
    until_head(&server, 3).await;
    assert_eq!(recorder.take(PREFIX).loads(), [2, 3]);

    let found = call(&server, "eth_getFilterChanges", json!([blocks])).await;
    assert_eq!(found["result"], json!([second.hash, third.hash]));
    let found = call(&server, "eth_getFilterChanges", json!([logs])).await;
    assert_eq!(recorder.take(PREFIX).reads(), Vec::<&str>::new());
    let bare = common::server(space(&StoreClient::new(&url), PREFIX), chain.id);
    let expected = call(&bare, "eth_getLogs", json!([{"fromBlock": "0x2"}])).await;
    assert!(expected["result"].as_array().unwrap().len() > 1);
    assert_eq!(found["result"], expected["result"]);
}

/// A block written after the first read and before the subscription is delivered.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_before_the_subscription_is_not_missed() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    let client = StoreClient::new(&url);
    let writer = chain.write(&space(&client, PREFIX), 3).await;
    let recorder = Recorder::new(&url);
    let mut block = StoreWriteBatch::new();
    let prepared = &chain.prepared[3];
    writer.stage_block_atomic(prepared, &mut block).unwrap();
    // The first request finds block 2, and the second loads it.
    recorder.write_before(PREFIX, 2, vec![block]);

    let reader = Reader::from_store(recorder.space(PREFIX), chain.id);
    let server = RpcServer::new(reader, rules(), config());
    server.start_head_task();
    let loaded = |log: &common::Log| log.loads().contains(&3);
    recorder.until(PREFIX, "block 3 is delivered", loaded).await;
    until_head(&server, 3).await;
    let log = recorder.take(PREFIX);
    assert_eq!(log.requests[0].reads, "TIP");
    assert_eq!(log.loads()[0], 2);
    let subscriptions = log.requests.iter().filter(|r| r.reads == "SUBSCRIBE");
    let since: Vec<_> = subscriptions.map(|r| r.min_sequence).collect();
    // The first read was at the write before block 3.
    assert_eq!(since, [Some(log.committed)]);
}

/// Events that repeat or go back change nothing, and events that skip blocks lose none.
#[tokio::test(flavor = "multi_thread")]
async fn clients_hear_of_each_block_once_and_in_order() {
    /// Blocks named by each event, and the loads they cause with and without memory.
    type Case<'a> = (&'a [&'a [usize]], &'a [u64], &'a [u64]);
    let chain = Chain::new();
    // The newest block comes first. Without memory, it is loaded again when its turn comes.
    let cases: [Case<'_>; 5] = [
        (&[&[1], &[2], &[3]], &[1, 2, 3], &[1, 2, 3]),
        (
            &[&[1], &[1], &[2], &[1], &[0], &[2], &[3], &[3]],
            &[1, 2, 3],
            &[1, 2, 3],
        ),
        // Several heads in one write, in any order.
        (&[&[1, 2, 3]], &[3, 1, 2], &[3, 1, 2, 3]),
        (&[&[1], &[3, 2]], &[1, 3, 2], &[1, 3, 2, 3]),
        // A skipped height.
        (&[&[1], &[3], &[2]], &[1, 3, 2], &[1, 3, 2, 3]),
    ];
    for (events, with_memory, without) in cases {
        for (bytes, loads) in [(MEMORY, with_memory), (0, without)] {
            let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
            let recorder = Recorder::new(&url);
            publish(&url, &chain, 0, 1).await;
            let (server, mut streams, stream) = recorder.follow(PREFIX, chain.id, 0, bytes).await;
            let mut ws = Ws::connect(&server).await;
            ws.call("eth_subscribe", json!(["newHeads"])).await;
            let sequence = publish(&url, &chain, 1, 4).await;
            for event in events {
                let blocks: Vec<_> = event.iter().map(|&number| &chain.blocks[number]).collect();
                stream.heads(PREFIX, sequence, &blocks);
            }
            let what = format!("{events:?}, {bytes} bytes");
            assert_eq!(ws.heads(3).await, ["0x1", "0x2", "0x3"], "{what}");
            // The task has handled every event before it opens the stream again.
            stream.close();
            streams.recv().await.unwrap();
            let reply = ws.call("eth_chainId", json!([])).await;
            assert!(reply.get("result").is_some(), "{what}: {reply}");
            assert_eq!(recorder.take(PREFIX).loads(), loads, "{what}");
        }
    }
}

/// However the stream ends, the task starts again from the Store's newest block.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_stream_is_opened_again() {
    for evict in [false, true] {
        let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
        let chain = Chain::new();
        publish(&url, &chain, 0, 1).await;
        let recorder = Recorder::new(&url);
        let (server, mut streams, stream) = recorder.follow(PREFIX, chain.id, 0, MEMORY).await;
        let mut ws = Ws::connect(&server).await;
        ws.call("eth_subscribe", json!(["newHeads"])).await;

        // Two blocks are published while no stream is open.
        let first = publish(&url, &chain, 1, 2).await;
        stream.heads(PREFIX, first, &[&chain.blocks[1]]);
        assert_eq!(ws.heads(1).await, ["0x1"]);
        let second = publish(&url, &chain, 2, 4).await;
        if evict {
            stream.evict();
        } else {
            stream.close();
        }
        let stream = streams.recv().await.unwrap();
        assert_eq!(latest(&server).await, "0x3");
        assert_eq!(stream.since, Some(second + 1));

        // The new stream may repeat what clients know.
        stream.heads(PREFIX, first, &[&chain.blocks[1]]);
        stream.heads(PREFIX, second, &[&chain.blocks[2], &chain.blocks[3]]);
        stream.close();
        streams.recv().await.unwrap();
        assert_eq!(ws.heads(2).await, ["0x2", "0x3"]);
        let reply = ws.call("eth_chainId", json!([])).await;
        assert!(reply.get("result").is_some(), "{reply}");
    }
}

/// A stream that says nothing looks healthy. The poll finds the block and installs it, and a new
/// stream is opened.
#[tokio::test(flavor = "multi_thread")]
async fn the_poll_repairs_a_silent_stream() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    publish(&url, &chain, 0, 3).await;
    let recorder = Recorder::new(&url);
    let mut streams = recorder.streams(PREFIX);
    let config = RpcConfig {
        head_poll_interval: Duration::from_millis(50),
        ..config()
    };
    let reader = Reader::from_store(recorder.space(PREFIX), chain.id);
    let server = RpcServer::new(reader, rules(), config);
    server.start_head_task();
    let silent = streams.recv().await.unwrap();
    let mut ws = Ws::connect(&server).await;
    ws.call("eth_subscribe", json!(["newHeads"])).await;

    let sequence = publish(&url, &chain, 3, 4).await;
    assert_eq!(ws.heads(1).await, ["0x3"]);
    assert_eq!(latest(&server).await, "0x3");
    silent.closed().await;
    assert!(streams.recv().await.unwrap().since > Some(sequence));
}

/// The poll installs the head that it finds. It does not have to find it a second time.
#[tokio::test(flavor = "multi_thread")]
async fn the_poll_installs_the_head_it_finds() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    let client = StoreClient::new(&url);
    let writer = chain.write(&space(&client, PREFIX), 3).await;
    let recorder = Recorder::new(&url);
    let mut streams = recorder.streams(PREFIX);
    let config = RpcConfig {
        head_poll_interval: Duration::from_millis(50),
        ..config()
    };
    let reader = Reader::from_store(recorder.space(PREFIX), chain.id);
    let server = RpcServer::new(reader, rules(), config);
    server.start_head_task();
    let _silent = streams.recv().await.unwrap();
    until_head(&server, 2).await;

    // Block 3 is written right before a request. Only the first lookup after it is answered.
    let written = Arc::new(AtomicBool::new(false));
    let (after, mut found) = (written.clone(), false);
    recorder.refuse(PREFIX, move |request| {
        let lookup = request.reads == "TIP" && after.load(Ordering::SeqCst);
        lookup && std::mem::replace(&mut found, true)
    });
    recorder.when_written(PREFIX, move |_| {
        written.store(true, Ordering::SeqCst);
        async {}.boxed()
    });
    let mut block = StoreWriteBatch::new();
    writer
        .stage_block_atomic(&chain.prepared[3], &mut block)
        .unwrap();
    recorder.write_before(PREFIX, 1, vec![block]);
    let installed = tokio::time::timeout(Duration::from_secs(10), until_head(&server, 3));
    installed.await.expect("the poll looks the head up again");
}

/// The first head lookup gets no answer. The poll finds the head, and the task starts over.
#[tokio::test(flavor = "multi_thread")]
async fn the_poll_repairs_a_stuck_lookup() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    publish(&url, &chain, 0, 3).await;
    let recorder = Recorder::new(&url);
    let mut streams = recorder.streams(PREFIX);
    let mut stuck = true;
    recorder.stall(PREFIX, move |request| {
        request.reads == "TIP" && std::mem::take(&mut stuck)
    });
    let config = RpcConfig {
        head_poll_interval: Duration::from_millis(50),
        ..config()
    };
    let reader = Reader::from_store(recorder.space(PREFIX), chain.id);
    let server = RpcServer::new(reader, rules(), config);
    server.start_head_task();

    // The lookup gives up after half a minute, which is much longer than this.
    let opened = tokio::time::timeout(Duration::from_secs(10), streams.recv());
    opened.await.expect("the task waits for the lookup");
    assert_eq!(latest(&server).await, "0x2");
}

/// The first lookup gets no answer on a chain without blocks. What the poll finds is enough to serve.
#[tokio::test(flavor = "multi_thread")]
async fn the_poll_finds_a_chain_without_blocks() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let recorder = Recorder::new(&url);
    let mut stuck = true;
    recorder.stall(PREFIX, move |request| {
        request.reads == "TIP" && std::mem::take(&mut stuck)
    });
    let config = RpcConfig {
        head_poll_interval: Duration::from_millis(50),
        ..config()
    };
    let reader = Reader::from_store(recorder.space(PREFIX), Chain::new().id);
    let server = RpcServer::new(reader, rules(), config);
    server.start_head_task();

    // The lookup gives up after half a minute, which is much longer than this.
    let ready = tokio::time::timeout(Duration::from_secs(10), server.ready());
    ready.await.expect("the server waits for the lookup");
}

/// A block load that gets no answer holds the head back only until the next poll.
#[tokio::test(flavor = "multi_thread")]
async fn the_poll_repairs_a_stuck_load() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    let written = publish(&url, &chain, 0, 3).await;
    let recorder = Recorder::new(&url);
    let mut streams = recorder.streams(PREFIX);
    let config = RpcConfig {
        head_poll_interval: Duration::from_millis(50),
        ..config()
    };
    let reader = Reader::from_store(recorder.space(PREFIX), chain.id);
    let server = RpcServer::new(reader, rules(), config);
    server.start_head_task();
    let stream = streams.recv().await.unwrap();
    until_head(&server, 2).await;

    // The stream reports block 3 first, so the load that gets no answer is its own.
    let mut stuck = true;
    recorder.stall(PREFIX, move |request| {
        request.reads == LOAD && request.blocks == [3] && std::mem::take(&mut stuck)
    });
    stream.heads(PREFIX, written, &[&chain.blocks[3]]);
    let asked = |log: &common::Log| log.loads().contains(&3);
    recorder.until(PREFIX, "block 3 is asked for", asked).await;
    let sequence = publish(&url, &chain, 3, 4).await;
    // The load gives up after half a minute, which is much longer than this.
    let repaired = tokio::time::timeout(Duration::from_secs(10), until_head(&server, 3));
    repaired.await.expect("the head waits for the load");
    // The stream did not keep up, so another one is opened.
    stream.closed().await;
    assert!(streams.recv().await.unwrap().since > Some(sequence));
}

/// A replica that refuses to load a new block does not lose it.
#[tokio::test(flavor = "multi_thread")]
async fn a_lagging_replica_delays_the_head() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    publish(&url, &chain, 0, 3).await;
    let recorder = Recorder::new(&url);
    let (server, mut streams, stream) = recorder.follow(PREFIX, chain.id, 2, MEMORY).await;

    let sequence = publish(&url, &chain, 3, 4).await;
    let mut lags = true;
    recorder.refuse(PREFIX, move |request| {
        request.reads == LOAD && std::mem::take(&mut lags)
    });
    stream.heads(PREFIX, sequence, &[&chain.blocks[3]]);
    streams.recv().await.unwrap();
    assert_eq!(latest(&server).await, "0x3");
    let log = recorder.take(PREFIX);
    assert_eq!(log.loads(), [3, 3]);
    let loads = log.requests.iter().filter(|r| r.reads == LOAD);
    assert!(loads.into_iter().all(|r| r.min_sequence >= Some(sequence)));
}

/// A block that is published without one of its rows never becomes the head.
#[tokio::test(flavor = "multi_thread")]
async fn a_broken_block_is_retried() {
    const EXEC: u8 = 0x07;
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    let client = StoreClient::new(&url);
    let space = space(&client, PREFIX);
    let writer = chain.write(&space, 3).await;
    let recorder = Recorder::new(&url);
    let (server, mut streams, stream) = recorder.follow(PREFIX, chain.id, 2, MEMORY).await;

    // Write block 3 without its fees.
    let mut staged = StoreWriteBatch::new();
    writer
        .stage_block_atomic(&chain.prepared[3], &mut staged)
        .unwrap();
    let is_fees = |key: &Key| key[PREFIX.len()] == EXEC;
    let mut batches = [StoreWriteBatch::new(), StoreWriteBatch::new()];
    for (key, value) in staged.entries() {
        let logical = space.decode_store_key(key).unwrap();
        let batch = &mut batches[usize::from(is_fees(key))];
        batch.push(&space, &logical, value.clone()).unwrap();
    }
    let [block, fees] = batches;
    assert_eq!(fees.len(), 1);
    let sequence = block.commit(&client).await.unwrap();
    stream.heads(PREFIX, sequence, &[&chain.blocks[3]]);

    let retried = |log: &common::Log| log.loads().len() >= 3;
    recorder.until(PREFIX, "block 3 is retried", retried).await;
    assert!(recorder
        .take(PREFIX)
        .loads()
        .iter()
        .all(|number| *number == 3));
    assert_eq!(latest(&server).await, "0x2");
    let price = call(&server, "eth_gasPrice", json!([])).await;
    assert!(price.get("result").is_some(), "{price}");

    fees.commit(&client).await.unwrap();
    streams.recv().await.unwrap();
    assert_eq!(latest(&server).await, "0x3");
}

/// A client that hears of a block finds it, its logs, and its state on the same server.
#[tokio::test(flavor = "multi_thread")]
async fn announced_blocks_can_be_queried() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    publish(&url, &chain, 0, 1).await;
    let recorder = Recorder::new(&url);
    let reader = Reader::from_store(recorder.space(PREFIX), chain.id);
    let server = RpcServer::new(reader, rules(), config());
    let bare = common::server(space(&StoreClient::new(&url), PREFIX), chain.id);

    // Each feed on its own, since either could be early.
    let mut heads = Ws::connect(&server).await;
    until("a head is held", async || {
        recorder.take(PREFIX);
        latest(&server).await;
        recorder.take(PREFIX).requests.is_empty()
    })
    .await;
    heads.call("eth_subscribe", json!(["newHeads"])).await;
    let mut logs = Ws::connect(&server).await;
    logs.call("eth_subscribe", json!(["logs", {}])).await;
    for (index, block) in chain.blocks.iter().enumerate().skip(1) {
        publish(&url, &chain, index, index + 1).await;
        let number = json!(format!("{index:#x}"));
        for ws in [&mut heads, &mut logs] {
            let message = ws.next().await["params"]["result"].clone();
            let named = message.get("blockNumber").or(message.get("number"));
            assert_eq!(named, Some(&number));
            assert_eq!(latest(&server).await, number);
            for (method, params) in [
                ("eth_getBlockByNumber", json!(["latest", true])),
                ("eth_getBlockByHash", json!([block.hash, false])),
                ("eth_getTransactionReceipt", json!([chain.tx(index, 0)])),
                ("eth_getLogs", json!([{ "blockHash": block.hash }])),
                ("eth_getTransactionCount", json!([chain.alice, "latest"])),
                ("eth_getStorageAt", json!([CONTRACT_ADDR, "0x0", "latest"])),
            ] {
                let answer = call(&server, method, params.clone()).await;
                assert!(!answer["result"].is_null(), "{method} {params}: {answer}");
                assert_eq!(answer, call(&bare, method, params).await);
            }
        }
        // The rest of the block's logs, as `eth_getLogs` returns them.
        let filter = json!([{ "blockHash": block.hash }]);
        let expected = call(&bare, "eth_getLogs", filter).await["result"].clone();
        for log in &expected.as_array().unwrap()[1..] {
            assert_eq!(logs.next().await["params"]["result"], *log);
        }
    }
}

/// A node that publishes a block itself needs no request, and no event, to serve it.
#[tokio::test(flavor = "multi_thread")]
async fn a_notified_block_is_the_head_at_once() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    publish(&url, &chain, 0, 2).await;
    let recorder = Recorder::new(&url);
    let (server, mut streams, stream) = recorder.follow(PREFIX, chain.id, 1, MEMORY).await;
    let mut ws = Ws::connect(&server).await;
    ws.call("eth_subscribe", json!(["newHeads"])).await;

    let second = publish(&url, &chain, 2, 3).await;
    server.notify_block(&chain.prepared[2], second);
    assert_eq!(latest(&server).await, "0x2");
    let receipt = json!([chain.tx(2, 0)]);
    let receipt = call(&server, "eth_getTransactionReceipt", receipt).await;
    assert_eq!(receipt["result"]["blockNumber"], "0x2");
    assert!(recorder.take(PREFIX).requests.is_empty());
    call(&server, "eth_getBalance", json!([BOB, "latest"])).await;
    let log = recorder.take(PREFIX);
    assert_eq!(log.reads(), ["ACCOUNT"]);
    assert_eq!(log.requests[0].min_sequence, Some(second));

    // The Store reports it too, and the node repeats itself. Neither goes back, or tells twice.
    let third = publish(&url, &chain, 3, 4).await;
    server.notify_block(&chain.prepared[3], third);
    server.notify_block(&chain.prepared[2], second);
    stream.heads(PREFIX, second, &[&chain.blocks[2]]);
    stream.heads(PREFIX, third, &[&chain.blocks[3]]);
    assert_eq!(latest(&server).await, "0x3");
    stream.close();
    streams.recv().await.unwrap();
    assert_eq!(ws.heads(2).await, ["0x2", "0x3"]);
    let reply = ws.call("eth_chainId", json!([])).await;
    assert!(reply.get("result").is_some(), "{reply}");
    assert!(recorder.take(PREFIX).loads().is_empty());
}

/// Without a head task, a notified block is announced, and requests find it in the Store.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_the_task_looks_up_every_head() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    publish(&url, &chain, 0, 2).await;
    let recorder = Recorder::new(&url);
    let server = common::server(recorder.space(PREFIX), chain.id);
    let second = publish(&url, &chain, 2, 3).await;
    server.notify_block(&chain.prepared[2], second);
    assert_eq!(latest(&server).await, "0x2");
    let log = recorder.take(PREFIX);
    assert_eq!(log.reads(), ["TIP"]);
    assert_eq!(log.requests[0].min_sequence, Some(second));
    // Nobody notifies the server of this one.
    publish(&url, &chain, 3, 4).await;
    assert_eq!(latest(&server).await, "0x3");
}

/// The task ends with the server. A reader that outlives it follows the Store again.
#[tokio::test(flavor = "multi_thread")]
async fn the_task_stops_with_the_server() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    publish(&url, &chain, 0, 3).await;
    let recorder = Recorder::new(&url);
    let (server, mut streams, stream) = recorder.follow(PREFIX, chain.id, 2, MEMORY).await;
    // Starting again changes nothing.
    server.start_head_task();
    let reader = server.reader().clone();
    assert_eq!(reader.cursor().await.unwrap(), Some(2));
    assert!(recorder.take(PREFIX).requests.is_empty());

    drop(server);
    stream.closed().await;
    publish(&url, &chain, 3, 4).await;
    until("the reader lets go of the head", async || {
        reader.cursor().await.unwrap() == Some(3)
    })
    .await;
    assert!(streams.try_recv().is_err());
}

/// A block missing from memory is read from the Store, and so is a range that includes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_gap_in_memory_falls_back_to_the_store() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    publish(&url, &chain, 0, 4).await;
    let recorder = Recorder::new(&url);
    // Block 1 cannot be loaded at start-up.
    recorder.refuse(PREFIX, |request| {
        request.reads == LOAD && request.blocks == [1]
    });
    let (server, _streams, _stream) = recorder.follow(PREFIX, chain.id, 3, MEMORY).await;
    let bare = common::server(space(&StoreClient::new(&url), PREFIX), chain.id);

    let fees = "HEAD HEADER EXEC";
    for (method, params, expected) in [
        (
            "eth_getBlockReceipts",
            json!(["0x1"]),
            vec!["HEAD RECEIPTS"],
        ),
        (
            "eth_getTransactionReceipt",
            json!([chain.tx(1, 1)]),
            vec!["TX", "HEAD RECEIPTS:1"],
        ),
        ("eth_getBlockReceipts", json!(["0x2"]), vec![]),
        (
            "eth_feeHistory",
            json!(["0x4", "latest", [50.0]]),
            vec![fees],
        ),
        ("eth_feeHistory", json!(["0x2", "latest", [50.0]]), vec![]),
        ("eth_gasPrice", json!([]), vec![fees]),
        (
            "eth_getLogs",
            json!([{"fromBlock": "0x0"}]),
            vec!["RECEIPTS"],
        ),
        ("eth_getLogs", json!([{"fromBlock": "0x2"}]), vec![]),
        // Not in memory does not mean unknown, and unknown takes a request to tell.
        (
            "eth_getTransactionReceipt",
            json!([chain.blocks[0].hash]),
            vec!["TX"],
        ),
    ] {
        let answer = call(&server, method, params.clone()).await;
        assert_eq!(
            recorder.take(PREFIX).reads(),
            expected,
            "{method} {params} {answer}"
        );
        assert_eq!(answer, call(&bare, method, params).await);
    }
}

/// A reply without the chain marker fails its own request, and leaves others as they are.
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_marker_does_not_weaken_other_requests() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    let written = publish(&url, &chain, 0, 4).await;
    let recorder = Recorder::new(&url);
    let server = common::server(recorder.space(PREFIX), chain.id);
    recorder.unmark(PREFIX, |request| request.reads == "ACCOUNT_CLEAR STORAGE");

    // The slot read runs while the code read waits for its account, before it asks for the code.
    let mut unrelated = StoreWriteBatch::new();
    let elsewhere = space(&StoreClient::new(&url), "elsewhere/");
    unrelated
        .push(&elsewhere, &Key::from_static(b"key"), b"value".as_slice())
        .unwrap();
    recorder.write_before(PREFIX, 2, vec![unrelated]);
    let other = server.clone();
    recorder.when_written(PREFIX, move |_| {
        async move {
            let slot = call(&other, "eth_getStorageAt", json!([BOB, "0x0", "latest"])).await;
            assert!(slot.get("error").is_some(), "{slot}");
        }
        .boxed()
    });
    let code = call(&server, "eth_getCode", json!([RECREATED, "latest"])).await;
    assert!(code.get("result").is_some(), "{code}");

    let log = recorder.take(PREFIX);
    let slot = "ACCOUNT_CLEAR STORAGE";
    assert_eq!(log.reads(), ["TIP", "ACCOUNT", "TIP", slot, "CODE"]);
    let [first, account, _, other, code] = &log.requests[..] else {
        panic!("five requests");
    };
    assert_eq!(first.min_sequence, None);
    assert!(account.min_sequence >= Some(written));
    // The other request found its head after the unrelated write.
    assert!(other.min_sequence > account.min_sequence);
    // The code read keeps the head it started with.
    assert_eq!(code.min_sequence, account.min_sequence);
}

/// `Reader::connect` asks a lagging replica again within milliseconds, though it asks for a second,
/// and gives up after a while. It asks a Store that fails less often.
#[tokio::test(flavor = "multi_thread")]
async fn a_connected_reader_waits_briefly_for_a_replica() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    publish(&url, &chain, 0, 4).await;

    // A proxy that sends the first `lags` reads on for a write that does not exist yet.
    let (lags, asked) = (Arc::new(AtomicUsize::new(3)), Arc::new(AtomicUsize::new(0)));
    let down = Arc::new(AtomicBool::new(false));
    let proxy = {
        let (lags, asked, http) = (lags.clone(), asked.clone(), reqwest::Client::new());
        let down = down.clone();
        let forward = move |request: Request| {
            let (url, http) = (format!("{url}{}", request.uri()), http.clone());
            let lags = asked.fetch_add(1, Ordering::SeqCst) < lags.load(Ordering::SeqCst);
            let down = down.load(Ordering::SeqCst);
            async move {
                if down {
                    let mut response = Response::new(Body::empty());
                    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                    return response;
                }
                let (parts, body) = request.into_parts();
                let mut body: Bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                if lags {
                    let mut read = RangeManyRequest::decode_from_slice(&body[5..]).unwrap();
                    read.min_sequence_number = Some(u64::MAX);
                    let read = read.encode_to_vec();
                    body = [&[0], &(read.len() as u32).to_be_bytes()[..], &read]
                        .concat()
                        .into();
                }
                let request = http.request(parts.method, url).body(body);
                let mut headers = parts.headers;
                headers.remove("content-length");
                let reply = request.headers(headers).send().await.unwrap();
                let (status, mut headers) = (reply.status(), reply.headers().clone());
                // The whole body is sent at once, so its framing is new.
                headers.remove("transfer-encoding");
                let mut response = Response::new(Body::from(reply.bytes().await.unwrap()));
                *response.status_mut() = status;
                *response.headers_mut() = headers;
                response
            }
        };
        Router::new().fallback(move |request: Request| forward(request))
    };
    let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let listener = tokio::net::TcpListener::bind(any).await.unwrap();
    let config = StoreConfig {
        url: format!("http://{}", listener.local_addr().unwrap()),
        prefix: Some(PREFIX.to_owned()),
    };
    tokio::spawn(async move { axum::serve(listener, proxy).await });
    let reader = Reader::connect(&config, chain.id).unwrap();

    let started = Instant::now();
    assert_eq!(reader.cursor().await.unwrap(), Some(3));
    assert_eq!(asked.swap(0, Ordering::SeqCst), 4);
    // One wait as long as the replica asked for would already take this long.
    assert!(started.elapsed() < Duration::from_secs(1));

    lags.store(usize::MAX, Ordering::SeqCst);
    assert!(reader.cursor().await.is_err());
    assert_eq!(asked.swap(0, Ordering::SeqCst), 7);

    down.store(true, Ordering::SeqCst);
    let started = Instant::now();
    assert!(reader.cursor().await.is_err());
    assert_eq!(asked.load(Ordering::SeqCst), 3);
    assert!(started.elapsed() >= Duration::from_millis(300));
}

/// `/health` fails once the head has neither moved nor been confirmed for a while, and recovers
/// when it moves.
#[tokio::test]
async fn health_reports_when_the_head_was_confirmed() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    publish(&url, &chain, 0, 3).await;
    let recorder = Recorder::new(&url);
    let (server, _streams, stream) = recorder.follow(PREFIX, chain.id, 2, MEMORY).await;
    let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (address, serving) = server.bind(any).await.unwrap();
    tokio::spawn(serving);
    let health = async || {
        let reply = reqwest::get(format!("http://{address}/health"))
            .await
            .unwrap();
        let status = reply.status().as_u16();
        let body: Value = serde_json::from_str(&reply.text().await.unwrap()).unwrap();
        (
            status,
            body["head"].clone(),
            body["confirmed_ms_ago"].as_u64().unwrap(),
        )
    };
    let (status, head, age) = health().await;
    assert_eq!((status, head), (200, json!(2)));
    assert!(age < 60_000, "{age}");

    // The Store refuses every read while four poll intervals pass, so block 3 goes unseen.
    recorder.refuse(PREFIX, |_: &StoreRequest| true);
    let sequence = publish(&url, &chain, 3, 4).await;
    let hours = config().head_poll_interval * 4;
    tokio::time::pause();
    tokio::time::advance(hours).await;
    tokio::time::resume();
    let (status, head, age) = health().await;
    assert_eq!((status, head), (503, json!(2)));
    assert!(u128::from(age) >= hours.as_millis(), "{age}");

    // The Store answers again, and the stream reports the block.
    recorder.refuse(PREFIX, |_: &StoreRequest| false);
    stream.heads(PREFIX, sequence, &[&chain.blocks[3]]);
    until("the head moves", async || health().await.0 == 200).await;
    assert_eq!(health().await.1, json!(3));
}

/// A connection is accepted only once the task knows the head, or that there is none yet. So a
/// client hears of every block that is published after its subscription.
#[tokio::test(flavor = "multi_thread")]
async fn clients_are_served_once_the_head_is_known() {
    // Blocks published before the server starts, and while its first lookups fail.
    for (before, during) in [(2, 1), (0, 0)] {
        let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
        let chain = Chain::new();
        if before > 0 {
            publish(&url, &chain, 0, before).await;
        }
        let recorder = Recorder::new(&url);
        recorder.refuse(PREFIX, |request| request.reads == "TIP");
        let reader = Reader::from_store(recorder.space(PREFIX), chain.id);
        let server = RpcServer::new(reader, rules(), config());
        let client = tokio::spawn(async move {
            let mut ws = Ws::connect(&server).await;
            ws.call("eth_subscribe", json!(["newHeads"])).await;
            let head = ws.call("eth_blockNumber", json!([])).await;
            (ws, head)
        });
        let failed = |log: &common::Log| log.requests.len() >= 3;
        recorder.until(PREFIX, "lookups fail", failed).await;
        assert!(!client.is_finished(), "{before} blocks");
        let known = before + during;
        if during > 0 {
            publish(&url, &chain, before, known).await;
        }

        // The client is told the head, and then of every later block.
        recorder.refuse(PREFIX, |_: &StoreRequest| false);
        let served = tokio::time::timeout(Duration::from_secs(60), client);
        let (mut ws, head) = served.await.expect("no connection is accepted").unwrap();
        let newest = known.saturating_sub(1);
        assert_eq!(head["result"], json!(format!("{newest:#x}")));
        publish(&url, &chain, known, 4).await;
        let later: Vec<_> = (known..4).map(|n| json!(format!("{n:#x}"))).collect();
        assert_eq!(ws.heads(later.len()).await, later, "{before} blocks");
    }
}

/// A prefix without a chain, whose first block the task then follows.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_can_start_before_the_chain() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    let recorder = Recorder::new(&url);
    let mut streams = recorder.streams(PREFIX);
    let reader = Reader::from_store(recorder.space(PREFIX), chain.id);
    let server = RpcServer::new(reader, rules(), config());
    server.start_head_task();
    let stream = streams.recv().await.unwrap();
    assert_eq!(latest(&server).await, "0x0");
    let block = call(&server, "eth_getBlockByNumber", json!(["latest", false])).await;
    assert_eq!(block.get("result"), Some(&Value::Null), "{block}");
    let mut ws = Ws::connect(&server).await;
    ws.call("eth_subscribe", json!(["newHeads"])).await;

    let sequence = publish(&url, &chain, 0, 2).await;
    stream.heads(PREFIX, sequence, &[&chain.blocks[0], &chain.blocks[1]]);
    assert_eq!(ws.heads(2).await, ["0x0", "0x1"]);
    assert_eq!(latest(&server).await, "0x1");
}

/// The binary serves a prefix without a chain too, but says so, since the prefix may be wrong.
#[tokio::test(flavor = "multi_thread")]
async fn the_binary_warns_of_a_prefix_without_a_chain() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    publish(&url, &chain, 0, 1).await;
    for (prefix, warns) in [(PREFIX, false), ("chian/", true)] {
        let (_binary, mut lines) = binary(&url, prefix, chain.id, &[]);
        let mut warnings = Vec::new();
        loop {
            let line = lines.next_line().await.unwrap().expect("it runs");
            if line.contains("json-rpc listening") {
                break;
            }
            // It can also warn of the certificates of the machine.
            if line.contains("WARN") && line.contains(prefix) {
                warnings.push(line);
            }
        }
        assert_eq!(warnings.len(), usize::from(warns), "{prefix}: {warnings:?}");
    }
}
