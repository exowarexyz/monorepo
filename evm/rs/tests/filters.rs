//! What polls of a filter report, and what a subscription to logs sends.

mod common;

use alloy_primitives::B256;
use common::{call, config, rules, space, Chain, Recorder, Ws};
use exoware_evm::{Reader, RpcConfig, RpcExtensions, RpcServer, StandardEvmRules};
use exoware_sdk::{StoreClient, StoreWriteBatch};
use serde_json::{json, Value};
use tokio::sync::broadcast;

const PREFIX: &str = "chain/";

/// Asks for the changes of filter `id` in a request with the id `request`.
async fn poll<X: RpcExtensions>(
    server: &RpcServer<StandardEvmRules, X>,
    request: &Value,
    id: &Value,
) -> Value {
    let poll = json!({
        "jsonrpc": "2.0",
        "id": request,
        "method": "eth_getFilterChanges",
        "params": [id],
    });
    let reply = server.handle(poll.to_string().as_bytes()).await.unwrap();
    serde_json::from_str(&reply).unwrap()
}

struct Pending(broadcast::Sender<B256>);

impl RpcExtensions for Pending {
    fn subscribe_pending(&self) -> Option<broadcast::Receiver<B256>> {
        Some(self.0.subscribe())
    }
}

/// A poll reports as many pending transactions as fit in its reply. The next ones have the rest, and
/// the client hears of a gap.
#[tokio::test(flavor = "multi_thread")]
async fn pending_transactions_are_reported_once() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    let store = space(&StoreClient::new(&url), PREFIX);
    chain.write(&store, 2).await;
    let (sender, _) = broadcast::channel(64);
    let limits = RpcConfig {
        max_response_bytes: 1_024,
        ..config()
    };
    let reader = Reader::from_store(store, chain.id);
    let server = RpcServer::with_extensions(reader, rules(), Pending(sender.clone()), limits);
    let install = br#"{"jsonrpc":"2.0","id":1,"method":"eth_newPendingTransactionFilter"}"#;
    let installed: Value = serde_json::from_str(&server.handle(install).await.unwrap()).unwrap();
    let id = &installed["result"];

    let hash = |at: u8| B256::repeat_byte(at);
    let send = |hashes: std::ops::Range<u8>| {
        for at in hashes {
            sender.send(hash(at)).unwrap();
        }
    };
    let reported = |reply: &Value| -> Vec<B256> {
        assert!(reply.get("result").is_some(), "{reply}");
        serde_json::from_value(reply["result"].clone()).unwrap()
    };

    // A page has 14 of the 40. Another request in the batch takes the room for its reply first.
    send(0..40);
    let mut all = Vec::new();
    let mut pages = 0;
    while all.len() < 40 {
        let batch = json!([
            {"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber", "params": ["0x0", false]},
            {"jsonrpc": "2.0", "id": 2, "method": "eth_getFilterChanges", "params": [id]},
        ]);
        let replies = server.handle(batch.to_string().as_bytes()).await.unwrap();
        let replies: Value = serde_json::from_str(&replies).unwrap();
        if replies[1].get("result").is_some() {
            all.extend(reported(&replies[1]));
        }
        let page = reported(&poll(&server, &json!(1), id).await);
        assert!(!page.is_empty(), "{} are left", 40 - all.len());
        all.extend(page);
        pages += 1;
    }
    assert!(pages > 1);
    assert_eq!(all, (0..40).map(hash).collect::<Vec<_>>());
    assert!(reported(&poll(&server, &json!(1), id).await).is_empty());

    // The channel keeps 64, so 36 are gone. The first poll says so.
    send(100..200);
    let gap = poll(&server, &json!(1), id).await;
    assert_eq!(gap["error"]["code"], -32000, "{gap}");
    let message = gap["error"]["message"].as_str().unwrap();
    assert!(message.contains("missed 36 "), "{message}");
    let mut rest = Vec::new();
    while rest.len() < 64 {
        let page = reported(&poll(&server, &json!(1), id).await);
        assert!(!page.is_empty());
        rest.extend(page);
    }
    assert_eq!(rest, (136..200).map(hash).collect::<Vec<_>>());
}

/// A hash feed can deliver hashes but cannot promise transaction bodies.
#[tokio::test(flavor = "multi_thread")]
async fn a_hash_feed_declines_full_pending_transactions() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    let store = space(&StoreClient::new(&url), PREFIX);
    chain.write(&store, 1).await;
    let (sender, _) = broadcast::channel(1);
    let reader = Reader::from_store(store, chain.id);
    let server = RpcServer::with_extensions(reader, rules(), Pending(sender.clone()), config());
    let mut ws = Ws::connect(&server).await;
    let subscribe = |full| json!(["newPendingTransactions", full]);
    let refused = ws.call("eth_subscribe", subscribe(true)).await;
    assert_eq!(refused["error"]["code"], -32602, "{refused}");
    let subscribed = ws.call("eth_subscribe", subscribe(false)).await;
    assert!(subscribed["result"].is_string(), "{subscribed}");
    sender.send(B256::ZERO).unwrap();
    assert_eq!(ws.next().await["params"]["result"], json!(B256::ZERO));
}

/// A page of a block filter leaves room for the id of its request.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_id_makes_pages_shorter() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let chain = Chain::new();
    let recorder = Recorder::new(&url);
    let reader = Reader::from_store(recorder.space(PREFIX), chain.id);
    let server = RpcServer::new(
        reader,
        rules(),
        RpcConfig {
            // The id leaves room for ten of the seventeen hashes.
            max_response_bytes: 1_024,
            ..config()
        },
    );
    let filter = call(&server, "eth_newBlockFilter", json!([])).await["result"].clone();
    let writer = chain.write(&space(&client, PREFIX), 4).await;
    // 17 blocks take 1,173 bytes.
    let mut hashes: Vec<_> = chain.blocks.iter().map(|block| block.hash).collect();
    let mut batch = StoreWriteBatch::new();
    for number in 4..17 {
        let header = alloy_consensus::Header {
            number,
            parent_hash: hashes[number as usize - 1],
            timestamp: 1_800_000_000 + number,
            ..Default::default()
        };
        let block = exoware_evm::BlockRecord::new(header, vec![], vec![], vec![]);
        hashes.push(block.hash);
        let block = common::prepare(&block, &Default::default());
        writer.stage_block_atomic(&block, &mut batch).unwrap();
    }
    batch.commit(&client).await.unwrap();

    let id = json!("i".repeat(250));
    let mut all: Vec<B256> = Vec::new();
    while all.len() < hashes.len() {
        recorder.take(PREFIX);
        let reply = poll(&server, &id, &filter).await;
        let page: Vec<B256> =
            serde_json::from_value(reply["result"].clone()).unwrap_or_else(|_| panic!("{reply}"));
        assert_eq!(page.len(), (hashes.len() - all.len()).min(10));
        let log = recorder.take(PREFIX);
        assert_eq!(log.reads().iter().filter(|r| **r == "HEAD").count(), 1);
        all.extend(page);
    }
    assert_eq!(all, hashes);
}

/// A filter from a tag that names the head reports only later blocks, as one without `fromBlock`.
#[tokio::test(flavor = "multi_thread")]
async fn filters_from_the_head_start_after_it() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let chain = Chain::new();
    let store = space(&client, PREFIX);
    let writer = chain.write(&store, 3).await;
    let server = common::server(store, chain.id);
    let mut filters = Vec::new();
    for from in [
        "latest",
        "pending",
        "safe",
        "finalized",
        "",
        "0x2",
        "earliest",
    ] {
        let filter = if from.is_empty() {
            json!([{}])
        } else {
            json!([{"fromBlock": from}])
        };
        let id = call(&server, "eth_newFilter", filter).await["result"].clone();
        filters.push((from, id));
    }
    let blocks = async |id: &Value| -> Vec<Value> {
        let reply = poll(&server, &json!(1), id).await;
        let logs = reply["result"]
            .as_array()
            .unwrap_or_else(|| panic!("{reply}"));
        let mut blocks: Vec<_> = logs.iter().map(|log| log["blockNumber"].clone()).collect();
        blocks.dedup();
        blocks
    };
    for (from, id) in &filters {
        let expected = match *from {
            "0x2" => json!(["0x2"]),
            "earliest" => json!(["0x1", "0x2"]),
            _ => json!([]),
        };
        assert_eq!(json!(blocks(id).await), expected, "{from}, before");
    }
    let mut batch = StoreWriteBatch::new();
    writer
        .stage_block_atomic(&chain.prepared[3], &mut batch)
        .unwrap();
    batch.commit(&client).await.unwrap();
    for (from, id) in &filters {
        assert_eq!(blocks(id).await, [json!("0x3")], "{from}, after");
    }
}

/// A subscriber gets all logs of a block that has more than its buffer holds.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_block_reaches_a_subscriber() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let chain = Chain::new();
    let store = space(&client, PREFIX);
    let writer = chain.write(&store, 1).await;
    let reader = Reader::from_store(store.clone(), chain.id);
    let limits = RpcConfig {
        ws_buffer_bytes: 1_024,
        ..config()
    };
    let server = RpcServer::new(reader, rules(), limits);
    let mut ws = Ws::connect(&server).await;
    ws.call("eth_subscribe", json!(["logs"])).await;
    let mut batch = StoreWriteBatch::new();
    for block in &chain.prepared[1..] {
        writer.stage_block_atomic(block, &mut batch).unwrap();
    }
    batch.commit(&client).await.unwrap();
    let other = common::server(store, chain.id);
    let logs = call(&other, "eth_getLogs", json!([{"fromBlock": "0x1"}])).await;
    let logs = logs["result"].as_array().unwrap();
    assert!(logs.iter().map(|log| log.to_string().len()).sum::<usize>() > 1_024);
    for log in logs {
        assert_eq!(&ws.next().await["params"]["result"], log);
    }
}
