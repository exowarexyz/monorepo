//! Each metric moves for the event it names, and not for the ones next to it.

mod common;

use alloy_eips::BlockId;
use alloy_primitives::{B256, U256};
use alloy_rpc_types_eth::TransactionRequest;
use common::{
    builder, call, config, rules, samples, space, until, Chain, Recorder, Scraper, Ws, BOB,
    CONTRACT_ADDR, DELETED, RECREATED,
};
use exoware_evm::{
    rpc::methods, Override, Reader, RpcConfig, RpcError, RpcServer, Runner, StandardEvmRules,
};
use exoware_sdk::{StoreClient, StoreWriteBatch};
use reqwest::StatusCode;
use serde_json::{json, Value};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::TcpStream,
    process::Command,
};
use tokio_tungstenite::connect_async;

const PREFIX: &str = "chain/";
const MEMORY: usize = 64 * 1024 * 1024;

fn request(method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
}

async fn send(server: &RpcServer<StandardEvmRules>, payload: Value) -> Value {
    let reply = server.handle(payload.to_string().as_bytes()).await;
    serde_json::from_str(&reply.unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_count_by_method() {
    const REQUESTS: &[&str] = &["request"];
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    chain
        .write(&space(&StoreClient::new(&url), PREFIX), 3)
        .await;
    let recorder = Recorder::new(&url);
    let (server, _streams, _stream) = recorder.follow(PREFIX, chain.id, 2, MEMORY).await;
    let mut metrics = Scraper::new(&server);

    // Each request of a batch counts, and those over a WebSocket do too.
    let calls = json!([
        request("eth_chainId", json!([])),
        request("eth_blockNumber", json!([])),
        request("eth_chainId", json!([])),
        request("eth_noSuchMethod", json!([])),
        {"jsonrpc": "2.0", "id": 1},
    ]);
    assert_eq!(send(&server, calls).await.as_array().unwrap().len(), 5);
    let chain_id = r#"request_duration_seconds_count{method="eth_chainId"}"#;
    let chain_id_requests = r#"request_store_requests_count{method="eth_chainId"}"#;
    let batch = [
        (chain_id, 2.0),
        (chain_id_requests, 2.0),
        (
            r#"request_duration_seconds_count{method="eth_blockNumber"}"#,
            1.0,
        ),
        (
            r#"request_store_requests_count{method="eth_blockNumber"}"#,
            1.0,
        ),
        (r#"request_duration_seconds_count{method="other"}"#, 2.0),
        (r#"request_store_requests_count{method="other"}"#, 2.0),
    ];
    metrics.moved(REQUESTS, &batch, "a batch");
    // The bounds are in seconds, and the last is the timeout of a request.
    let longest = r#"request_duration_seconds_bucket{le="30.0",method="eth_chainId"}"#;
    assert_eq!(metrics.scrape()[longest], 2.0);
    let mut ws = Ws::connect(&server).await;
    ws.call("eth_chainId", json!([])).await;
    let one = [(chain_id, 1.0), (chain_id_requests, 1.0)];
    metrics.moved(REQUESTS, &one, "over a WebSocket");
    ws.call("eth_subscribe", json!(["newHeads"])).await;
    let subscribed = [
        (
            r#"request_duration_seconds_count{method="eth_subscribe"}"#,
            1.0,
        ),
        (
            r#"request_store_requests_count{method="eth_subscribe"}"#,
            1.0,
        ),
    ];
    // Its reply is sent before it is over.
    let over = async || metrics.scrape().contains_key(subscribed[0].0);
    until("the request is over", over).await;
    metrics.moved(REQUESTS, &subscribed, "a subscription");

    // A call that reverts, and one with wrong parameters, are answered as they should be.
    let latency = r#"request_duration_seconds_count{method="eth_call"}"#;
    let store = r#"request_store_requests_count{method="eth_call"}"#;
    let sum = r#"request_store_requests_sum{method="eth_call"}"#;
    let revert = json!([{"to": CONTRACT_ADDR, "data": "0x03"}, "latest"]);
    let reply = call(&server, "eth_call", revert).await;
    assert_eq!(reply["error"]["code"], 3, "{reply}");
    // The accounts, then the code.
    let expected = [(latency, 1.0), (store, 1.0), (sum, 2.0)];
    metrics.moved(REQUESTS, &expected, "a call that reverts");
    let reply = call(&server, "eth_call", json!([7])).await;
    assert_eq!(reply["error"]["code"], -32602, "{reply}");
    metrics.moved(REQUESTS, &expected[..2], "wrong parameters");

    // A Store that fails, and one that does not answer.
    let latency = r#"request_duration_seconds_count{method="eth_getBalance"}"#;
    let store = r#"request_store_requests_count{method="eth_getBalance"}"#;
    let sum = r#"request_store_requests_sum{method="eth_getBalance"}"#;
    let failed = r#"requests_failed_total{method="eth_getBalance"}"#;
    recorder.refuse(PREFIX, |_| true);
    let reply = call(&server, "eth_getBalance", json!([BOB, "latest"])).await;
    assert_eq!(reply["error"]["code"], -32603, "{reply}");
    let expected = [(latency, 1.0), (store, 1.0), (sum, 1.0), (failed, 1.0)];
    metrics.moved(REQUESTS, &expected, "a failed read");
    recorder.refuse(PREFIX, |_| false);

    // A client that gives up leaves a request that took long, but did not fail.
    recorder.take(PREFIX);
    recorder.stall(PREFIX, |_| true);
    let balance = {
        let server = server.clone();
        let balance = async move { call(&server, "eth_getBalance", json!([BOB, "latest"])).await };
        tokio::spawn(balance)
    };
    let waits = |log: &common::Log| log.requests.len() == 1;
    recorder.until(PREFIX, "the request waits", waits).await;
    metrics.moved(REQUESTS, &[], "a request that is not over");
    balance.abort();
    assert!(balance.await.unwrap_err().is_cancelled());
    metrics.moved(REQUESTS, &expected[..3], "a request that was given up");

    let limits = RpcConfig {
        request_timeout: Duration::from_millis(100),
        namespaces: ["eth".to_owned()].into(),
        ..config()
    };
    let reader = Reader::from_store(recorder.space(PREFIX), chain.id);
    let server = RpcServer::new(reader, rules(), limits);
    let mut metrics = Scraper::new(&server);
    let reply = call(&server, "eth_getBalance", json!([BOB, "latest"])).await;
    assert_eq!(reply["error"]["message"], "request timed out", "{reply}");
    metrics.moved(REQUESTS, &expected, "a request that is late");

    // A method that this server does not serve is like one that does not exist.
    let reply = call(&server, "trace_block", json!(["latest"])).await;
    assert_eq!(reply["error"]["code"], -32601, "{reply}");
    let other = [
        (r#"request_duration_seconds_count{method="other"}"#, 1.0),
        (r#"request_store_requests_count{method="other"}"#, 1.0),
    ];
    metrics.moved(REQUESTS, &other, "a disabled namespace");
}

/// A handler counts for its method, with all that it reads through its context, and with what the
/// built-in method reads that it delegates to.
#[tokio::test(flavor = "multi_thread")]
async fn handlers_count_for_their_method() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    chain
        .write(&space(&StoreClient::new(&url), PREFIX), 3)
        .await;
    let recorder = Recorder::new(&url);
    let server = builder(recorder.space(PREFIX), chain.id, config())
        .method("test_reads", async |ctx, ()| {
            let latest = BlockId::latest();
            let head = ctx.head().await?;
            let (_, state) = ctx.state_at(latest).await?;
            state.account(BOB).await?;
            let request = TransactionRequest::default().to(RECREATED);
            ctx.call(request, latest, None, None).await?;
            let run = |runner: &mut Runner<_>| Ok(runner.chain_id());
            ctx.simulate(latest, None, run).await?;
            Ok(head.number())
        })
        .method(methods::EthGasPrice, async |ctx, ()| {
            Ok(U256::from(ctx.head().await?.number()))
        })
        .wrap(methods::EthCall, async |ctx, _| {
            ctx.head().await?;
            Ok(Override::Continue)
        })
        .method("test_fails", async |_, ()| {
            Err::<u64, _>(RpcError::new(-32603, "it broke"))
        })
        .build();
    let mut metrics = Scraper::new(&server);
    let read = json!([{"to": RECREATED}, "latest"]);
    for (method, label, params) in [
        ("test_reads", "test_reads", json!([])),
        ("eth_gasPrice", "eth_gasPrice", json!([])),
        ("eth_call", "eth_call", read),
        ("test_unknown", "other", json!([])),
    ] {
        let reply = call(&server, method, params).await;
        assert_eq!(reply["result"].is_null(), label == "other", "{reply}");
        let made = recorder.take(PREFIX).requests.len();
        assert_eq!(made > 1, label != "other", "{method}");
        let name = |metric: &str| format!(r#"{metric}{{method="{label}"}}"#);
        let names = ["duration_seconds_count", "store_requests_count"];
        let mut expected: Vec<_> = names.map(|of| (name(&format!("request_{of}")), 1.0)).into();
        if made > 0 {
            expected.push((name("request_store_requests_sum"), made as f64));
        }
        let expected: Vec<_> = expected.iter().map(|(name, by)| (&**name, *by)).collect();
        metrics.moved(&["request"], &expected, method);
    }

    // An internal error is a failure, also without a detail.
    call(&server, "test_fails", json!([])).await;
    let failed = r#"requests_failed_total{method="test_fails"}"#;
    metrics.moved(&["requests_failed"], &[(failed, 1.0)], "a failure");
}

#[tokio::test(flavor = "multi_thread")]
async fn store_requests_count_by_kind() {
    const STORE: &[&str] = &["store_"];
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    chain
        .write(&space(&StoreClient::new(&url), PREFIX), 3)
        .await;
    let recorder = Recorder::new(&url);
    let limits = RpcConfig {
        max_log_results: 1,
        ..config()
    };
    // Without a head task, each request also looks for the head, which is one range.
    let reader = Reader::from_store(recorder.space(PREFIX), chain.id);
    let server = RpcServer::new(reader, rules(), limits);
    let mut metrics = Scraper::new(&server);
    let ranges = r#"store_request_duration_seconds_count{kind="range_many"}"#;
    let keys = r#"store_request_duration_seconds_count{kind="get_many"}"#;

    // Each request of a batch counts its own: the head and an account, and the head alone.
    let batch = json!([
        request("eth_getBalance", json!([BOB, "latest"])),
        request("eth_blockNumber", json!([])),
    ]);
    assert_eq!(send(&server, batch).await.as_array().unwrap().len(), 2);
    let expected = [
        (ranges, 3.0),
        (
            r#"request_store_requests_sum{method="eth_getBalance"}"#,
            2.0,
        ),
        (
            r#"request_store_requests_sum{method="eth_blockNumber"}"#,
            1.0,
        ),
    ];
    let of_requests = [STORE[0], "request_store_requests_sum"];
    metrics.moved(&of_requests, &expected, "a batch");

    call(&server, "eth_getCode", json!([CONTRACT_ADDR, "latest"])).await;
    metrics.moved(STORE, &[(ranges, 2.0), (keys, 1.0)], "an account and code");
    call(&server, "eth_getCode", json!([CONTRACT_ADDR, "latest"])).await;
    metrics.moved(STORE, &[(ranges, 2.0)], "code from memory");

    // The query stops reading at the second log. The Store did nothing wrong.
    let filter = json!([{"fromBlock": "0x0", "address": CONTRACT_ADDR}]);
    let reply = call(&server, "eth_getLogs", filter).await;
    assert_eq!(reply["error"]["code"], -32005, "{reply}");
    metrics.moved(STORE, &[(ranges, 2.0)], "too many logs");

    recorder.refuse(PREFIX, |request| request.reads == "ACCOUNT");
    call(&server, "eth_getBalance", json!([BOB, "latest"])).await;
    let failed = r#"store_requests_failed_total{kind="range_many"}"#;
    metrics.moved(STORE, &[(ranges, 2.0), (failed, 1.0)], "a failed range");
    recorder.refuse(PREFIX, |request| request.reads == "CODE");
    call(&server, "eth_getCode", json!([DELETED, "latest"])).await;
    let failed = r#"store_requests_failed_total{kind="get_many"}"#;
    let expected = [(ranges, 2.0), (keys, 1.0), (failed, 1.0)];
    metrics.moved(STORE, &expected, "failed code");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_head_is_the_one_that_is_served() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let chain = Chain::new();
    let writer = chain.write(&space(&client, PREFIX), 3).await;

    // Without a head task, each request looks for the head, and there is none to report.
    let server = common::server(space(&client, PREFIX), chain.id);
    call(&server, "eth_blockNumber", json!([])).await;
    let head = |name: &String| name.starts_with("head_");
    assert!(!Scraper::new(&server).scrape().keys().any(head));

    let recorder = Recorder::new(&url);
    let (server, _streams, _stream) = recorder.follow(PREFIX, chain.id, 2, MEMORY).await;
    let metrics = Scraper::new(&server);
    let (mut last, mut moved) = (None, None);
    for number in [2, 3] {
        if number == 3 {
            let block = &chain.prepared[3];
            let mut batch = StoreWriteBatch::new();
            writer.stage_block_atomic(block, &mut batch).unwrap();
            let sequence = batch.commit(&client).await.unwrap();
            // Written, but not served yet.
            assert_eq!(metrics.scrape()["head_block_number"], 2.0);
            moved = Some(Instant::now());
            server.notify_block(block, sequence);
        }
        let now = metrics.scrape();
        assert_eq!(now["head_block_number"], number as f64);
        let time = chain.blocks[number].header.timestamp as f64;
        assert_eq!(now["head_block_timestamp_seconds"], time);
        let age = now["head_confirmed_age_seconds"];
        assert!(age >= 0.0);
        // A head that moves is confirmed then.
        let since = moved.map_or(f64::MAX, |moved| moved.elapsed().as_secs_f64());
        assert!(age <= since, "{age} > {since}");
        last = Some(age);
    }
    // Time goes on while nothing confirms the head.
    let grows = async || metrics.scrape()["head_confirmed_age_seconds"] > last.unwrap();
    until("the head gets older", grows).await;
    assert!(recorder.take(PREFIX).requests.is_empty(), "a scrape reads");

    // The registry does not keep the server.
    drop(server);
    until("the server is gone", async || metrics.scrape().is_empty()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn lookups_hit_or_miss() {
    const LOOKUPS: &[&str] = &["memory_"];
    let block_hit = r#"memory_lookups_total{memory="blocks",result="hit"}"#;
    let block_miss = r#"memory_lookups_total{memory="blocks",result="miss"}"#;
    let state_hit = r#"memory_lookups_total{memory="state",result="hit"}"#;
    let state_miss = r#"memory_lookups_total{memory="state",result="miss"}"#;
    let code_hit = r#"memory_lookups_total{memory="code",result="hit"}"#;
    let code_miss = r#"memory_lookups_total{memory="code",result="miss"}"#;
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let chain = Chain::new();
    let recorder = Recorder::new(&url);

    // The task has loaded blocks by now, which is not a lookup.
    for (bytes, block) in [(MEMORY, block_hit), (0, block_miss)] {
        let prefix = &format!("{bytes}/");
        chain.write(&space(&client, prefix), 3).await;
        let (server, _streams, _stream) = recorder.follow(prefix, chain.id, 2, bytes).await;
        let mut metrics = Scraper::new(&server);
        let filter = json!({"fromBlock": "0x1", "toBlock": "0x2"});
        for (method, params) in [
            ("eth_getBlockByNumber", json!(["0x1", false])),
            ("eth_getHeaderByNumber", json!(["0x1"])),
            ("eth_getTransactionReceipt", json!([chain.tx(1, 0)])),
            ("eth_feeHistory", json!(["0x2", "latest", []])),
            ("eth_getLogs", json!([filter])),
        ] {
            let reply = call(&server, method, params).await;
            assert!(!reply["result"].is_null(), "{method}: {reply}");
            metrics.moved(LOOKUPS, &[(block, 1.0)], method);
        }
        // Nobody has these, whatever memory there is.
        for (method, params) in [
            ("eth_getTransactionReceipt", json!([B256::repeat_byte(9)])),
            ("eth_getBlockByNumber", json!(["0x9", false])),
            ("debug_traceBlockByNumber", json!(["0x9"])),
        ] {
            let reply = call(&server, method, params).await;
            assert!(reply["result"].is_null(), "{method}: {reply}");
            metrics.moved(LOOKUPS, &[], method);
        }
    }

    let prefix = &format!("{MEMORY}/");
    let (server, _streams, _stream) = recorder.follow(prefix, chain.id, 2, MEMORY).await;
    let mut metrics = Scraper::new(&server);
    let slots = json!([RECREATED, "0x1", "latest"]);
    let counter = json!([{"to": CONTRACT_ADDR, "data": "0x02"}, "latest"]);
    let code = json!([RECREATED, "latest"]);
    for (method, params, read, held) in [
        // An account without code needs none.
        (
            "eth_getCode",
            json!([BOB, "latest"]),
            &[(state_miss, 1.0)][..],
            &[(state_hit, 1.0)][..],
        ),
        (
            "eth_getStorageAt",
            slots,
            &[(state_miss, 1.0)],
            &[(state_hit, 1.0)],
        ),
        (
            "eth_getCode",
            code,
            &[(state_miss, 1.0), (code_miss, 1.0)],
            &[(state_hit, 1.0), (code_hit, 1.0)],
        ),
        // The sender, the contract, and a slot.
        (
            "eth_call",
            counter,
            &[(state_miss, 3.0), (code_miss, 1.0)],
            &[(state_hit, 3.0), (code_hit, 1.0)],
        ),
    ] {
        for (expected, what) in [(read, "first"), (held, "again")] {
            let reply = call(&server, method, params.clone()).await;
            assert!(reply.get("result").is_some(), "{method}: {reply}");
            metrics.moved(LOOKUPS, expected, &format!("{method} {params} {what}"));
        }
    }
    // Requests at an older block share no state.
    call(&server, "eth_getBalance", json!([BOB, "0x1"])).await;
    metrics.moved(LOOKUPS, &[], "an older block");
}

/// Each limit counts what it refuses, and nothing else. What is refused has not failed.
#[tokio::test(flavor = "multi_thread")]
async fn refusals_count_by_limit() {
    const REFUSED: &[&str] = &["requests_"];
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    let store = space(&StoreClient::new(&url), PREFIX);
    chain.write(&store, 4).await;
    let limits = RpcConfig {
        max_batch: 2,
        max_request_bytes: 1_024,
        max_response_bytes: 1_024,
        max_log_blocks: 3,
        max_log_results: 1,
        max_trace_blocks: 1,
        max_filters: 1,
        max_subscriptions: 1,
        max_websockets: 1,
        ..config()
    };
    let server = |limits| {
        let reader = Reader::from_store(store.clone(), chain.id);
        RpcServer::new(reader, rules(), limits)
    };
    let small = server(limits);
    let mut metrics = Scraper::new(&small);
    let id = request("eth_chainId", json!([]));
    let long = json!([{"fromBlock": "0x0", "toBlock": "0x3"}]);
    let many = json!([{"fromBlock": "0x1", "toBlock": "0x2"}]);
    let traces = json!([{"fromBlock": "0x1", "toBlock": "0x2"}]);
    // The answer names the method, so it is too long to send, and the refusal is sent instead.
    let unknown = format!("eth_{}", "x".repeat(1_024));
    for (payload, limit) in [
        (id.clone(), None),
        (json!([id, id]), None),
        (json!([id, id, id]), Some("max_batch")),
        (request("eth_getLogs", long), Some("max_log_blocks")),
        (request("eth_getLogs", many), Some("max_log_results")),
        (request("trace_filter", traces), Some("max_trace_blocks")),
        (
            request("eth_getBlockByNumber", json!(["latest", true])),
            Some("max_response_bytes"),
        ),
        (request(&unknown, json!([])), Some("max_response_bytes")),
        (request("eth_newBlockFilter", json!([])), None),
        (
            request("eth_newBlockFilter", json!([])),
            Some("max_filters"),
        ),
    ] {
        let reply = send(&small, payload.clone()).await;
        let name = limit.map(|limit| format!(r#"requests_refused_total{{limit="{limit}"}}"#));
        let expected: Vec<_> = name.iter().map(|name| (name.as_str(), 1.0)).collect();
        metrics.moved(REFUSED, &expected, &format!("{payload}: {reply}"));
        assert_eq!(reply["error"]["code"] == -32005, limit.is_some(), "{reply}");
    }
    let client = IpAddr::from(Ipv4Addr::LOCALHOST);
    let padded = format!("{id}{}", " ".repeat(1_024));
    small.handle_from(padded.as_bytes(), client).await.unwrap();
    let bytes = r#"requests_refused_total{limit="max_request_bytes"}"#;
    metrics.moved(REFUSED, &[(bytes, 1.0)], "a long request");

    // A WebSocket, a second subscription on it, and a second WebSocket.
    let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let mut ws = Ws::connect(&small).await;
    ws.call("eth_subscribe", json!(["newHeads"])).await;
    metrics.moved(REFUSED, &[], "a WebSocket");
    ws.call("eth_subscribe", json!(["newHeads"])).await;
    let name = r#"requests_refused_total{limit="max_subscriptions"}"#;
    metrics.moved(REFUSED, &[(name, 1.0)], "a second subscription");
    let (address, serving) = small.bind(any).await.unwrap();
    tokio::spawn(serving);
    connect_async(format!("ws://{address}")).await.unwrap_err();
    let name = r#"requests_refused_total{limit="max_websockets"}"#;
    metrics.moved(REFUSED, &[(name, 1.0)], "a second WebSocket");

    // A request that breaks off gets the same answer as one that is too long, but no limit has
    // refused it.
    let mut broken = TcpStream::connect(address).await.unwrap();
    let head = "POST / HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\n";
    let part = format!("{head}content-length: 9\r\n\r\n{{");
    broken.write_all(part.as_bytes()).await.unwrap();
    broken.shutdown().await.unwrap();
    let mut reply = String::new();
    broken.read_to_string(&mut reply).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 413"), "{reply}");
    metrics.moved(REFUSED, &[], "a request that breaks off");

    // A client with one unit a second pays for the first request of a batch. It has none left for
    // the second, nor for the next batch.
    let slow = server(RpcConfig {
        rate_limit_per_sec: 1,
        ..config()
    });
    let mut metrics = Scraper::new(&slow);
    let two = json!([id, id]).to_string();
    let reply = slow.handle_from(two.as_bytes(), client).await.unwrap();
    let reply: Value = serde_json::from_str(&reply).unwrap();
    assert!(reply[0].get("result").is_some(), "{reply}");
    assert_eq!(reply[1]["error"]["code"], -32005, "{reply}");
    let name = r#"requests_refused_total{limit="rate_limit_per_sec"}"#;
    metrics.moved(REFUSED, &[(name, 1.0)], "the second request of a batch");
    slow.handle_from(two.as_bytes(), client).await.unwrap();
    metrics.moved(REFUSED, &[(name, 1.0)], "the next batch");

    let narrow = server(RpcConfig {
        max_connections: 1,
        ..config()
    });
    let mut metrics = Scraper::new(&narrow);
    let (address, serving) = narrow.bind(any).await.unwrap();
    tokio::spawn(serving);
    let (_ws, _) = connect_async(format!("ws://{address}")).await.unwrap();
    metrics.moved(REFUSED, &[], "the first connection");
    let mut second = TcpStream::connect(address).await.unwrap();
    // The server closes it.
    let _ = second.read(&mut [0]).await;
    let name = r#"requests_refused_total{limit="max_connections"}"#;
    metrics.moved(REFUSED, &[(name, 1.0)], "the second connection");
}

/// The binary serves its metrics on their own address only.
#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_metrics_apart() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    chain
        .write(&space(&StoreClient::new(&url), PREFIX), 3)
        .await;
    let mut binary = Command::new(env!("CARGO_BIN_EXE_evm-rpc"))
        .args(["--store-url", &url, "--prefix", PREFIX, "--port", "0"])
        .args(["--chain-id", &chain.id.chain_id.to_string()])
        .args(["--genesis-hash", &chain.id.genesis.to_string()])
        .args(["--metrics-addr", "127.0.0.1:0"])
        .env("RUST_LOG", "info")
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    // It logs both addresses.
    let mut lines = BufReader::new(binary.stdout.take().unwrap()).lines();
    let mut address = async |what: &str| loop {
        let line = lines.next_line().await.unwrap().expect("it runs");
        if line.contains(what) {
            let (_, address) = line.split_once("local=").unwrap();
            return address.trim().to_owned();
        }
    };
    let metrics = format!("http://{}/metrics", address("metrics listening").await);
    let public = format!("http://{}", address("json-rpc listening").await);

    let http = reqwest::Client::new();
    let payload = request("eth_blockNumber", json!([])).to_string();
    let post = http
        .post(&public)
        .header("content-type", "application/json");
    let reply = post.body(payload).send().await.unwrap();
    let reply: Value = serde_json::from_str(&reply.text().await.unwrap()).unwrap();
    assert_eq!(reply["result"], "0x2");

    let scrape = http.get(&metrics).send().await.unwrap();
    assert_eq!(scrape.status(), StatusCode::OK);
    let content = scrape.headers()["content-type"].to_str().unwrap();
    assert!(content.starts_with("application/openmetrics-text"));
    let text = scrape.text().await.unwrap();
    assert!(text.ends_with("# EOF\n"), "{text}");
    let samples = samples(&text);
    assert!(samples.keys().all(|name| name.starts_with("evm_rpc_")));
    assert_eq!(samples["evm_rpc_head_block_number"], 2.0);
    let requests = r#"evm_rpc_request_duration_seconds_count{method="eth_blockNumber"}"#;
    assert_eq!(samples[requests], 1.0);

    let scrape = http.get(format!("{public}/metrics")).send().await.unwrap();
    assert_eq!(scrape.status(), StatusCode::NOT_FOUND);
}
