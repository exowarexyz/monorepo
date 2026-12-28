//! Requests whose answer Geth's source defines: which block a call without one uses, how much gas an
//! estimate may use, and what is refused.

mod common;

use alloy_consensus::{transaction::Recovered, TxEnvelope};
use alloy_eips::eip2718::Decodable2718 as _;
use alloy_primitives::{address, Address, Bytes, B256, U256};
use alloy_rpc_types_eth::{BlockOverrides, TransactionRequest};
use common::{builder, call, config, rules, space, Chain};
use exoware_evm::{ExecutionError, Executor, Reader, RpcExtensions, RpcServer, StandardEvmRules};
use exoware_sdk::StoreClient;
use serde_json::{json, Value};

const PREFIX: &str = "chain/";
/// An address without an account, which the overrides of a call give code.
const CODE: Address = address!("0xc0de000000000000000000000000000000000000");
/// Returns or reverts with the word that the instruction before it has pushed.
const RETURN: &str = "5f5260205ff3";
const REVERT: &str = "5f5260205ffd";

/// State overrides that put an instruction and then `rest` at [`CODE`].
fn code(instruction: &str, rest: &str) -> Value {
    json!({ CODE.to_string(): {"code": format!("0x{instruction}{rest}")} })
}

fn word(value: u64) -> Value {
    json!(B256::from(U256::from(value)))
}

/// A server and an executor over a chain with blocks 0 to 3.
async fn chain() -> (
    impl Sized,
    RpcServer<StandardEvmRules>,
    Executor<StandardEvmRules>,
) {
    let (sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    let space = space(&StoreClient::new(&url), PREFIX);
    chain.write(&space, 4).await;
    let reader = Reader::from_store(space.clone(), chain.id);
    let server = builder(space, chain.id, config()).build();
    (sim, server, Executor::new(reader, rules()))
}

/// Without a block, a call runs in the latest one. Only an explicit `pending` runs in the next.
#[tokio::test(flavor = "multi_thread")]
async fn latest_is_the_default_block() {
    let (_sim, server, _) = chain().await;
    let number = "43";
    let request = json!({ "to": CODE });
    for (tag, expected) in [
        (Value::Null, 3),
        (json!("latest"), 3),
        (json!("pending"), 4),
    ] {
        let params = json!([request, tag, code(number, RETURN)]);
        let reply = call(&server, "eth_call", params).await;
        assert_eq!(reply["result"], word(expected), "{tag}: {reply}");
        let params = json!([request, tag, code(number, REVERT)]);
        let reply = call(&server, "eth_estimateGas", params).await;
        assert_eq!(reply["error"]["data"], word(expected), "{tag}: {reply}");
        // Reads the slot that the number names.
        let params = json!([request, tag, code(number, "5400")]);
        let reply = call(&server, "eth_createAccessList", params).await;
        let slots = &reply["result"]["accessList"][0]["storageKeys"];
        assert_eq!(*slots, json!([word(expected)]), "{tag}: {reply}");
    }
    let request = json!([request]);
    for method in ["eth_estimateGas", "eth_createAccessList"] {
        let reply = call(&server, method, request.clone()).await;
        assert!(reply.get("result").is_some(), "{method}: {reply}");
    }
}

/// Omission selects the local chain. An explicit chain must match it.
#[tokio::test(flavor = "multi_thread")]
async fn calls_check_the_chain_id() {
    let (_sim, server, _) = chain().await;
    for method in ["eth_call", "eth_estimateGas", "eth_createAccessList"] {
        let ask = async |id| call(&server, method, json!([{"to": CODE, "chainId": id}])).await;
        assert!(ask(common::CHAIN_ID).await.get("result").is_some());
        assert_eq!(ask(0).await["error"]["code"], -32602, "{method}");
    }
}

/// An estimate may use the gas that the call names, or if that is less than any transaction costs, the
/// gas limit of the block. The cap bounds both.
#[tokio::test(flavor = "multi_thread")]
async fn the_most_gas_of_an_estimate() {
    let (_sim, server, _) = chain().await;
    const CAP: u64 = 1 << 24;
    let small = json!({"gasLimit": "0x186a0"});
    for (gas, block, most) in [
        (None, json!({}), CAP),
        (Some(0), json!({}), CAP),
        (Some(1), json!({}), CAP),
        (Some(20_999), json!({}), CAP),
        (Some(50_000), json!({}), 50_000),
        (Some(40_000_000), json!({}), CAP),
        (None, small.clone(), 100_000),
        (Some(0), small.clone(), 100_000),
        (Some(20_999), small.clone(), 100_000),
        (Some(50_000), small.clone(), 50_000),
        // More than the block has.
        (Some(150_000), small.clone(), 150_000),
        (Some(40_000_000), small, CAP),
    ] {
        let mut request = json!({ "to": CODE });
        if let Some(gas) = gas {
            request["gas"] = json!(U256::from(gas));
        }
        // GAS tells what is left after 21,000 for the transaction and 2 for the instruction.
        let params = json!([request, "latest", code("5a", REVERT), block]);
        let reply = call(&server, "eth_estimateGas", params).await;
        let expected = word(most - 21_002);
        assert_eq!(
            reply["error"]["data"], expected,
            "{gas:?}, {block}: {reply}"
        );
    }
    // This is enough for a transaction, but not for this one.
    let request = json!({"to": CODE, "gas": "0x5208"});
    let params = json!([request, "latest", code("5a", REVERT)]);
    let reply = call(&server, "eth_estimateGas", params).await;
    let message = "gas required exceeds allowance (21000)";
    assert_eq!(reply["error"]["message"], message, "{reply}");
    // A transfer takes what it needs, whatever the call names.
    let request = json!({"to": CODE, "gas": "0x0"});
    let reply = call(&server, "eth_estimateGas", json!([request])).await;
    assert_eq!(reply["result"], "0x5208", "{reply}");
}

/// A pending call pays the price for blobs that `eth_feeHistory` expects, unless an override says
/// otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn a_pending_call_has_the_next_blob_price() {
    let (_sim, server, _) = chain().await;
    let fees = call(&server, "eth_feeHistory", json!(["0x1", "latest", []])).await;
    let fees = &fees["result"]["baseFeePerBlobGas"];
    let fee = |index: usize| fees[index].as_str().unwrap().parse::<U256>().unwrap();
    let (latest, next) = (fee(0), fee(1));
    assert_ne!(latest, next);
    let given = json!({"blobBaseFee": "0x7"});
    for (tag, block, expected) in [
        ("latest", json!({}), latest),
        ("pending", json!({}), next),
        ("pending", given, U256::from(7)),
    ] {
        let params = json!([{ "to": CODE }, tag, code("4a", RETURN), block]);
        let reply = call(&server, "eth_call", params).await;
        assert_eq!(
            reply["result"],
            json!(B256::from(expected)),
            "{tag}: {reply}"
        );
    }
}

/// This contract reads slot 0, and with more than 73,750 gas slot 1 too. So its list has two slots if
/// the list before it had one, and one if that had two:
///
/// ```text
/// list before   gas at the start   reads
/// none          78,998             0 and 1
/// two slots     72,798             0
/// one slot      74,698             0 and 1
/// ```
#[tokio::test(flavor = "multi_thread")]
async fn an_access_list_that_never_settles_is_an_error() {
    let (_sim, server, executor) = chain().await;
    let expected = "the access list still changes after 16 runs";
    let overrides = code("5a", "6201201610600c575f54005b5f5460015400");
    let request = json!({"to": CODE, "gas": U256::from(100_000)});
    let params = json!([request, "latest", overrides]);
    let reply = call(&server, "eth_createAccessList", params).await;
    assert_eq!(reply["error"]["message"], expected, "{reply}");
    assert_eq!(reply["error"]["code"], -32_000);
    let state = serde_json::from_value(overrides).unwrap();
    let request = serde_json::from_value(request).unwrap();
    match executor.create_access_list(request, 3, Some(state)).await {
        Err(ExecutionError::Execution(message)) => assert_eq!(message, expected),
        other => panic!("{other:?}"),
    }
}

/// Withdrawals and the beacon root are part of no call, so they are not ignored in silence.
#[tokio::test(flavor = "multi_thread")]
async fn overrides_without_effect_are_refused() {
    let (_sim, server, executor) = chain().await;
    let request = json!({ "to": CODE });
    for block in [
        json!({"withdrawals": []}),
        json!({"beaconRoot": B256::ZERO}),
        json!({"number": "0x9", "beaconRoot": B256::ZERO}),
    ] {
        for (method, params) in [
            ("eth_call", json!([request, "latest", {}, block])),
            ("eth_estimateGas", json!([request, "pending", {}, block])),
            (
                "debug_traceCall",
                json!([request, "latest", {"blockOverrides": block}]),
            ),
        ] {
            let reply = call(&server, method, params).await;
            assert_eq!(
                reply["error"]["code"], -32_602,
                "{method}, {block}: {reply}"
            );
        }
        let block: BlockOverrides = serde_json::from_value(block).unwrap();
        let request = TransactionRequest::default().to(CODE);
        let outcome = executor.call(request, 3, None, Some(block)).await;
        assert!(
            matches!(outcome, Err(ExecutionError::InvalidParams(_))),
            "{outcome:?}"
        );
    }
}

/// The fees of a block that is not published are an error, not those of the head.
#[tokio::test(flavor = "multi_thread")]
async fn fee_history_ends_at_a_published_block() {
    let (_sim, server, _) = chain().await;
    for newest in ["0x3", "latest", "pending"] {
        let reply = call(&server, "eth_feeHistory", json!(["0x2", newest, []])).await;
        assert_eq!(reply["result"]["oldestBlock"], "0x2", "{newest}: {reply}");
    }
    for newest in ["0x4", "0xffffffffffffffff"] {
        let reply = call(&server, "eth_feeHistory", json!(["0x2", newest, []])).await;
        assert_eq!(reply["error"]["code"], -32_000, "{newest}: {reply}");
    }
}

/// Has one transaction that is not in a block yet.
struct Pool(Recovered<TxEnvelope>);

impl RpcExtensions for Pool {
    fn pending_transaction(&self, hash: B256) -> Option<Recovered<TxEnvelope>> {
        (hash == *self.0.tx_hash()).then(|| self.0.clone())
    }
}

/// Both methods for raw transactions find those in the pool, and answer null for an unknown one.
#[tokio::test(flavor = "multi_thread")]
async fn raw_transactions_come_from_the_pool_too() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    let space = space(&StoreClient::new(&url), PREFIX);
    chain.write(&space, 3).await;
    let block = &chain.blocks[3];
    let raw: &Bytes = &block.transactions[0];
    let tx = TxEnvelope::decode_2718(&mut raw.as_ref()).unwrap();
    let pool = Pool(Recovered::new_unchecked(tx, block.senders[0]));
    let reader = Reader::from_store(space, chain.id);
    let server = RpcServer::with_extensions(reader, rules(), pool, config());
    for (hash, expected) in [
        (chain.tx(3, 0), json!(raw)),
        (chain.tx(2, 0), json!(chain.blocks[2].transactions[0])),
        (B256::ZERO, Value::Null),
    ] {
        for method in ["eth_getRawTransactionByHash", "debug_getRawTransaction"] {
            let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": [hash]});
            let reply = server.handle(request.to_string().as_bytes()).await;
            let reply: Value = serde_json::from_str(&reply.unwrap()).unwrap();
            assert_eq!(reply["result"], expected, "{method}: {reply}");
        }
    }
}
