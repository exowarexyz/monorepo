//! Simulated calls: what they ask the Store, that they wait for it together, and that they answer like
//! an EVM over the same state in memory.

mod common;

use alloy_consensus::Header;
use alloy_eips::{eip7702::Authorization, BlockId};
use alloy_primitives::{bytes, keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use alloy_rpc_types_eth::{
    state::{AccountOverride, StateOverride},
    BlockOverrides, TransactionRequest,
};
use alloy_rpc_types_trace::geth::{
    GethDebugTracingCallOptions, GethDebugTracingOptions, PreStateConfig,
};
use alloy_signer::SignerSync as _;
use alloy_signer_local::PrivateKeySigner;
use common::{
    builder, call, config, prepare, rules, space, until, Chain, Recorder, Scraper, StoreRequest,
    CHAIN_ID,
};
use evm2::{
    bytecode::Bytecode,
    evm::{r#async::AsyncDatabase, AccountInfo, DynDatabase, InMemoryDB},
    interpreter::Word,
    BaseEvmTypes, DatabaseError, SpecId,
};
use evm2_inspectors::tracing::DebugInspector;
use exoware_evm::{
    execution::sim::{compute_access_list, estimate_gas},
    AccountDiff, BlockRecord, CallReads, CallTx, Cancel, ChainIdentity, CodeDiff, ExecutionError,
    ExecutionRules, Executor, GenesisAccount, Outcome, PreparedBlock, Reader, RpcConfig, RpcError,
    RpcServer, Runner, Seat, SimContext, SimMode, SimPool, StandardEvmRules, StateDiff,
    StorageDiff, Writer,
};
use exoware_sdk::{PrefixedStoreClient, StoreClient, StoreWriteBatch};
use futures::{future::join_all, stream, StreamExt as _};
use rand::{rngs::StdRng, seq::IndexedRandom as _, RngExt as _, SeedableRng as _};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{runtime::Handle, task::spawn_blocking};

const PREFIX: &str = "chain/";
const MEMORY: usize = 64 * 1024 * 1024;

const TOKEN: Address = Address::repeat_byte(0x70);
const PROXY: Address = Address::repeat_byte(0x71);
const SENDER: Address = Address::repeat_byte(0x5e);

const ACCOUNT: &str = "ACCOUNT";
const CODE: &str = "CODE";
const SLOT: &str = "ACCOUNT_CLEAR STORAGE";
/// Accounts and slots in one request.
const STATE: &str = "ACCOUNT ACCOUNT_CLEAR STORAGE";

type Alloc = BTreeMap<Address, GenesisAccount>;

/// Blocks without transactions, and the state after each.
struct States {
    id: ChainIdentity,
    alloc: Alloc,
    blocks: Vec<(BlockRecord, PreparedBlock)>,
}

impl States {
    fn new(states: &[Alloc]) -> Self {
        let mut blocks: Vec<(BlockRecord, PreparedBlock)> = Vec::new();
        for (number, state) in (0u64..).zip(states) {
            let parent = blocks.last().map_or(B256::ZERO, |(block, _)| block.hash);
            let header = Header {
                number,
                parent_hash: parent,
                timestamp: 1_700_000_000 + number,
                gas_limit: 30_000_000,
                base_fee_per_gas: Some(7),
                ..Header::default()
            };
            let block = BlockRecord::new(header, vec![], vec![], vec![]);
            // The state of block 0 is the allocation.
            let diff = number
                .checked_sub(1)
                .map_or_else(StateDiff::default, |before| {
                    difference(&states[before as usize], state)
                });
            let prepared = prepare(&block, &diff);
            blocks.push((block, prepared));
        }
        Self {
            id: ChainIdentity::from_alloc(CHAIN_ID, &states[0]),
            alloc: states[0].clone(),
            blocks,
        }
    }

    /// Writes the first `count` blocks under `space`.
    async fn write(&self, space: &PrefixedStoreClient, count: usize) -> Writer {
        let mut batch = StoreWriteBatch::new();
        let writer = Writer::create(space.clone(), self.id, &mut batch)
            .await
            .unwrap();
        writer.stage_genesis(&self.alloc, &mut batch).unwrap();
        for (_, block) in &self.blocks[..count] {
            writer.stage_block_atomic(block, &mut batch).unwrap();
        }
        batch.commit(space.client()).await.unwrap();
        writer
    }

    /// Publishes block `number`, and tells `server`.
    async fn publish(
        &self,
        writer: &Writer,
        client: &StoreClient,
        number: usize,
        server: &RpcServer<StandardEvmRules>,
    ) {
        let block = &self.blocks[number].1;
        let mut batch = StoreWriteBatch::new();
        writer.stage_block_atomic(block, &mut batch).unwrap();
        server.notify_block(block, batch.commit(client).await.unwrap());
    }
}

/// The diff that leads from one state to the next.
fn difference(before: &Alloc, after: &Alloc) -> StateDiff {
    let mut diff = StateDiff::default();
    for (&address, account) in after {
        let old = before.get(&address).cloned().unwrap_or_default();
        let code_hash = keccak256(&account.code);
        diff.accounts.push(AccountDiff {
            address,
            exists: true,
            balance: account.balance,
            nonce: account.nonce,
            code_hash,
        });
        if account.code != old.code && diff.code.iter().all(|code| code.hash != code_hash) {
            diff.code.push(CodeDiff {
                hash: code_hash,
                code: account.code.clone(),
            });
        }
        let slots = old.storage.keys().chain(account.storage.keys());
        let mut slots: Vec<_> = slots.copied().collect();
        slots.sort_unstable();
        slots.dedup();
        for slot in slots {
            let value = account.storage.get(&slot).copied().unwrap_or_default();
            diff.storage.push(StorageDiff {
                address,
                slot,
                value,
            });
        }
    }
    let deleted = before
        .keys()
        .filter(|address| !after.contains_key(*address));
    diff.accounts.extend(deleted.map(|&address| AccountDiff {
        address,
        exists: false,
        balance: U256::ZERO,
        nonce: 0,
        code_hash: KECCAK256_EMPTY,
    }));
    diff
}

fn contract(code: Bytes, storage: &[(u64, U256)]) -> GenesisAccount {
    let storage = storage
        .iter()
        .map(|&(slot, value)| (U256::from(slot), value));
    GenesisAccount {
        nonce: 1,
        balance: U256::from(3),
        code,
        storage: storage.collect(),
    }
}

/// What `user` has at block `number`.
const fn balance(number: u64, user: u64) -> u64 {
    1_000 * (number + 1) + user
}

/// A token that keeps the balance of user n in slot n and returns it, and a proxy for it, which keeps
/// the address of the token in slot 0xffff. Every balance changes in every block.
fn tokens() -> States {
    let states: Vec<_> = (0..4)
        .map(|number| {
            let users = |user| (user, U256::from(balance(number, user)));
            let users: Vec<_> = (0..20).map(users).collect();
            // Loads the slot that the first argument names, and returns it.
            let token = contract(bytes!("6004355460005260206000f3"), &users);
            // Forwards its input to the token as a delegate call, and returns one word.
            let code = bytes!("3660006000376020600036600061ffff545af45060206000f3");
            let mut slots = users;
            slots.push((0xffff, U256::from_be_bytes(TOKEN.into_word().0)));
            let proxy = contract(code, &slots);
            Alloc::from([(TOKEN, token), (PROXY, proxy)])
        })
        .collect();
    States::new(&states)
}

/// Asks `contract` for the balance of `user`.
fn ask(contract: Address, user: u64) -> Value {
    let data = [
        &[0x70, 0xa0, 0x82, 0x31][..],
        &U256::from(user).to_be_bytes::<32>(),
    ]
    .concat();
    json!({"from": SENDER, "to": contract, "data": Bytes::from(data)})
}

fn word(value: u64) -> Value {
    json!(B256::from(U256::from(value)))
}

/// Picks the `k`-th of the requests that `read` what is given, or of all if that is empty. Also returns
/// whether it was picked.
fn nth(
    k: usize,
    read: &'static str,
) -> (
    impl FnMut(&StoreRequest) -> bool + Send,
    impl AsyncFnMut() -> bool,
) {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    let pick = move |request: &StoreRequest| {
        (read.is_empty() || request.reads == read) && seen.fetch_add(1, Ordering::SeqCst) + 1 == k
    };
    (pick, async move || count.load(Ordering::SeqCst) >= k)
}

/// Requests of calls that follow each other on one server. Each step is a method, its parameters, its
/// result, and its requests.
#[tokio::test(flavor = "multi_thread")]
async fn calls_share_what_they_read_at_one_head() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let states = tokens();
    let recorder = Recorder::new(&url);
    for bytes in [MEMORY, 0] {
        let prefix = &format!("{bytes}/");
        let writer = states.write(&space(&client, prefix), 2).await;
        let (server, _streams, _stream) = recorder.follow(prefix, states.id, 1, bytes).await;
        let check = async |method: &str, params: Value, result: Value, requests: &[&str]| {
            let reply = call(&server, method, params.clone()).await;
            let what = format!("{method} {params}, {bytes} bytes: {reply}");
            if !result.is_null() {
                assert_eq!(reply["result"], result, "{what}");
            }
            assert!(reply.get("result").is_some(), "{what}");
            assert_eq!(recorder.take(prefix).reads(), requests, "{what}");
        };
        let at = |number| word(balance(number, 1));
        let first = ask(TOKEN, 1);

        // Nothing is known of the token but its address.
        let cold = [ACCOUNT, CODE, SLOT];
        check("eth_call", json!([first, "latest"]), at(1), &cold).await;
        // Everything was read at this head, whatever asks for it.
        check("eth_call", json!([first, "latest"]), at(1), &[]).await;
        check("eth_call", json!([first, "pending"]), at(1), &[]).await;
        for method in ["eth_estimateGas", "eth_createAccessList", "debug_traceCall"] {
            check(method, json!([first, "latest"]), Value::Null, &[]).await;
        }
        check(
            "eth_getStorageAt",
            json!([TOKEN, "0x1", "latest"]),
            at(1),
            &[],
        )
        .await;
        check(
            "eth_getBalance",
            json!([TOKEN, "latest"]),
            json!("0x3"),
            &[],
        )
        .await;
        let nonce = "eth_getTransactionCount";
        check(nonce, json!([TOKEN, "latest"]), json!("0x1"), &[]).await;
        let code = json!(states.alloc[&TOKEN].code);
        check("eth_getCode", json!([TOKEN, "latest"]), code, &[]).await;
        // A plain read is kept for calls too.
        let slot = json!([TOKEN, "0x2", "latest"]);
        let second = word(balance(1, 2));
        check("eth_getStorageAt", slot, second.clone(), &[SLOT]).await;
        check("eth_call", json!([ask(TOKEN, 2), "latest"]), second, &[]).await;

        // An older block has nothing in common with the head. The header comes with the state that
        // the last call read.
        let old = if bytes == 0 {
            "HEAD HEADER ACCOUNT ACCOUNT_CLEAR STORAGE"
        } else {
            STATE
        };
        let params = json!([ask(TOKEN, 2), "0x0"]);
        check("eth_call", params, word(balance(0, 2)), &[old]).await;
        // The last call was for another user, so its slot is of no use.
        check("eth_call", json!([first, "0x0"]), at(0), &[old, SLOT]).await;

        // Neither has the next head.
        states.publish(&writer, &client, 2, &server).await;
        check("eth_call", json!([first, "latest"]), at(2), &[STATE]).await;
        let third = word(balance(2, 3));
        check("eth_call", json!([ask(TOKEN, 3), "latest"]), third, &[SLOT]).await;
        check("eth_call", json!([first, "0x1"]), at(1), &[old, SLOT]).await;

        // A proxy needs a chain of reads once. The token's account and code are known. The account at
        // zero is read too, because the proxy seems to call it until its slot is read.
        let proxied = json!([ask(PROXY, 1), "latest"]);
        check(
            "eth_call",
            proxied.clone(),
            at(2),
            &[ACCOUNT, CODE, STATE, SLOT],
        )
        .await;
        states.publish(&writer, &client, 3, &server).await;
        check("eth_estimateGas", proxied, Value::Null, &[STATE]).await;
    }
}

/// Requests of single calls with cold caches, and where their values came from.
#[tokio::test(flavor = "multi_thread")]
async fn known_keys_are_read_first() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = tokens();
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 2)
        .await;
    let recorder = Recorder::new(&url);
    let reader = || Reader::from_store(recorder.space(PREFIX), states.id);
    let server = |reader| RpcServer::new(reader, rules(), config());
    let known = "HEAD HEADER ACCOUNT";
    let known_state = "HEAD HEADER ACCOUNT ACCOUNT_CLEAR STORAGE";
    let reads = |requests, runs, first| CallReads {
        calls: 1,
        requests,
        runs,
        rounds: runs - 1,
        held: 0,
        first,
        single: 0,
    };

    // The sender, the proxy with its code and a slot, the token with its code, and a slot.
    let mut with_list = ask(PROXY, 1);
    with_list["accessList"] = json!([
        {"address": PROXY, "storageKeys": [B256::from(U256::from(0xffff)), B256::from(U256::ONE)]},
        {"address": TOKEN, "storageKeys": []},
    ]);
    // Useless entries cost no request.
    let mut useless = ask(TOKEN, 1);
    useless["accessList"] = json!([{"address": PROXY, "storageKeys": [B256::ZERO]}]);
    for (request, expected, counts) in [
        (
            ask(TOKEN, 1),
            vec!["TIP", known, CODE, SLOT],
            reads(3, 2, 4),
        ),
        (
            ask(PROXY, 1),
            // The proxy also seems to call the account at zero, until its slot is read.
            vec!["TIP", known, CODE, STATE, ACCOUNT, CODE, SLOT],
            reads(6, 4, 7),
        ),
        (with_list, vec!["TIP", known_state, CODE], reads(2, 1, 7)),
        (
            useless,
            vec!["TIP", known_state, CODE, SLOT],
            reads(3, 2, 4),
        ),
    ] {
        for block in ["latest", "0x1", "0x0"] {
            let number = if block == "0x0" { 0 } else { 1 };
            let server = server(reader());
            let reply = call(&server, "eth_call", json!([request, block])).await;
            assert_eq!(reply["result"], word(balance(number, 1)), "{request}");
            assert_eq!(recorder.take(PREFIX).reads(), expected, "{request}");
            assert_eq!(server.reader().call_reads(), counts, "{request}");
        }
    }

    // Without a code cache, the next call reads all code at once too.
    let server = server(reader().with_code_cache(0));
    for requests in [7, 3] {
        call(&server, "eth_call", json!([ask(PROXY, 1), "latest"])).await;
        let log = recorder.take(PREFIX);
        assert_eq!(log.requests.len(), requests, "{:?}", log.reads());
        if requests == 3 {
            assert_eq!(log.reads(), ["TIP", known_state, CODE]);
        }
    }
    let total = server.reader().call_reads();
    assert_eq!((total.calls, total.runs, total.first), (2, 5, 7 + 7));
}

fn output(outcome: Outcome) -> Result<Bytes, RpcError> {
    match outcome {
        Outcome::Success { output, .. } => Ok(output),
        other => Err(RpcError::server(format!("{other:?}"))),
    }
}

/// A method's context calls with the requests of `eth_call`. A simulation of the method's own waits for
/// each value.
#[tokio::test(flavor = "multi_thread")]
async fn a_method_context_calls_like_eth_call() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = tokens();
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 2)
        .await;
    let recorder = Recorder::new(&url);
    let requests = async |method: &str| {
        let server = builder(recorder.space(PREFIX), states.id, config())
            .method("test_call", async |ctx, (request, block)| {
                let block: BlockId = block;
                output(ctx.call(request, block, None, None).await?)
            })
            .method("test_simulate", async |ctx, (request, block)| {
                let (request, block): (TransactionRequest, BlockId) = (request, block);
                let run = move |runner: &mut Runner<_>| {
                    let chain = runner.chain_id();
                    let tx = CallTx::new(request, chain, 1_000_000, runner.db_mut()?)?;
                    output(runner.call(&tx.build(tx.gas())?)?)
                };
                ctx.simulate(block, None, run).await
            })
            .build();
        let reply = call(&server, method, json!([ask(PROXY, 1), "latest"])).await;
        assert_eq!(reply["result"], word(balance(1, 1)), "{method}: {reply}");
        assert_eq!(server.reader().call_reads().calls, 1, "{method}");
        recorder.take(PREFIX)
    };

    let expected = requests("eth_call").await;
    assert_eq!(requests("test_call").await.reads(), expected.reads());
    let block = ["TIP", "HEAD HEADER"];
    let state = [ACCOUNT, ACCOUNT, CODE, SLOT, ACCOUNT, CODE, SLOT];
    let one_by_one = [&block[..], &state].concat();
    assert_eq!(requests("test_simulate").await.reads(), one_by_one);
}

/// Reads the slots that BASEFEE and BLOBBASEFEE name, so that an access list shows both. Then returns
/// the two values, or if `reverts`, reverts with them, so that a failed gas estimate shows them.
fn fees(reverts: bool) -> Bytes {
    let mut code = bytes!("4854504a5450485f524a60205260405f").to_vec();
    code.push(if reverts { 0xfd } else { 0xf3 });
    code.into()
}

/// In a call that pays nothing for gas, BASEFEE is zero, and in one that offers nothing for its blobs,
/// BLOBBASEFEE is. That is so however the call is made, and whatever the block or an override of it
/// says. The prices are those of Geth's `ToMessage`: `gasPrice`, or else `maxPriorityFeePerGas` more
/// than the base fee, up to `maxFeePerGas`.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_without_a_price_sees_no_base_fee() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let state = Alloc::from([
        (TOKEN, contract(fees(false), &[])),
        (PROXY, contract(fees(true), &[])),
    ]);
    let states = States::new(&[state]);
    let space = space(&StoreClient::new(&url), PREFIX);
    states.write(&space, 1).await;
    let blobs = json!([format!("0x01{}", "00".repeat(31))]);
    let block = json!({"baseFeePerGas": "0x64", "blobBaseFee": "0x32"});
    let free = json!({"baseFeePerGas": "0x0"});
    // The base fee of the block is 7, and that for blobs is 1.
    for (fields, overrides, base_fee, blob_base_fee) in [
        (json!({}), None, 0, 1),
        (json!({"gasPrice": "0x0"}), None, 0, 1),
        (json!({"gasPrice": "0x9"}), None, 7, 1),
        (json!({"maxFeePerGas": "0x0"}), None, 0, 1),
        (
            json!({"maxFeePerGas": "0x0", "maxPriorityFeePerGas": "0x0"}),
            None,
            0,
            1,
        ),
        (json!({"maxFeePerGas": "0x7"}), None, 7, 1),
        (
            json!({"maxFeePerGas": "0x9", "maxPriorityFeePerGas": "0x1"}),
            None,
            7,
            1,
        ),
        (json!({"blobVersionedHashes": blobs}), None, 0, 0),
        (
            json!({"blobVersionedHashes": blobs, "maxFeePerBlobGas": "0x0", "maxFeePerGas": "0x9"}),
            None,
            7,
            0,
        ),
        (
            json!({"blobVersionedHashes": blobs, "maxFeePerBlobGas": "0x5"}),
            None,
            0,
            1,
        ),
        (json!({}), Some(&block), 0, 50),
        (json!({"gasPrice": "0xc8"}), Some(&block), 100, 50),
        (json!({"maxFeePerGas": "0xc8"}), Some(&block), 100, 50),
        (json!({"blobVersionedHashes": blobs}), Some(&block), 0, 0),
        (
            json!({"blobVersionedHashes": blobs, "maxFeePerBlobGas": "0x3c"}),
            Some(&block),
            0,
            50,
        ),
        (json!({"gasPrice": "0x9"}), Some(&free), 0, 1),
    ] {
        let what = format!("{fields}, {overrides:?}");
        let to = |contract: Address| {
            let mut request = fields.clone();
            request["from"] = json!(SENDER);
            request["to"] = json!(contract);
            request
        };
        let [base_fee, blob_base_fee] =
            [base_fee, blob_base_fee].map(|fee| B256::from(U256::from(fee)));
        let both = json!(Bytes::from([base_fee.0, blob_base_fee.0].concat()));
        let overrides = overrides.cloned().unwrap_or_default();

        // Nothing is in memory at first, so a call runs more than once.
        let server = builder(space.clone(), states.id, config())
            .method("test_call", async |ctx, (request, block)| {
                let block: BlockOverrides = block;
                let block = Some(Box::new(block));
                output(ctx.call(request, BlockId::latest(), None, block).await?)
            })
            .build();
        let block = if overrides.is_null() {
            json!({})
        } else {
            overrides
        };
        let params = json!([to(TOKEN), "latest", {}, block]);
        let reply = call(&server, "eth_call", params).await;
        assert_eq!(reply["result"], both, "{what}: {reply}");
        assert_eq!(server.reader().call_reads().runs, 2, "{what}");
        let reply = call(&server, "test_call", json!([to(TOKEN), block])).await;
        assert_eq!(reply["result"], both, "{what}: {reply}");
        let params = json!([to(PROXY), "latest", {}, block]);
        let reply = call(&server, "eth_estimateGas", params).await;
        assert_eq!(reply["error"]["data"], both, "{what}: {reply}");
        let options = json!({"tracer": "callTracer", "blockOverrides": block});
        let params = json!([to(TOKEN), "latest", options]);
        let reply = call(&server, "debug_traceCall", params).await;
        assert_eq!(reply["result"]["output"], both, "{what}: {reply}");

        let executor = Executor::new(Reader::from_store(space.clone(), states.id), rules());
        let request: TransactionRequest = serde_json::from_value(to(TOKEN)).unwrap();
        let of_block = serde_json::from_value(block.clone()).unwrap();
        let outcome = executor.call(request, 0, None, Some(of_block)).await;
        let outcome = output(outcome.unwrap()).unwrap();
        assert_eq!(json!(outcome), both, "{what}");

        // An access list has no overrides.
        if block == json!({}) {
            let params = json!([to(TOKEN), "latest"]);
            let reply = call(&server, "eth_createAccessList", params).await;
            let mut slots = vec![base_fee, blob_base_fee];
            slots.sort_unstable();
            slots.dedup();
            let list = &reply["result"]["accessList"];
            assert_eq!(list[0]["storageKeys"], json!(slots), "{what}: {reply}");
        }
    }

    // A tip alone is above the price, which is zero then.
    let server = builder(space, states.id, config()).build();
    let request = json!({"to": TOKEN, "maxPriorityFeePerGas": "0x1"});
    for method in ["eth_call", "eth_estimateGas", "eth_createAccessList"] {
        let reply = call(&server, method, json!([request, "latest"])).await;
        assert_eq!(reply["error"]["code"], -32_602, "{method}: {reply}");
    }
}

/// A call reads at most 256 accounts and slots before it runs. What its list names beyond them takes
/// a request when the call uses it.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_access_list_is_read_in_part() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = tokens();
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 2)
        .await;
    let recorder = Recorder::new(&url);
    let slots: Vec<_> = (0..300).map(|slot| B256::from(U256::from(slot))).collect();
    // The sender and the token come first, so the first 254 slots are read with them.
    for (user, more) in [(253, &[][..]), (254, &[SLOT][..])] {
        let mut request = ask(TOKEN, user);
        request["accessList"] = json!([{"address": TOKEN, "storageKeys": slots}]);
        let reader = Reader::from_store(recorder.space(PREFIX), states.id);
        let server = RpcServer::new(reader, rules(), config());
        let reply = call(&server, "eth_call", json!([request, "latest"])).await;
        assert_eq!(reply["result"], word(0), "{reply}");
        let first = ["TIP", "HEAD HEADER ACCOUNT ACCOUNT_CLEAR STORAGE", CODE];
        let expected = [&first[..], more].concat();
        assert_eq!(recorder.take(PREFIX).reads(), expected, "user {user}");
    }
}

/// A replay reads the accounts and code its block names at once, and the rest one at a time.
#[tokio::test(flavor = "multi_thread")]
async fn replays_read_what_the_block_names() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    chain
        .write(&space(&StoreClient::new(&url), PREFIX), 4)
        .await;
    let recorder = Recorder::new(&url);
    let tracer = json!({"tracer": "callTracer"});
    // Block 3 has a call of the counter, a transfer to an account without code, and another call.
    for (method, params, first) in [
        ("debug_traceBlockByNumber", json!(["latest", tracer]), 4),
        ("trace_block", json!(["latest"]), 4),
        // The first transaction names neither the transfer nor what comes after it.
        ("debug_traceTransaction", json!([chain.tx(3, 0), tracer]), 3),
    ] {
        let server = common::server(recorder.space(PREFIX), chain.id);
        let reply = call(&server, method, params).await;
        assert!(reply.get("result").is_some(), "{method}: {reply}");
        let log = recorder.take(PREFIX);
        let state = log.reads().iter().rposition(|read| read.contains("TXS"));
        let state = &log.reads()[state.unwrap() + 1..];
        assert_eq!(state[..2], [ACCOUNT, CODE], "{method}");
        let reads = server.reader().call_reads();
        assert_eq!(reads.first, first, "{method}");
        assert_eq!(reads.requests, state.len() as u64, "{method}");
        // The code of an account that has none takes no request.
        assert!(reads.single <= reads.requests - 2, "{method}: {reads:?}");
        assert!(state[2..].iter().all(|read| *read != CODE), "{method}");
    }
}

/// A trace waiting for its client's permit has not fetched its block yet.
#[tokio::test(flavor = "multi_thread")]
async fn a_trace_waits_before_loading_the_block() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let chain = Chain::new();
    chain
        .write(&space(&StoreClient::new(&url), PREFIX), 4)
        .await;
    let recorder = Recorder::new(&url);
    let server = builder(
        recorder.space(PREFIX),
        chain.id,
        config().with_simulations(1, Some(1)),
    )
    .build();
    let metrics = Scraper::new(&server);
    let trace = || {
        let server = server.clone();
        tokio::spawn(async move {
            let request = br#"{"jsonrpc":"2.0","id":1,"method":"trace_block","params":["0x3"]}"#;
            let reply = server
                .handle_from(request, IpAddr::from([10, 0, 0, 1]))
                .await;
            serde_json::from_str::<Value>(&reply.unwrap()).unwrap()
        })
    };

    // Hold the only permit at the first state read, after loading the block.
    let gate = recorder.hold(PREFIX, |r| r.reads == ACCOUNT);
    let first = trace();
    recorder
        .until(PREFIX, "first replay", |log| log.reads().contains(&ACCOUNT))
        .await;
    recorder.take(PREFIX);
    let second = trace();
    until("both traces wait", async || {
        metrics.scrape()[r#"calls{state="waiting"}"#] == 2.0
    })
    .await;
    let read_block = || {
        recorder
            .take(PREFIX)
            .reads()
            .iter()
            .any(|r| r.contains("TXS"))
    };
    assert!(!read_block());

    // The second trace may now fetch the same block.
    gate.close();
    let first = first.await.unwrap();
    assert!(first["result"].is_array(), "{first}");
    assert_eq!(second.await.unwrap(), first);
    assert!(read_block());
}

/// The calls of one client wait for the Store at once, and hold up nobody.
#[tokio::test(flavor = "multi_thread")]
async fn calls_wait_for_the_store_together() {
    const CALLS: u64 = 8;
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = tokens();
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 2)
        .await;
    let recorder = Recorder::new(&url);
    let limits = RpcConfig {
        max_simulations_per_client: CALLS as usize,
        max_simulation_queue: 1,
        ..config().with_simulations(2, Some(CALLS as usize + 1))
    };
    let follow = recorder.follow_with(PREFIX, states.id, 1, limits);
    let (server, _streams, _stream) = follow.await;
    // The account and the code of the token are in memory, so that each call needs only a slot.
    call(&server, "eth_call", json!([ask(TOKEN, 0), "latest"])).await;
    recorder.take(PREFIX);

    let gate = recorder.hold(PREFIX, |request| request.reads == SLOT);
    let client = IpAddr::from([10, 0, 0, 1]);
    let calls = (1..=CALLS).map(|user| {
        let server = server.clone();
        let params = json!([ask(TOKEN, user), "latest"]);
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": params});
        let request = request.to_string();
        tokio::spawn(async move {
            let reply = server.handle_from(request.as_bytes(), client).await;
            serde_json::from_str::<Value>(&reply.unwrap()).unwrap()
        })
    });
    let calls: Vec<_> = calls.collect();
    let slots = |log: &common::Log| log.reads().iter().filter(|r| **r == SLOT).count();
    let waiting = |log: &common::Log| slots(log) == CALLS as usize;
    recorder.until(PREFIX, "every call waits", waiting).await;

    // Another client runs calls meanwhile, and reads the Store.
    let params = json!([ask(TOKEN, 0), "latest"]);
    let known = json!({"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": params});
    let known = known.to_string();
    for _ in 0..3 {
        let other = IpAddr::from([10, 0, 0, 2]);
        let reply = server.handle_from(known.as_bytes(), other).await.unwrap();
        let reply: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply["result"], word(balance(1, 0)));
    }
    let other = call(&server, "eth_getBalance", json!([PROXY, "latest"])).await;
    assert_eq!(other["result"], "0x3");
    assert!(calls.iter().all(|call| !call.is_finished()));

    gate.close();
    for (user, reply) in (1..).zip(join_all(calls).await) {
        assert_eq!(reply.unwrap()["result"], word(balance(1, user)));
    }
}

/// Calls of several clients end even if there is only one CPU slot, and one Store read at a time.
#[tokio::test(flavor = "multi_thread")]
async fn calls_end_with_the_smallest_limits() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = tokens();
    let store = space(&StoreClient::new(&url), PREFIX);
    states.write(&store, 2).await;
    let reader = Reader::from_store(store, states.id).with_read_concurrency(1);
    let limits = RpcConfig {
        // Room for every call that the clients may have at once.
        max_simulation_queue: 8,
        max_simulations_per_client: 2,
        ..config().with_simulations(1, Some(3))
    };
    let server = RpcServer::new(reader, rules(), limits);
    let calls = (0..60u64).map(|n| {
        let (server, user) = (server.clone(), n % 20);
        let client = IpAddr::from([10, 0, 0, (n % 4) as u8]);
        let params = json!([ask(PROXY, user), "latest"]);
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": params});
        async move {
            let reply = server
                .handle_from(request.to_string().as_bytes(), client)
                .await;
            let reply: Value = serde_json::from_str(&reply.unwrap()).unwrap();
            assert_eq!(reply["result"], word(balance(1, user)), "{reply}");
        }
    });
    let all = tokio::time::timeout(Duration::from_secs(60), join_all(calls));
    assert_eq!(all.await.expect("calls wait for each other").len(), 60);
}

/// Follows slot 0 to the slot that it names, and so on. Returns what the tenth slot has.
const CHAIN: Address = Address::repeat_byte(0xcc);
/// Counts down from slot 0 to zero, then returns slot 1. It never ends if slot 0 is zero.
const COUNTDOWN: Address = Address::repeat_byte(0xcd);
/// Returns the sum of its first slots, as many as its argument says.
const SUM: Address = Address::repeat_byte(0xce);
/// Calls contracts with one argument each. Its input is a list of both. Returns a word from each.
const MULTICALL: Address = Address::repeat_byte(0xca);
/// Returns slot 1, the balance of the token, the size and the first word of its code, and the hash of
/// block 0.
const MIX: Address = Address::repeat_byte(0xcb);

/// Contracts that nobody can call without a chain of reads, with the same state after blocks 0 and 1.
fn puzzles() -> States {
    let mut state = tokens().alloc;
    let link = |slot| (slot, U256::from(if slot == 9 { 77 } else { slot + 1 }));
    let links: Vec<_> = (0..10).map(link).collect();
    let chain = contract(bytes!("5f545454545454545454545f5260205ff3"), &links);
    state.insert(CHAIN, chain);
    let countdown = bytes!("5f545b60019003806002576001545f5260205ff3");
    let slots = [(0, U256::from(5)), (1, U256::from(8))];
    state.insert(COUNTDOWN, contract(countdown, &slots));
    let sum = bytes!("5f6004355b8015601757600190038054820191506004565b505f5260205ff3");
    let slots: Vec<_> = (0..3_000)
        .map(|slot| (slot, U256::from(slot + 1)))
        .collect();
    state.insert(SUM, contract(sum, &slots));
    let multicall = bytes!(
        "5f5b80361460275780602001356004526020816001"
        "1c60400160245f84355afa506040016001565b3660011c6040f3"
    );
    state.insert(MULTICALL, contract(multicall, &[]));
    let token = TOKEN.as_slice();
    let mix = [
        &bytes!("6001545f52")[..],
        &[&[0x73], token, &bytes!("31602052")[..]].concat(),
        &[&[0x73], token, &bytes!("3b604052")[..]].concat(),
        &[&bytes!("60205f606073")[..], token, &[0x3c]].concat(),
        &bytes!("5f4060805260a05ff3"),
    ];
    state.insert(MIX, contract(mix.concat().into(), &[(1, U256::from(6))]));
    States::new(&[state.clone(), state])
}

/// The input of [`MULTICALL`] for `calls`.
fn many(calls: impl IntoIterator<Item = (Address, u64)>) -> Value {
    let words = calls
        .into_iter()
        .flat_map(|(contract, argument)| [contract.into_word(), B256::from(U256::from(argument))]);
    let data: Vec<_> = words.flat_map(|word| word.0).collect();
    json!({"from": SENDER, "to": MULTICALL, "data": Bytes::from(data)})
}

/// Wherever a call waits when it is given up, runs out of time, or a request fails, it leaves nothing
/// behind. Between its runs, others can use its thread.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_ends_early_frees_everything() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = puzzles();
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 2)
        .await;
    let recorder = Recorder::new(&url);
    let clients = [1, 2].map(|n| IpAddr::from([10, 0, 0, n]));
    let proxied = ask(PROXY, 1);
    let ask = |server: &RpcServer<StandardEvmRules>, client, request| {
        let params = json!([request, "latest"]);
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": params});
        let server = server.clone();
        async move {
            let request = request.to_string();
            let reply = server.handle_from(request.as_bytes(), client).await;
            serde_json::from_str::<Value>(&reply.unwrap()).unwrap()
        }
    };
    let stuck = json!({"from": SENDER, "to": CHAIN});
    let small = json!({"from": SENDER, "to": TOKEN, "data": "0x00000000"});

    // The head, the first request, the code, a request after each of eight runs, and one for each of
    // the other two slots. The proxy has a request for code after a run.
    let reader = Reader::from_store(recorder.space(PREFIX), states.id);
    let server = RpcServer::new(reader, rules(), config());
    assert_eq!(
        ask(&server, clients[0], stuck.clone()).await["result"],
        word(77)
    );
    let first = ["TIP", "HEAD HEADER ACCOUNT", CODE];
    let expected = [&first[..], &[SLOT; 10]].concat();
    assert_eq!(recorder.take(PREFIX).reads(), expected);
    let reads = server.reader().call_reads();
    assert_eq!(
        (reads.runs, reads.rounds, reads.first, reads.single),
        (9, 8, 11, 2)
    );

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum End {
        Dropped,
        Late,
        Failed,
    }
    // The twelfth request is the first of the two that the last run waits for.
    let phases = (2..=12).map(|k| (stuck.clone(), k));
    for (request, k) in phases.chain([(proxied, 6)]) {
        for end in [End::Dropped, End::Late, End::Failed] {
            let what = format!("{request}, request {k}, {end:?}");
            let limits = RpcConfig {
                request_timeout: Duration::from_millis(if end == End::Late { 300 } else { 60_000 }),
                max_simulation_queue: 1,
                ..config().with_simulations(1, Some(1))
            };
            let reader = Reader::from_store(recorder.space(PREFIX), states.id);
            let server = RpcServer::new(reader, rules(), limits);
            let (kth, reached) = nth(k, "");
            if end == End::Failed {
                recorder.refuse(PREFIX, kth);
                let reply = ask(&server, clients[0], request.clone()).await;
                assert_eq!(reply["error"]["code"], -32603, "{what}: {reply}");
                assert_eq!(recorder.take(PREFIX).requests.len(), k, "{what}");
            } else {
                recorder.stall(PREFIX, kth);
                let call = tokio::spawn(ask(&server, clients[0], request.clone()));
                if end == End::Dropped {
                    until("the call waits", reached).await;
                    // Only a run that waits holds the thread.
                    if k <= 7 {
                        let other = ask(&server, clients[1], small.clone()).await;
                        assert_eq!(other["result"], word(1_000), "{what}: {other}");
                    }
                    call.abort();
                } else {
                    let reply = call.await.unwrap();
                    let message = &reply["error"]["message"];
                    assert_eq!(message, "request timed out", "{what}");
                    // The call waited for what a run had missed. What that run read does not count.
                    if (4..8).contains(&k) {
                        let reads = server.reader().call_reads();
                        assert_eq!((reads.calls, reads.held, reads.first), (1, 0, 0), "{what}");
                    }
                }
            }
            recorder.stall(PREFIX, |_| false);
            recorder.refuse(PREFIX, |_| false);
            // The only thread, slot, and place of the client are free again.
            let next = async || {
                let reply = ask(&server, clients[0], small.clone()).await;
                reply["result"] == word(1_000)
            };
            until("a later call runs", next).await;
            recorder.take(PREFIX);
        }
    }
}

/// The metrics show how often calls run, what they wait for, and what the pool refuses. Whatever ends a
/// call, it is no longer counted as one that runs or waits.
#[tokio::test(flavor = "multi_thread")]
async fn calls_show_in_the_metrics() {
    const CALLS: &[&str] = &["call", "requests_"];
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = puzzles();
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 2)
        .await;
    let recorder = Recorder::new(&url);
    let limits = RpcConfig {
        max_simulation_queue: 1,
        ..config().with_simulations(1, Some(1))
    };
    let (server, _streams, _stream) = recorder.follow_with(PREFIX, states.id, 1, limits).await;
    let mut metrics = Scraper::new(&server);

    // Eight runs with guesses, and one that reads the other two slots one at a time.
    let stuck = json!([{"from": SENDER, "to": CHAIN}, "latest"]);
    let expected = [
        ("call_runs_count", 1.0),
        ("call_runs_sum", 9.0),
        ("call_single_reads_total", 2.0),
    ];
    call(&server, "eth_call", stuck.clone()).await;
    metrics.moved(CALLS, &expected, "a chain of reads");
    let expected = [("call_runs_count", 1.0), ("call_runs_sum", 1.0)];
    call(&server, "eth_call", stuck).await;
    metrics.moved(CALLS, &expected, "the same from memory");

    let state = |metrics: &Scraper| {
        let now = metrics.scrape();
        [r#"calls{state="running"}"#, r#"calls{state="waiting"}"#].map(|name| now[name])
    };
    let spawn = |params: Value| {
        let server = server.clone();
        tokio::spawn(async move { call(&server, "eth_call", params).await })
    };

    // Two calls that wait for the Store between runs have both places, so a third is refused.
    recorder.take(PREFIX);
    let _gate = recorder.hold(PREFIX, |request| request.reads == SLOT);
    let held: Vec<_> = [1, 2]
        .map(|user| spawn(json!([ask(TOKEN, user), "latest"])))
        .into();
    let slots = |log: &common::Log| log.reads().iter().filter(|r| **r == SLOT).count() == 2;
    recorder.until(PREFIX, "both calls wait", slots).await;
    assert_eq!(state(&metrics), [0.0, 2.0]);
    let reply = call(&server, "eth_call", json!([ask(TOKEN, 3), "latest"])).await;
    assert_eq!(reply["error"]["code"], -32005, "{reply}");
    let expected = [
        (r#"calls{state="waiting"}"#, 2.0),
        (
            r#"requests_refused_total{limit="max_simulation_queue"}"#,
            1.0,
        ),
    ];
    metrics.moved(CALLS, &expected, "a call too many");
    for call in held {
        call.abort();
    }
    let idle = async || state(&metrics) == [0.0, 0.0];
    until("no call waits", idle).await;

    // Counts down from a number that it never gets to the end of.
    let endless = B256::repeat_byte(0xff);
    let slot = json!({ B256::ZERO.to_string(): endless });
    let overrides = json!({ COUNTDOWN.to_string(): {"stateDiff": slot} });
    let endless = spawn(json!([{"from": SENDER, "to": COUNTDOWN}, "latest", overrides]));
    let runs = async || state(&metrics) == [1.0, 0.0];
    until("the call runs", runs).await;
    endless.abort();
    until("no call runs", idle).await;
}

/// Every kind of value that a run may have to guess decides the result, and no guess is left in memory
/// for the next request.
#[tokio::test(flavor = "multi_thread")]
async fn a_result_has_only_real_values() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = puzzles();
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 2)
        .await;
    let recorder = Recorder::new(&url);

    let code = &states.alloc[&TOKEN].code;
    let mut expected = [U256::from(6), U256::from(3), U256::from(code.len())]
        .map(|word| word.to_be_bytes::<32>())
        .concat();
    expected.extend(&code[..]);
    expected.resize(4 * 32, 0);
    expected.extend(states.blocks[0].0.hash);
    let expected = json!(Bytes::from(expected));
    let request = json!([{"from": SENDER, "to": MIX}, "latest"]);

    // Without a head task, the hash of block 0 has to be read too. The code of the token is read
    // before a run asks for it, because its account was among what the first run noted.
    let first = ["TIP", "HEAD HEADER ACCOUNT", CODE];
    let round = ["ACCOUNT ACCOUNT_CLEAR STORAGE HEAD", CODE];
    let server = common::server(recorder.space(PREFIX), states.id);
    let reply = call(&server, "eth_call", request.clone()).await;
    assert_eq!(reply["result"], expected, "{reply}");
    assert_eq!(recorder.take(PREFIX).reads(), [&first[..], &round].concat());
    let reads = server.reader().call_reads();
    assert_eq!((reads.calls, reads.runs, reads.rounds), (1, 2, 1));

    // With one, all that the call read is in memory after it.
    let (server, _streams, _stream) = recorder.follow(PREFIX, states.id, 1, MEMORY).await;
    let reply = call(&server, "eth_call", request.clone()).await;
    assert_eq!(reply["result"], expected, "{reply}");
    assert_eq!(recorder.take(PREFIX).reads(), [ACCOUNT, CODE, STATE, CODE]);
    for (method, params, expected) in [
        ("eth_getStorageAt", json!([MIX, "0x1", "latest"]), word(6)),
        ("eth_getBalance", json!([TOKEN, "latest"]), json!("0x3")),
        ("eth_getCode", json!([TOKEN, "latest"]), json!(code)),
        ("eth_call", request, expected),
    ] {
        let reply = call(&server, method, params).await;
        assert_eq!(reply["result"], expected, "{method}");
    }
    assert!(recorder.take(PREFIX).requests.is_empty());
}

/// While one call waits for a value that it has guessed, another one that needs it reads it.
#[tokio::test(flavor = "multi_thread")]
async fn calls_do_not_see_the_guesses_of_others() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = tokens();
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 2)
        .await;
    let recorder = Recorder::new(&url);
    let (server, _streams, _stream) = recorder.follow(PREFIX, states.id, 1, MEMORY).await;
    let (pick, held) = nth(1, SLOT);
    let gate = recorder.hold(PREFIX, pick);
    let params = json!([ask(TOKEN, 1), "latest"]);
    let first = tokio::spawn({
        let (server, params) = (server.clone(), params.clone());
        async move { call(&server, "eth_call", params).await }
    });
    until("the first call waits", held).await;

    let expected = word(balance(1, 1));
    let second = call(&server, "eth_call", params).await;
    assert_eq!(second["result"], expected);
    let slot = call(&server, "eth_getStorageAt", json!([TOKEN, "0x1", "latest"])).await;
    assert_eq!(slot["result"], expected);
    assert!(!first.is_finished());
    gate.close();
    assert_eq!(first.await.unwrap()["result"], expected);
}

/// A call keeps its place in the pool between its runs. So others are refused as if it had a thread,
/// and it is not when it runs again.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_keeps_its_place_between_its_runs() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = puzzles();
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 2)
        .await;
    let recorder = Recorder::new(&url);
    let limits = RpcConfig {
        max_simulation_queue: 1,
        ..config().with_simulations(1, Some(1))
    };
    let follow = recorder.follow_with(PREFIX, states.id, 1, limits);
    let (server, _streams, _stream) = follow.await;
    call(&server, "eth_call", json!([ask(TOKEN, 0), "latest"])).await;
    recorder.take(PREFIX);
    let start = |request: Value| {
        let server = server.clone();
        tokio::spawn(async move { call(&server, "eth_call", json!([request, "latest"])).await })
    };

    // The first call waits between its runs. The second reads eight slots in the same way, and then
    // waits for the ninth on the only thread. They have the two places of the pool.
    let (pick, held) = nth(1, SLOT);
    let gate = recorder.hold(PREFIX, pick);
    let (pick, stalled) = nth(1 + 9, SLOT);
    recorder.stall(PREFIX, pick);
    let first = start(ask(TOKEN, 1));
    until("the first call waits", held).await;
    let second = start(json!({"from": SENDER, "to": CHAIN}));
    until("the second call waits", stalled).await;

    for user in [2, 3] {
        let reply = start(ask(TOKEN, user)).await.unwrap();
        assert_eq!(reply["error"]["code"], -32005, "{reply}");
    }

    // The first call waits for the thread again, and gets it when the second one gives it up.
    gate.close();
    for _ in 0..20 {
        let balance = call(&server, "eth_getBalance", json!([PROXY, "0x0"])).await;
        assert_eq!(balance["result"], "0x3");
    }
    assert!(!first.is_finished());
    second.abort();
    assert_eq!(first.await.unwrap()["result"], word(balance(0, 1)));
    // The pool takes calls again, once the thread is done with the second one.
    let later = async || {
        let reply = call(&server, "eth_call", json!([ask(TOKEN, 2), "latest"])).await;
        reply["result"] == word(balance(0, 2))
    };
    until("a later call runs", later).await;
}

/// A call that ends while it reads what a run missed, or because that read fails, gives back its
/// place in the pool.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_ends_between_its_runs_frees_its_place() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = puzzles();
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 2)
        .await;
    let recorder = Recorder::new(&url);
    let request = json!({"from": SENDER, "to": CHAIN});
    let request: TransactionRequest = serde_json::from_value(request).unwrap();

    for end in ["dropped", "late", "failed"] {
        // The pool has one place. The first request for slots is for what a run missed.
        let reader = Reader::from_store(recorder.space(PREFIX), states.id);
        let within = Duration::from_secs(if end == "late" { 1 } else { 60 });
        let executor = Executor::new(reader, rules()).with_timeout(within);
        let executor = executor.with_pool(SimPool::new(1, 1, 0));
        let (pick, mut reached) = nth(1, SLOT);
        if end == "failed" {
            recorder.refuse(PREFIX, pick);
        } else {
            recorder.stall(PREFIX, pick);
        }
        let call = tokio::spawn({
            let (executor, request) = (executor.clone(), request.clone());
            async move { executor.call(request, 1, None, None).await }
        });
        if end == "dropped" {
            until("the call waits", &mut reached).await;
            call.abort();
            assert!(call.await.unwrap_err().is_cancelled());
        } else {
            let outcome = call.await.unwrap();
            let expected = match end {
                "late" => matches!(outcome, Err(ExecutionError::TimedOut)),
                _ => matches!(outcome, Err(ExecutionError::Internal(_))),
            };
            assert!(expected, "{end}: {outcome:?}");
            assert!(reached().await, "{end}: the call ended before it read");
        }
        recorder.stall(PREFIX, |_| false);
        recorder.refuse(PREFIX, |_| false);
        // No thread was left with the call. So only a place that is not free can refuse the next one.
        let outcome = executor.call(request.clone(), 1, None, None).await;
        assert!(
            matches!(outcome, Ok(Outcome::Success { .. })),
            "{end}: {outcome:?}"
        );
    }
}

/// The numbers of the table in the README.
#[tokio::test(flavor = "multi_thread")]
async fn a_multicall_reads_its_balances_together() {
    const TOKENS: u8 = 100;
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let mut state = puzzles().alloc;
    // Each token has two users, and code of its own. So has each proxy.
    let token = |n: u8| Address::left_padding_from(&[0xa0, n]);
    let proxy = |n: u8| Address::left_padding_from(&[0xb0, n]);
    for n in 0..TOKENS {
        let user = u64::from(n);
        let mut slots = vec![
            (user, U256::from(1_000 + user)),
            (user + 1, U256::from(2_000 + user)),
        ];
        let own = |like: Address| Bytes::from([&state[&like].code[..], &[n]].concat());
        let (token_code, proxy_code) = (own(TOKEN), own(PROXY));
        state.insert(token(n), contract(token_code, &slots));
        slots.push((0xffff, U256::from_be_bytes(token(n).into_word().0)));
        state.insert(proxy(n), contract(proxy_code, &slots));
    }
    let states = States::new(&[state]);
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 1)
        .await;
    let recorder = Recorder::new(&url);

    let cold = [
        (0xa0, &[ACCOUNT, CODE, ACCOUNT, CODE, SLOT][..]),
        (
            0xb0,
            &[ACCOUNT, CODE, ACCOUNT, CODE, STATE, ACCOUNT, CODE, SLOT],
        ),
    ];
    // With nothing in memory, or after any other call of the multicall contract.
    for ((family, cold), known) in cold.into_iter().flat_map(|of| [(of, 0), (of, 2)]) {
        let (server, _streams, _stream) = recorder.follow(PREFIX, states.id, 0, MEMORY).await;
        if known > 0 {
            call(&server, "eth_call", json!([many([]), "latest"])).await;
            assert_eq!(recorder.take(PREFIX).reads(), cold[..known]);
        }
        // Then for the other users.
        for (next, expected) in [(0, &cold[known..]), (1, &[SLOT][..])] {
            let users = (0..TOKENS).map(|n| {
                let contract = Address::left_padding_from(&[family, n]);
                (contract, u64::from(n) + next)
            });
            let reply = call(&server, "eth_call", json!([many(users), "latest"])).await;
            let balances = (0..u64::from(TOKENS)).map(|n| 1_000 * (next + 1) + n);
            let words = balances.flat_map(|balance| U256::from(balance).to_be_bytes::<32>());
            let words = json!(Bytes::from(words.collect::<Vec<_>>()));
            assert_eq!(reply["result"], words, "{reply}");
            assert_eq!(recorder.take(PREFIX).reads(), expected);
        }
        assert_eq!(server.reader().call_reads().single, 0);
    }
}

/// A run that misses more than one request can read stops, and the next one goes on from there.
#[tokio::test(flavor = "multi_thread")]
async fn a_round_is_one_request() {
    const CONTRACTS: u64 = 2_100;
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let mut state = puzzles().alloc;
    let token = |n: u64| Address::left_padding_from(&(0xaa_0000 + n).to_be_bytes());
    let copy = state[&TOKEN].clone();
    for n in 0..CONTRACTS {
        let slots = BTreeMap::from([(U256::ONE, U256::from(n))]);
        let account = GenesisAccount {
            storage: slots,
            ..copy.clone()
        };
        state.insert(token(n), account);
    }
    let states = States::new(&[state]);
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 1)
        .await;
    let recorder = Recorder::new(&url);

    // 2,047 slots of one contract, and then the other 953.
    let (server, _streams, _stream) = recorder.follow(PREFIX, states.id, 0, MEMORY).await;
    let reply = call(&server, "eth_call", json!([ask(SUM, 3_000), "latest"])).await;
    assert_eq!(reply["result"], word(3_000 * 3_001 / 2), "{reply}");
    assert_eq!(recorder.take(PREFIX).reads(), [ACCOUNT, CODE, SLOT, SLOT]);
    let reads = server.reader().call_reads();
    assert_eq!((reads.runs, reads.rounds, reads.single), (3, 2, 0));

    // 2,047 contracts, their slots, the other contracts, and their slots. That is four rounds, and
    // the last run misses nothing.
    let (server, _streams, _stream) = recorder.follow(PREFIX, states.id, 0, MEMORY).await;
    let calls = many((0..CONTRACTS).map(|n| (token(n), 1)));
    let reply = call(&server, "eth_call", json!([calls, "latest"])).await;
    let words = (0..CONTRACTS).flat_map(|n| U256::from(n).to_be_bytes::<32>());
    let expected = json!(Bytes::from(words.collect::<Vec<_>>()));
    assert_eq!(reply["result"], expected);
    let reads = recorder.take(PREFIX);
    let expected = [ACCOUNT, CODE, ACCOUNT, CODE, SLOT, ACCOUNT, SLOT];
    assert_eq!(reads.reads(), expected);
    let reads = server.reader().call_reads();
    assert_eq!((reads.runs, reads.rounds, reads.single), (5, 4, 0));
}

/// A guess can make a loop endless. The run that made it ends without gas, but not the call.
#[tokio::test(flavor = "multi_thread")]
async fn an_endless_run_does_not_end_the_call() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = puzzles();
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 2)
        .await;
    let recorder = Recorder::new(&url);
    let request = json!({"from": SENDER, "to": COUNTDOWN});
    let server = common::server(recorder.space(PREFIX), states.id);
    let reply = call(&server, "eth_call", json!([request, "latest"])).await;
    assert_eq!(reply["result"], word(8), "{reply}");
    let expected = ["TIP", "HEAD HEADER ACCOUNT", CODE, SLOT, SLOT];
    assert_eq!(recorder.take(PREFIX).reads(), expected);
    assert_eq!(server.reader().call_reads().runs, 3);
}

/// A traced call that has to wait for a value asks for it once, and fails if that request does.
#[tokio::test(flavor = "multi_thread")]
async fn a_trace_reads_each_value_once() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = puzzles();
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 2)
        .await;
    let recorder = Recorder::new(&url);
    let request = json!({"from": SENDER, "to": CHAIN});
    let params = json!([request, "latest", {"tracer": "callTracer"}]);

    // The head, the first request, the code, a request after each of eight runs, and one for each of
    // the two slots that the last run waits for.
    let server = common::server(recorder.space(PREFIX), states.id);
    let reply = call(&server, "debug_traceCall", params.clone()).await;
    assert_eq!(reply["result"]["output"], word(77), "{reply}");
    assert_eq!(recorder.take(PREFIX).requests.len(), 13);

    // The first of the two fails.
    let server = common::server(recorder.space(PREFIX), states.id);
    recorder.refuse(PREFIX, nth(12, "").0);
    let reply = call(&server, "debug_traceCall", params).await;
    assert_eq!(reply["error"]["code"], -32603, "{reply}");
    assert_eq!(recorder.take(PREFIX).requests.len(), 12);
}

/// An account that is missing when the overrides are applied is read with what the call misses.
#[tokio::test(flavor = "multi_thread")]
async fn an_override_takes_no_run_of_its_own() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = tokens();
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 2)
        .await;
    let recorder = Recorder::new(&url);
    let server = common::server(recorder.space(PREFIX), states.id);
    let overrides = json!({ Address::repeat_byte(0x99).to_string(): {"balance": "0x9"} });
    let params = json!([ask(TOKEN, 1), "latest", overrides]);
    let reply = call(&server, "eth_call", params).await;
    assert_eq!(reply["result"], word(balance(1, 1)), "{reply}");
    let expected = ["TIP", "HEAD HEADER ACCOUNT", CODE, STATE];
    assert_eq!(recorder.take(PREFIX).reads(), expected);
    assert_eq!(server.reader().call_reads().runs, 2);

    // Changing the balance of an unrelated contract does not require its code.
    let overrides = json!({ PROXY.to_string(): {"balance": "0x9"} });
    let params = json!([ask(TOKEN, 1), "latest", overrides]);
    let reply = call(&server, "eth_call", params).await;
    assert_eq!(reply["result"], word(balance(1, 1)), "{reply}");
    assert!(!recorder.take(PREFIX).reads().contains(&CODE));
}

/// What a call overrides or writes stays in that call.
#[tokio::test(flavor = "multi_thread")]
async fn overrides_do_not_reach_other_requests() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = tokens();
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 2)
        .await;
    let recorder = Recorder::new(&url);
    let (server, _streams, _stream) = recorder.follow(PREFIX, states.id, 1, MEMORY).await;
    let slot = |slot: u64, value: u64| json!({ B256::from(U256::from(slot)).to_string(): B256::from(U256::from(value)) });
    let request = ask(TOKEN, 1);
    // Returns 42 for every call.
    let other = json!({"code": "0x602a60005260206000f3", "balance": "0x9", "nonce": "0x9"});
    for (overrides, expected) in [
        (json!({"stateDiff": slot(1, 7)}), 7),
        (json!({"state": slot(2, 7)}), 0),
        (other, 42),
        (json!({"balance": "0x9"}), balance(1, 1)),
    ] {
        let overrides = json!({ TOKEN.to_string(): overrides });
        let params = json!([request, "latest", overrides]);
        let reply = call(&server, "eth_call", params).await;
        assert_eq!(reply["result"], word(expected), "{overrides}");

        for (method, params, expected) in [
            ("eth_call", json!([request, "latest"]), word(balance(1, 1))),
            (
                "eth_getStorageAt",
                json!([TOKEN, "0x1", "latest"]),
                word(balance(1, 1)),
            ),
            ("eth_getBalance", json!([TOKEN, "latest"]), json!("0x3")),
            (
                "eth_getTransactionCount",
                json!([TOKEN, "latest"]),
                json!("0x1"),
            ),
            (
                "eth_getCode",
                json!([TOKEN, "latest"]),
                json!(states.alloc[&TOKEN].code),
            ),
        ] {
            let reply = call(&server, method, params).await;
            assert_eq!(reply["result"], expected, "{method} after {overrides}");
        }
    }
}

/// A call that was changed by overrides does not decide what later calls read first.
#[tokio::test(flavor = "multi_thread")]
async fn overrides_do_not_teach() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = tokens();
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 2)
        .await;
    let recorder = Recorder::new(&url);
    let server = common::server(recorder.space(PREFIX), states.id);
    let request = ask(TOKEN, 1);
    let hinted = ["TIP", "HEAD HEADER ACCOUNT ACCOUNT_CLEAR STORAGE"];
    call(&server, "eth_call", json!([request, "latest"])).await;
    recorder.take(PREFIX);

    let nothing = json!({ TOKEN.to_string(): {"code": "0x00"} });
    // Neither does one that runs out of gas before it reads its slot.
    let mut poor = request.clone();
    poor["gas"] = json!("0x5460");
    let reply = call(&server, "eth_call", json!([poor, "latest"])).await;
    assert_eq!(reply["error"]["message"], "out of gas");
    for params in [
        json!([request, "latest", nothing]),
        json!([request, "latest", {}, {"time": "0x1"}]),
        json!([poor, "latest"]),
    ] {
        call(&server, "eth_call", params.clone()).await;
        recorder.take(PREFIX);
        call(&server, "eth_call", json!([request, "latest"])).await;
        assert_eq!(recorder.take(PREFIX).reads(), hinted, "after {params}");
    }
}

/// Rows that a call reads first and does not need cannot make it fail. One that it needs does.
#[tokio::test(flavor = "multi_thread")]
async fn only_rows_that_a_call_uses_can_break_it() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let states = tokens();
    let store = space(&client, PREFIX);
    let writer = states.write(&store, 2).await;
    let recorder = Recorder::new(&url);
    let (server, _streams, _stream) = recorder.follow(PREFIX, states.id, 1, MEMORY).await;
    let params = |user| json!([ask(TOKEN, user), "latest"]);
    call(&server, "eth_call", params(1)).await;

    // The slot of user 1 in block 2 has 33 bytes, and so has the account of the proxy.
    states.publish(&writer, &client, 2, &server).await;
    let slot = [
        &[0x0c][..],
        TOKEN.as_slice(),
        &U256::ONE.to_be_bytes::<32>(),
        &2u64.to_be_bytes(),
    ];
    let account = [&[0x0b][..], PROXY.as_slice(), &2u64.to_be_bytes()];
    let mut batch = StoreWriteBatch::new();
    for key in [slot.concat(), account.concat()] {
        batch.push(&store, &key.into(), vec![0xff; 33]).unwrap();
    }
    batch.commit(&client).await.unwrap();

    let mut request = ask(TOKEN, 2);
    request["accessList"] = json!([{"address": PROXY, "storageKeys": []}]);
    recorder.take(PREFIX);
    let reply = call(&server, "eth_call", json!([request, "latest"])).await;
    assert_eq!(reply["result"], word(balance(2, 2)), "{reply}");
    // The slot of user 1 was among the first, as the last call read it.
    assert_eq!(recorder.take(PREFIX).reads(), [STATE, SLOT]);
    for request in [ask(TOKEN, 1), ask(PROXY, 2)] {
        let reply = call(&server, "eth_call", json!([request, "latest"])).await;
        assert_eq!(reply["error"]["code"], -32603, "{reply}");
    }
}

/// The same goes for a first request that fails. A call that needs one of its values fails as if it
/// had made the request itself, and does not make it again.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_request_that_a_call_needs_can_break_it() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = tokens();
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 2)
        .await;
    let recorder = Recorder::new(&url);
    let list = json!([{"address": PROXY, "storageKeys": []}]);

    // The Store does not hand out code. A call to an account without code names the proxy.
    let server = common::server(recorder.space(PREFIX), states.id);
    recorder.refuse(PREFIX, |request| request.reads == CODE);
    let request = json!({"from": SENDER, "to": Address::repeat_byte(0x99), "accessList": list});
    let first = ["TIP", "HEAD HEADER ACCOUNT", CODE];
    let reply = call(&server, "eth_call", json!([request, "latest"])).await;
    assert_eq!(reply["result"], "0x", "{reply}");
    assert_eq!(recorder.take(PREFIX).reads(), first);
    let reply = call(&server, "eth_call", json!([ask(PROXY, 1), "latest"])).await;
    assert_eq!(reply["error"]["code"], -32603, "{reply}");
    assert_eq!(recorder.take(PREFIX).reads(), first);
    recorder.refuse(PREFIX, |_| false);

    // All that a call of the token needs is in memory, and the Store fails to read accounts.
    let (server, _streams, _stream) = recorder.follow(PREFIX, states.id, 1, MEMORY).await;
    let mut request = ask(TOKEN, 1);
    call(&server, "eth_call", json!([request, "latest"])).await;
    recorder.take(PREFIX);
    recorder.unmark(PREFIX, |request| request.reads == ACCOUNT);
    request["accessList"] = list;
    let reply = call(&server, "eth_call", json!([request, "latest"])).await;
    assert_eq!(reply["result"], word(balance(1, 1)), "{reply}");
    assert_eq!(recorder.take(PREFIX).reads(), [ACCOUNT]);
    let reply = call(&server, "eth_call", json!([ask(PROXY, 1), "latest"])).await;
    assert_eq!(reply["error"]["code"], -32603, "{reply}");
    assert_eq!(recorder.take(PREFIX).reads(), [ACCOUNT]);
    recorder.unmark(PREFIX, |_| false);

    // A run misses the token, whose balance it returns. The request for the code of the token fails,
    // which nobody needs.
    let server = common::server(recorder.space(PREFIX), states.id);
    recorder.refuse(PREFIX, |request| request.reads == CODE);
    let code = [&[0x73], TOKEN.as_slice(), &bytes!("315f5260205ff3")[..]].concat();
    let target = Address::repeat_byte(0x99);
    let overrides = json!({ target.to_string(): {"code": Bytes::from(code)} });
    let request = json!({"from": SENDER, "to": target});
    let reply = call(&server, "eth_call", json!([request, "latest", overrides])).await;
    assert_eq!(reply["result"], word(3), "{reply}");
    let expected = ["TIP", "HEAD HEADER ACCOUNT", ACCOUNT, CODE];
    assert_eq!(recorder.take(PREFIX).reads(), expected);
}

/// The time that an `Executor` allows a simulation covers what it reads before it runs.
#[tokio::test(flavor = "multi_thread")]
async fn the_timeout_of_an_executor_covers_the_first_reads() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let (states, chain) = (tokens(), Chain::new());
    states.write(&space(&client, PREFIX), 2).await;
    chain.write(&space(&client, "replay/"), 4).await;
    let recorder = Recorder::new(&url);
    let executor = |prefix, id| {
        let reader = Reader::from_store(recorder.space(prefix), id);
        Executor::new(reader, rules()).with_timeout(Duration::from_millis(200))
    };

    // While the first request waits, or the one for code.
    for waits in [ACCOUNT, CODE] {
        recorder.stall(PREFIX, move |request| request.reads.ends_with(waits));
        let request = serde_json::from_value(ask(TOKEN, 1)).unwrap();
        let executor = executor(PREFIX, states.id);
        let outcome = executor.call(request, 1, None, None).await;
        assert!(
            matches!(outcome, Err(ExecutionError::TimedOut)),
            "{waits}: {outcome:?}"
        );
    }
    recorder.stall("replay/", |request| request.reads == ACCOUNT);
    let executor = executor("replay/", chain.id);
    let options = GethDebugTracingOptions::default();
    let trace = executor.trace_transaction(chain.tx(3, 0), options).await;
    assert!(matches!(trace, Err(ExecutionError::TimedOut)), "{trace:?}");
}

/// State in memory, read one value at a time.
struct Plain(InMemoryDB);

impl AsyncDatabase for Plain {
    type Error = DatabaseError;

    async fn get_account(
        &mut self,
        address: Address,
    ) -> Result<Option<AccountInfo>, DatabaseError> {
        DynDatabase::get_account(&mut self.0, &address)
    }

    async fn get_code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, DatabaseError> {
        DynDatabase::get_code_by_hash(&mut self.0, &code_hash)
    }

    async fn get_storage(&mut self, address: Address, key: Word) -> Result<Word, DatabaseError> {
        DynDatabase::get_storage(&mut self.0, &address, &key)
    }

    async fn get_block_hash(&mut self, number: Word) -> Result<B256, DatabaseError> {
        DynDatabase::get_block_hash(&mut self.0, &number)
    }
}

fn plain(state: &Alloc, blocks: &[(BlockRecord, PreparedBlock)]) -> InMemoryDB {
    let mut db = InMemoryDB::default();
    for (address, account) in state {
        let code = Bytecode::from_stored(account.code.clone());
        let hash = keccak256(&account.code);
        let info = AccountInfo::new(account.balance, account.nonce, hash, Some(code));
        db.insert_account_info(address, info);
        for (slot, value) in &account.storage {
            db.insert_account_storage(address, slot, value);
        }
    }
    for (block, _) in blocks {
        db.insert_block_hash(&U256::from(block.number()), &block.hash);
    }
    db
}

const CONTRACTS: [Address; 5] = [
    Address::repeat_byte(0xc0),
    Address::repeat_byte(0xc1),
    Address::repeat_byte(0xc2),
    Address::repeat_byte(0xc3),
    Address::repeat_byte(0xc4),
];

/// Accounts that delegate to a contract.
const DELEGATED: [Address; 2] = [Address::repeat_byte(0xd0), Address::repeat_byte(0xd1)];

/// An address that a random program or call names: a contract, an account that delegates to one or has
/// no code, one that does not exist, or a precompile.
fn any_address(rng: &mut StdRng) -> Address {
    let others = [
        SENDER,
        DELEGATED[0],
        DELEGATED[1],
        Address::repeat_byte(0xde),
        Address::with_last_byte(2),
    ];
    let all = [&CONTRACTS[..], &CONTRACTS[..], &others[..]].concat();
    *all.choose(rng).unwrap()
}

/// A program that does random things with state, mixes the result of each and the gas left into one
/// hash, and returns or reverts with it. So any difference in what it reads or pays shows.
fn program(rng: &mut StdRng) -> Bytes {
    let mut code = Vec::new();
    for _ in 0..rng.random_range(1..8) {
        let address = any_address(rng);
        let slot = rng.random_range(0..8u8);
        let push_address = |code: &mut Vec<u8>| {
            code.push(0x73);
            code.extend(address);
        };
        // Appends two bytes for the address of a later instruction. Returns where they are.
        let push_label = |code: &mut Vec<u8>| {
            code.extend([0x61, 0, 0]);
            code.len() - 2
        };
        // Lets the two bytes at the given place name the next instruction, where jumps may go.
        let land = |code: &mut Vec<u8>, label: usize| {
            let here = u16::try_from(code.len()).unwrap();
            code[label..label + 2].copy_from_slice(&here.to_be_bytes());
            code.push(0x5b);
        };
        match rng.random_range(0..17) {
            // SLOAD of a fixed slot, and of one that the input picks.
            0 | 1 => code.extend([0x60, slot, 0x54]),
            2..=4 => code.extend([0x60, 7, 0x60, 4, 0x35, 0x60, slot, 0x01, 0x16, 0x54]),
            // SSTORE, then the slot again.
            5 => code.extend([
                0x60,
                rng.random_range(0..3),
                0x60,
                slot,
                0x55,
                0x60,
                slot,
                0x54,
            ]),
            // BALANCE, EXTCODESIZE, or EXTCODEHASH.
            6 | 7 => {
                push_address(&mut code);
                code.push(*[0x31, 0x3b, 0x3f].choose(rng).unwrap());
            }
            // A call with the hash so far as input, whose first word is mixed in too.
            8..=10 => {
                let op = *[0xf1, 0xf1, 0xf4, 0xfa].choose(rng).unwrap();
                code.extend([0x60, 0x20, 0x60, 0x20, 0x60, 0x24, 0x60, 0x00]);
                if op == 0xf1 {
                    code.extend([0x60, rng.random_range(0..2)]);
                }
                push_address(&mut code);
                code.extend([0x61, 0xff, 0xff, op, 0x60, 0x20, 0x51, 0x01]);
            }
            // CREATE of a contract whose code is what slot 0 of nothing holds.
            11 => {
                let init = [
                    0x60, slot, 0x54, 0x60, 0x00, 0x52, 0x60, 0x01, 0x60, 0x1f, 0xf3,
                ];
                code.push(0x60 + init.len() as u8 - 1);
                code.extend(init);
                code.extend([0x60, 0x40, 0x52]);
                code.extend([
                    0x60,
                    init.len() as u8,
                    0x60,
                    0x60 - init.len() as u8,
                    0x5f,
                    0xf0,
                ]);
            }
            // A chain of slots, each named by the one before it.
            12 | 13 => {
                code.extend([0x60, slot, 0x54]);
                for _ in 0..rng.random_range(1..8) {
                    code.extend([0x60, 7, 0x16, 0x54]);
                }
            }
            // The end with REVERT if a slot is zero.
            14 => {
                code.extend([0x60, slot, 0x54]);
                let go_on = push_label(&mut code);
                code.extend([0x57, 0x5f, 0x5f, 0xfd]);
                land(&mut code, go_on);
                code.push(0x5f);
            }
            // The sum of as many slots as a slot says, counting down. If it says zero, the second kind
            // runs until there is no gas left.
            15 => {
                code.extend([0x5f, 0x60, slot, 0x54, 0x60, 7, 0x16]);
                let start = code.len();
                code.push(0x5b);
                let end = rng.random_bool(0.7).then(|| {
                    code.extend([0x80, 0x15]);
                    let end = push_label(&mut code);
                    code.push(0x57);
                    end
                });
                code.extend([0x80, 0x54, 0x82, 0x01, 0x91, 0x50, 0x60, 1, 0x90, 0x03]);
                if end.is_none() {
                    code.push(0x80);
                }
                let again = push_label(&mut code);
                let start = u16::try_from(start).unwrap();
                code[again..].copy_from_slice(&start.to_be_bytes());
                code.push(if end.is_none() { 0x57 } else { 0x56 });
                if let Some(end) = end {
                    land(&mut code, end);
                }
                code.push(0x50);
            }
            // BLOCKHASH of block 0, or the end with SELFDESTRUCT.
            _ => {
                if rng.random_bool(0.7) {
                    code.extend([0x5f, 0x40]);
                } else {
                    push_address(&mut code);
                    code.push(0xff);
                }
            }
        }
        // Mix it with GAS into the hash at 0.
        code.extend([
            0x5a, 0x01, 0x60, 0x20, 0x52, 0x60, 0x40, 0x5f, 0x20, 0x5f, 0x52,
        ]);
    }
    // RETURN, REVERT, or an invalid opcode.
    let end = *[0xf3, 0xf3, 0xf3, 0xfd, 0xfd, 0xfe].choose(rng).unwrap();
    code.extend([0x60, 0x20, 0x5f, end]);
    code.into()
}

fn any_state(rng: &mut StdRng) -> Alloc {
    let mut state = Alloc::new();
    for address in CONTRACTS {
        // Some do not exist at one of the blocks.
        if rng.random_bool(0.9) {
            let slots: Vec<_> = (0..8)
                .filter(|_| rng.random_bool(0.6))
                .collect::<Vec<u64>>();
            let slots: Vec<_> = slots
                .into_iter()
                .map(|slot| (slot, U256::from(rng.random_range(1..u64::MAX))))
                .collect();
            state.insert(address, contract(program(rng), &slots));
        }
    }
    for address in DELEGATED {
        if rng.random_bool(0.9) {
            let to = CONTRACTS.choose(rng).unwrap();
            let code = Bytes::from([&[0xef, 0x01, 0x00], to.as_slice()].concat());
            state.insert(
                address,
                contract(code, &[(0, U256::from(3)), (3, U256::from(5))]),
            );
        }
    }
    let sender = GenesisAccount {
        nonce: rng.random_range(0..5),
        balance: U256::from(1_000_000),
        ..GenesisAccount::default()
    };
    state.insert(SENDER, sender);
    state
}

type AnyCall = (
    TransactionRequest,
    Option<StateOverride>,
    Option<BlockOverrides>,
);

/// A tracer that records what is given to the EVM, or one that reads state after it.
fn any_tracer(rng: &mut StdRng) -> GethDebugTracingOptions {
    if rng.random_bool(0.5) {
        return GethDebugTracingOptions::default();
    }
    GethDebugTracingOptions::prestate_tracer(PreStateConfig {
        diff_mode: Some(rng.random_bool(0.5)),
        ..PreStateConfig::default()
    })
}

fn any_call(rng: &mut StdRng) -> AnyCall {
    // Few functions, so that calls find what others of the same function with other input read.
    let mut data = vec![0xf0, 0, 0, rng.random_range(0..2)];
    data.extend(U256::from(rng.random_range(0..8)).to_be_bytes::<32>());
    let mut request = TransactionRequest::default()
        .from(
            *[SENDER, CONTRACTS[0], DELEGATED[0], Address::ZERO]
                .choose(rng)
                .unwrap(),
        )
        .gas_limit(*[25_000, 60_000, 300_000, 1_000_000].choose(rng).unwrap());
    if rng.random_bool(0.1) {
        request.input = program(rng).into();
        request.to = Some(alloy_primitives::TxKind::Create);
    } else {
        request.input = Bytes::from(data).into();
        request = request.to(any_address(rng));
    }
    if request.to != Some(alloy_primitives::TxKind::Create) && rng.random_bool(0.1) {
        let signer = PrivateKeySigner::from_bytes(&B256::repeat_byte(1)).unwrap();
        let authorization = Authorization {
            chain_id: U256::ZERO,
            address: any_address(rng),
            nonce: rng.random_range(0..2),
        };
        let signature = signer.sign_hash_sync(&authorization.signature_hash());
        let signed = authorization.into_signed(signature.unwrap());
        request.authorization_list = Some(vec![signed]);
        // The account that delegates is called in some of them.
        if rng.random_bool(0.5) {
            request = request.to(signer.address());
        }
    }
    if rng.random_bool(0.3) {
        request.value = Some(U256::from(rng.random_range(0..5)));
    }
    if rng.random_bool(0.3) {
        let items = (0..rng.random_range(1..4)).map(|_| alloy_eips::eip2930::AccessListItem {
            address: any_address(rng),
            storage_keys: (0..rng.random_range(0..4))
                .map(|_| B256::from(U256::from(rng.random_range(0..9))))
                .collect(),
        });
        request.access_list = Some(items.collect::<Vec<_>>().into());
    }
    // Any mix of overrides on up to three accounts, but not both kinds for slots.
    let state = rng.random_bool(0.3).then(|| {
        let accounts = (0..rng.random_range(1..4)).map(|_| {
            let mut account = AccountOverride::default();
            let slots = |rng: &mut StdRng| {
                let slot = B256::from(U256::from(rng.random_range(0..8)));
                [(slot, B256::repeat_byte(rng.random_range(0..3)))].into_iter()
            };
            account.balance = rng.random_bool(0.3).then_some(U256::from(77));
            account.nonce = rng.random_bool(0.3).then_some(9);
            account.code = rng.random_bool(0.3).then(|| program(rng));
            match rng.random_range(0..4) {
                0 => account.state = Some(slots(rng).collect()),
                1 | 2 => account.state_diff = Some(slots(rng).collect()),
                _ => {}
            }
            (any_address(rng), account)
        });
        accounts.collect()
    });
    let block = rng.random_bool(0.1).then(|| BlockOverrides {
        time: Some(1_800_000_000),
        base_fee: Some(U256::ZERO),
        ..BlockOverrides::default()
    });
    (request, state, block)
}

const GAS_CAP: u64 = 1_000_000;

/// The answers of the four ways to simulate a call, over `db` alone.
fn expected(
    db: &InMemoryDB,
    header: &Header,
    (request, state, block): AnyCall,
    tracer: GethDebugTracingOptions,
    handle: &Handle,
) -> [String; 4] {
    let run = |execute: &dyn Fn(&mut Runner<StandardEvmRules>, CallTx) -> String| {
        let context = SimContext {
            state: Plain(db.clone()),
            rules: Arc::new(rules()),
            spec: SpecId::OSAKA,
            env: rules().block_env(header),
            mode: SimMode::Call,
            cached_block_hash: None,
        };
        let cancel = Cancel::new(Instant::now() + Duration::from_secs(60));
        let mut runner = Runner::new(context, Seat::new(handle.clone(), cancel));
        if let Some(state) = &state {
            runner.apply_state_overrides(state).unwrap();
        }
        if let Some(block) = &block {
            runner.apply_block_overrides(block).unwrap();
        }
        let db = runner.db_mut().unwrap();
        let call = CallTx::new(request.clone(), CHAIN_ID, GAS_CAP, db).unwrap();
        execute(&mut runner, call.with_spec(SpecId::OSAKA))
    };
    [
        run(&|runner, call| {
            let outcome = runner.call(&call.build(call.gas()).unwrap());
            format!("{outcome:?}")
        }),
        run(&|runner, call| format!("{:?}", estimate_gas(runner, &call))),
        run(&|runner, mut call| {
            let result = compute_access_list(runner, &mut call);
            let result = result.map(|(list, outcome)| (list, outcome.gas_used()));
            format!("{result:?}")
        }),
        run(&|runner, call| {
            let tx = call.build(call.gas()).unwrap();
            let mut tracer = DebugInspector::new(tracer.clone()).unwrap();
            let result = match runner.run(&tx, Some(&mut tracer)) {
                Ok(result) => result,
                Err(err) => return format!("{:?}", Err::<(), _>(err)),
            };
            let env = runner.env;
            let db = runner.db_mut().unwrap();
            let trace = tracer.get_result::<BaseEvmTypes>(None, &tx, &env, &result, db);
            format!("{:?}", Ok::<_, ()>(trace.unwrap()))
        }),
    ]
}

/// Random calls have the same output, gas, access list, trace, and error as over plain memory,
/// whatever other calls of the same functions read before.
#[tokio::test(flavor = "multi_thread")]
async fn random_calls_match_plain_execution() {
    const CALLS: usize = 150;
    // Calls in flight. Each is simulated in four ways at once.
    const AT_ONCE: usize = 8;
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let recorder = &Recorder::new(&url);
    let mut kinds = BTreeMap::<&str, usize>::new();
    let mut total = CallReads::default();
    for seed in 0..8 {
        let rng = &mut StdRng::seed_from_u64(seed);
        let accounts = [any_state(rng), any_state(rng)];
        let states = &States::new(&accounts);
        let prefix = &format!("{seed}/");
        states
            .write(&space(&StoreClient::new(&url), prefix), 2)
            .await;
        let (server, _streams, _stream) = recorder.follow(prefix, states.id, 1, MEMORY).await;
        // It shares the head of the server, and has room for every simulation below.
        let executor = Executor::new(server.reader().clone(), rules()).with_gas_cap(GAS_CAP);
        let executor = &executor.with_pool(SimPool::new(2, 4 * AT_ONCE, 4 * AT_ONCE));
        let dbs = [0, 1].map(|n| Arc::new(plain(&accounts[n], &states.blocks[..=n])));

        let calls = (0..CALLS).map(|_| (rng.random_range(0..2), any_call(rng), any_tracer(rng)));
        let calls: Vec<_> = calls.collect();
        let results = stream::iter(calls).map(async |(number, call, tracer): (usize, _, _)| {
            let (db, handle) = (dbs[number].clone(), Handle::current());
            let header = states.blocks[number].0.header.clone();
            let (plain, options) = (call.clone(), tracer.clone());
            let expected = spawn_blocking(move || expected(&db, &header, plain, options, &handle));
            let expected = expected.await.unwrap();

            let (request, state, block) = call.clone();
            let at = number as u64;
            let outcome = executor.call(request.clone(), at, state.clone(), block.clone());
            let gas = executor.estimate_gas(request.clone(), at, state.clone(), block.clone());
            let list = executor.create_access_list(request.clone(), at, state.clone());
            let mut options = GethDebugTracingCallOptions::new(tracer);
            (options.state_overrides, options.block_overrides) = (state, block.clone());
            let trace = executor.trace_call(request, at, options);
            let (outcome, gas, list, trace) = tokio::join!(outcome, gas, list, trace);

            let what = format!("seed {seed}, block {number}, {call:?}");
            let outcome = format!("{outcome:?}");
            assert_eq!(outcome, expected[0], "{what}");
            assert_eq!(format!("{gas:?}"), expected[1], "{what}");
            // This method has no block overrides.
            if block.is_none() {
                let list = list.map(|list| (list.access_list, list.gas_used.to::<u64>()));
                assert_eq!(format!("{list:?}"), expected[2], "{what}");
            }
            assert_eq!(format!("{trace:?}"), expected[3], "{what}");
            outcome
        });
        let results: Vec<_> = results.buffer_unordered(AT_ONCE).collect().await;
        for outcome in results {
            for kind in ["Success", "Revert", "Halt"] {
                *kinds.entry(kind).or_default() += usize::from(outcome.contains(kind));
            }
        }
        let reads = server.reader().call_reads();
        total.held += reads.held;
        total.first += reads.first;
        total.single += reads.single;
        total.rounds += reads.rounds;
    }
    // Every kind of result, every source of values, and calls that ran again.
    assert!(kinds.values().all(|count| *count > 20), "{kinds:?}");
    let sources = [total.held, total.first, total.single, total.rounds];
    assert!(sources.iter().all(|count| *count > 100), "{total:?}");
}
