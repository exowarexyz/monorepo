//! Simulated calls: what they ask the Store, that they wait for it together, and that they answer like
//! an EVM over the same state in memory.

mod common;

use alloy_consensus::Header;
use alloy_eips::BlockId;
use alloy_primitives::{bytes, keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use alloy_rpc_types_eth::{
    state::{AccountOverride, StateOverride},
    BlockOverrides, TransactionRequest,
};
use alloy_rpc_types_trace::geth::{GethDebugTracingCallOptions, GethDebugTracingOptions};
use common::{builder, call, config, prepare, rules, space, until, Chain, Recorder, CHAIN_ID};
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
    sync::Arc,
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

        // A proxy needs a chain of reads once. The token's account and code are known.
        let proxied = json!([ask(PROXY, 1), "latest"]);
        check(
            "eth_call",
            proxied.clone(),
            at(2),
            &[ACCOUNT, CODE, SLOT, SLOT],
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
    let reads = |requests, held, first, single| CallReads {
        calls: 1,
        requests,
        held,
        first,
        single,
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
            reads(3, 0, 3, 1),
        ),
        (
            ask(PROXY, 1),
            vec!["TIP", known, CODE, SLOT, ACCOUNT, CODE, SLOT],
            reads(6, 0, 3, 4),
        ),
        (with_list, vec!["TIP", known_state, CODE], reads(2, 0, 7, 0)),
        (
            useless,
            vec!["TIP", known_state, CODE, SLOT],
            reads(3, 0, 3, 1),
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
    assert_eq!((total.calls, total.first, total.single), (2, 3 + 7, 4));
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

/// A call that is given up or runs out of time while it waits leaves nothing behind.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_ends_early_frees_its_thread() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let states = tokens();
    states
        .write(&space(&StoreClient::new(&url), PREFIX), 2)
        .await;
    let recorder = Recorder::new(&url);
    let client = IpAddr::from([10, 0, 0, 1]);
    let request = |user| {
        let params = json!([ask(TOKEN, user), "latest"]);
        json!({"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": params}).to_string()
    };
    let ask = async |server: RpcServer<StandardEvmRules>, user| {
        let reply = server.handle_from(request(user).as_bytes(), client).await;
        serde_json::from_str::<Value>(&reply.unwrap()).unwrap()
    };
    // While the first request waits, or a later read of the call.
    for (index, waits) in ["ACCOUNT", SLOT].into_iter().enumerate() {
        for timeout in [Duration::from_secs(60), Duration::from_millis(300)] {
            let prefix = PREFIX;
            let limits = RpcConfig {
                request_timeout: timeout,
                max_simulation_queue: 1,
                ..config().with_simulations(1, Some(1))
            };
            let reader = Reader::from_store(recorder.space(prefix), states.id);
            let server = RpcServer::new(reader, rules(), limits);
            recorder.stall(prefix, move |request| request.reads.ends_with(waits));
            let stuck = tokio::spawn({
                let (server, request) = (server.clone(), request(1));
                async move { server.handle_from(request.as_bytes(), client).await }
            });
            if timeout.as_secs() > 0 {
                let reached = |log: &common::Log| {
                    log.reads().last().is_some_and(|read| read.ends_with(waits))
                };
                recorder.until(prefix, "the call waits", reached).await;
                stuck.abort();
            } else {
                let reply = stuck.await.unwrap().unwrap();
                assert!(reply.contains("request timed out"), "{index}: {reply}");
            }
            recorder.stall(prefix, |_| false);
            // The only thread, slot, and place of the client are free again.
            let next = async || ask(server.clone(), 2).await["result"] == word(balance(1, 2));
            until("a later call runs", next).await;
            recorder.take(prefix);
        }
    }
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

/// An address that a random program or call names: a contract, an account without code, one that does
/// not exist, or a precompile.
fn any_address(rng: &mut StdRng) -> Address {
    let others = [
        SENDER,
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
        match rng.random_range(0..13) {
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

fn any_call(rng: &mut StdRng) -> AnyCall {
    // Few functions, so that calls find what others of the same function with other input read.
    let mut data = vec![0xf0, 0, 0, rng.random_range(0..2)];
    data.extend(U256::from(rng.random_range(0..8)).to_be_bytes::<32>());
    let mut request = TransactionRequest::default()
        .from(*[SENDER, CONTRACTS[0], Address::ZERO].choose(rng).unwrap())
        .gas_limit(*[25_000, 60_000, 300_000, 1_000_000].choose(rng).unwrap());
    if rng.random_bool(0.1) {
        request.input = program(rng).into();
        request.to = Some(alloy_primitives::TxKind::Create);
    } else {
        request.input = Bytes::from(data).into();
        request = request.to(any_address(rng));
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
    let state = rng.random_bool(0.3).then(|| {
        let mut account = AccountOverride::default();
        let slots = |rng: &mut StdRng| {
            let slot = B256::from(U256::from(rng.random_range(0..8)));
            [(slot, B256::repeat_byte(rng.random_range(0..3)))].into_iter()
        };
        match rng.random_range(0..5) {
            0 => account.balance = Some(U256::from(77)),
            1 => account.nonce = Some(9),
            2 => account.code = Some(program(rng)),
            3 => account.state = Some(slots(rng).collect()),
            _ => account.state_diff = Some(slots(rng).collect()),
        }
        [(any_address(rng), account)].into_iter().collect()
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
            let mut tracer = DebugInspector::new(GethDebugTracingOptions::default()).unwrap();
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

        let calls = (0..CALLS).map(|_| (rng.random_range(0..2usize), any_call(rng)));
        let calls: Vec<_> = calls.collect();
        let results = stream::iter(calls).map(async |(number, call)| {
            let (db, handle) = (dbs[number].clone(), Handle::current());
            let header = states.blocks[number].0.header.clone();
            let plain = call.clone();
            let expected = spawn_blocking(move || expected(&db, &header, plain, &handle));
            let expected = expected.await.unwrap();

            let (request, state, block) = call.clone();
            let at = number as u64;
            let outcome = executor.call(request.clone(), at, state.clone(), block.clone());
            let gas = executor.estimate_gas(request.clone(), at, state.clone(), block.clone());
            let list = executor.create_access_list(request.clone(), at, state.clone());
            let mut options = GethDebugTracingCallOptions::default();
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
    }
    // Every kind of result, and every source of values.
    assert!(kinds.values().all(|count| *count > 20), "{kinds:?}");
    let sources = [total.held, total.first, total.single];
    assert!(sources.iter().all(|count| *count > 100), "{total:?}");
}
