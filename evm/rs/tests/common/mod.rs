//! Helpers shared by the integration tests: executed blocks, and a Store transport that records
//! requests and can write between them.
#![allow(dead_code)] // No test uses all of them.

use alloy_consensus::{
    proofs::calculate_withdrawals_root,
    transaction::{Recovered, SignerRecoverable as _},
    Eip658Value, Header, Receipt, ReceiptEnvelope, SignableTransaction as _, TxEip1559,
    TxEnvelope as SignedEnvelope,
};
use alloy_eips::{eip2718::Encodable2718 as _, eip4895::Withdrawal, eip7840::BlobParams};
use alloy_primitives::{
    address, bytes, keccak256, Address, Bloom, Bytes, TxKind, B256, KECCAK256_EMPTY, U256,
};
use alloy_signer::SignerSync as _;
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{Revert, SolError as _};
use buffa::Message as _;
use evm2::{
    bytecode::Bytecode,
    ethereum::TxEnvelope,
    evm::{AccountInfo, CacheDB, InMemoryDB},
};
use evm2_inspectors::tracing::{
    DebugInspector, TracingInspector, TracingInspectorConfig, TransactionContext,
};
use exoware_evm::{
    AccountDiff, BlockRecord, ChainIdentity, CodeDiff, ExecutionRules, ForkSchedule,
    GenesisAccount, PreparedBlock, ReadOnlyExtensions, Reader, RpcBuilder, RpcConfig, RpcServer,
    StandardEvmRules, StateDiff, StorageDiff, Writer, NAMESPACES,
};
use exoware_sdk::{
    proto::query::{GetManyRequest, GetRequest, RangeManyRequest},
    transport::{BoxFuture, ClientBody, ClientTransport, Request, Response},
    PreferZstdHttpClient, PrefixedStoreClient, RetryConfig, StoreClient, StoreKeyPrefix,
    StoreWriteBatch,
};
use http_body_util::{BodyExt as _, Full};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

pub const CHAIN_ID: u64 = 42_161;
pub const CONTRACT_ADDR: Address = address!("0x1000000000000000000000000000000000000001");
pub const EVENT_TOPIC: B256 = B256::new([0xee; 32]);

/// Hand-assembled EVM runtime bytecode for deterministic end-to-end execution & tracing tests:
///
/// - Calldata byte 0 == 0x01:
///   Loads 32-byte `delta` from calldata[1..33], adds it to SLOAD(0), stores the new sum in
///   slot 0, emits `LOG2(topic0 = EVENT_TOPIC, topic1 = caller, data = new_sum)`, and returns
///   the 32-byte `new_sum`.
/// - Calldata byte 0 == 0x02:
///   Returns 32-byte SLOAD(0).
/// - Calldata byte 0 == 0x03:
///   Reverts with ABI-encoded `Error("boom")`.
/// - Otherwise: stops with empty return.
pub fn counter_runtime_bytecode() -> Bytes {
    let revert_data = Revert::from("boom").abi_encode();
    let mut code = Vec::new();
    let push_u8 = |buf: &mut Vec<u8>, v: u8| {
        buf.push(0x60);
        buf.push(v);
    };
    let push_u16 = |buf: &mut Vec<u8>, v: u16| {
        buf.push(0x61);
        buf.extend_from_slice(&v.to_be_bytes());
    };

    // selector = byte(0, calldataload(0))
    push_u8(&mut code, 0x00); // PUSH1 0
    code.push(0x35); // CALLDATALOAD
    push_u8(&mut code, 0x00); // PUSH1 0
    code.push(0x1a); // BYTE -> selector on stack

    // if selector == 1 -> jump to ADD_LABEL
    code.push(0x80); // DUP1
    push_u8(&mut code, 0x01);
    code.push(0x14); // EQ
    let add_jump_patch = code.len() + 1;
    push_u16(&mut code, 0);
    code.push(0x57); // JUMPI

    // if selector == 2 -> jump to GET_LABEL
    code.push(0x80); // DUP1
    push_u8(&mut code, 0x02);
    code.push(0x14); // EQ
    let get_jump_patch = code.len() + 1;
    push_u16(&mut code, 0);
    code.push(0x57); // JUMPI

    // if selector == 3 -> jump to REVERT_LABEL
    push_u8(&mut code, 0x03);
    code.push(0x14); // EQ
    let rev_jump_patch = code.len() + 1;
    push_u16(&mut code, 0);
    code.push(0x57); // JUMPI

    code.push(0x00); // STOP

    // ADD_LABEL:
    let add_label = u16::try_from(code.len()).unwrap();
    code.push(0x5b); // JUMPDEST
    code.push(0x50); // POP selector
    push_u8(&mut code, 0x01); // PUSH1 1
    code.push(0x35); // CALLDATALOAD -> delta
    push_u8(&mut code, 0x00); // PUSH1 0
    code.push(0x54); // SLOAD(0)
    code.push(0x01); // ADD -> new_val
    code.push(0x80); // DUP1
    push_u8(&mut code, 0x00); // PUSH1 0
    code.push(0x55); // SSTORE(0, new_val)
    code.push(0x80); // DUP1
    push_u8(&mut code, 0x00); // PUSH1 0
    code.push(0x52); // MSTORE(0, new_val)
                     // LOG2(offset=0, size=32, topic0=EVENT_TOPIC, topic1=CALLER)
    code.push(0x33); // CALLER (topic1)
    code.push(0x7f); // PUSH32 EVENT_TOPIC (topic0)
    code.extend_from_slice(EVENT_TOPIC.as_slice());
    push_u8(&mut code, 0x20); // size = 32
    push_u8(&mut code, 0x00); // offset = 0
    code.push(0xa2); // LOG2
    push_u8(&mut code, 0x20); // size = 32
    push_u8(&mut code, 0x00); // offset = 0
    code.push(0xf3); // RETURN

    // GET_LABEL:
    let get_label = u16::try_from(code.len()).unwrap();
    code.push(0x5b); // JUMPDEST
    code.push(0x50); // POP selector
    push_u8(&mut code, 0x00);
    code.push(0x54); // SLOAD(0)
    push_u8(&mut code, 0x00);
    code.push(0x52); // MSTORE(0, val)
    push_u8(&mut code, 0x20);
    push_u8(&mut code, 0x00);
    code.push(0xf3); // RETURN

    // REVERT_LABEL:
    let rev_label = u16::try_from(code.len()).unwrap();
    code.push(0x5b); // JUMPDEST
    for (i, chunk) in revert_data.chunks(32).enumerate() {
        let mut word = [0u8; 32];
        word[..chunk.len()].copy_from_slice(chunk);
        code.push(0x7f); // PUSH32
        code.extend_from_slice(&word);
        push_u8(&mut code, u8::try_from(i * 32).unwrap());
        code.push(0x52); // MSTORE
    }
    push_u8(&mut code, u8::try_from(revert_data.len()).unwrap());
    push_u8(&mut code, 0x00);
    code.push(0xfd); // REVERT

    code[add_jump_patch..add_jump_patch + 2].copy_from_slice(&add_label.to_be_bytes());
    code[get_jump_patch..get_jump_patch + 2].copy_from_slice(&get_label.to_be_bytes());
    code[rev_jump_patch..rev_jump_patch + 2].copy_from_slice(&rev_label.to_be_bytes());

    Bytes::from(code)
}

pub fn add_calldata(delta: u64) -> Bytes {
    let mut data = vec![0x01];
    data.extend_from_slice(&U256::from(delta).to_be_bytes::<32>());
    Bytes::from(data)
}

#[allow(clippy::too_many_arguments)]
pub fn sign_tx(
    signer: &PrivateKeySigner,
    nonce: u64,
    to: Address,
    value: U256,
    input: Bytes,
    gas_limit: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
) -> (Bytes, B256, Recovered<TxEnvelope>) {
    let tx = TxEip1559 {
        chain_id: CHAIN_ID,
        nonce,
        gas_limit,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        to: TxKind::Call(to),
        value,
        input,
        ..TxEip1559::default()
    };
    let sig = signer.sign_hash_sync(&tx.signature_hash()).unwrap();
    let signed = SignedEnvelope::from(tx.clone().into_signed(sig));
    let raw = Bytes::from(signed.encoded_2718());
    let hash = *signed.tx_hash();
    let sender = signed.recover_signer().unwrap();
    let recovered = Recovered::new_unchecked(TxEnvelope::Eip1559(tx), sender);
    (raw, hash, recovered)
}

/// Executes a list of transactions directly against an in-memory `evm2` database using `rules`,
/// returning the resulting [`BlockRecord`], its [`StateDiff`], and direct Geth + Parity traces for
/// parity checks.
#[allow(clippy::too_many_arguments)]
pub fn execute_block_directly<R: ExecutionRules>(
    rules: &R,
    db: &mut InMemoryDB,
    number: u64,
    parent_hash: B256,
    timestamp: u64,
    beneficiary: Address,
    base_fee: u64,
    txs: &[(Bytes, B256, Recovered<TxEnvelope>)],
) -> (
    BlockRecord,
    StateDiff,
    Vec<alloy_rpc_types_trace::geth::GethTrace>,
    Vec<alloy_rpc_types_trace::parity::LocalizedTransactionTrace>,
) {
    let mut header = Header {
        number,
        parent_hash,
        timestamp,
        beneficiary,
        gas_limit: 30_000_000,
        base_fee_per_gas: Some(base_fee),
        ..Header::default()
    };
    let spec = rules.spec_at(number, timestamp).unwrap();
    let env = rules.block_env(&header);

    let mut cache = CacheDB::new(db.clone());
    cache.insert_block_hash(&U256::from(number.saturating_sub(1)), &parent_hash);
    let mut evm = rules.build_evm(spec, env, cache, false);

    // Apply system calls first, matching replay order.
    for sys in rules.system_calls(&header, spec) {
        let res = evm.system_call(sys).unwrap().detach();
        evm.overlay_db_mut().commit_pending(&res.pending_state);
    }

    let mut cumulative_gas = 0u64;
    let mut receipts = Vec::with_capacity(txs.len());
    let mut block_bloom = Bloom::default();
    let mut raw_txs = Vec::with_capacity(txs.len());
    let mut senders = Vec::with_capacity(txs.len());
    let mut direct_geth_traces = Vec::with_capacity(txs.len());
    let mut direct_parity_traces = Vec::new();

    for (idx, (raw, tx_hash, recovered)) in txs.iter().enumerate() {
        let mut geth_insp = DebugInspector::new(
            alloy_rpc_types_trace::geth::GethDebugTracingOptions::call_tracer(Default::default()),
        )
        .unwrap();
        let mut parity_insp = TracingInspector::new(TracingInspectorConfig::default_parity());
        let mut combo = (&mut geth_insp, &mut parity_insp);
        let res = evm
            .transact_with_inspector(recovered, &mut combo)
            .unwrap()
            .detach();
        let tx_gas = res.result.tx_gas_used();
        cumulative_gas = cumulative_gas.saturating_add(tx_gas);

        let receipt = Receipt {
            status: Eip658Value::Eip658(res.result.is_success()),
            cumulative_gas_used: cumulative_gas,
            logs: res.result.logs.clone(),
        }
        .with_bloom();
        block_bloom.accrue_bloom(&receipt.logs_bloom);
        receipts.push(ReceiptEnvelope::Eip1559(receipt));
        raw_txs.push(raw.clone());
        senders.push(recovered.signer());

        let geth_trace = geth_insp
            .get_result::<R::Types>(
                Some(
                    TransactionContext::default()
                        .with_tx_index(idx)
                        .with_tx_hash(*tx_hash),
                ),
                recovered,
                &env,
                &res,
                evm.overlay_db_mut(),
            )
            .unwrap();
        direct_geth_traces.push(geth_trace);

        evm.overlay_db_mut().commit_pending(&res.pending_state);
        direct_parity_traces.push((idx, *tx_hash, tx_gas, parity_insp));
    }

    header.gas_used = cumulative_gas;
    header.logs_bloom = block_bloom;
    let block_hash = header.hash_slow();

    let mut parity_localized = Vec::new();
    for (idx, tx_hash, tx_gas, insp) in direct_parity_traces {
        let info = alloy_rpc_types_eth::TransactionInfo {
            hash: Some(tx_hash),
            index: Some(u64::try_from(idx).unwrap()),
            block_hash: Some(block_hash),
            block_number: Some(number),
            base_fee: Some(base_fee),
            block_timestamp: Some(timestamp),
        };
        parity_localized.extend(
            insp.into_parity_builder()
                .with_transaction_gas_used(tx_gas)
                .into_localized_transaction_traces(info),
        );
    }

    // Extract StateDiff and apply to caller's InMemoryDB.
    let overlay = &evm.overlay_db().cache;
    let mut accounts_diff = Vec::new();
    let mut storage_diff = Vec::new();
    let mut code_diff = Vec::new();

    for (&addr, maybe_info) in &overlay.accounts {
        match maybe_info {
            Some(info) => {
                accounts_diff.push(AccountDiff {
                    address: addr,
                    exists: true,
                    balance: info.balance,
                    nonce: info.nonce,
                    code_hash: info.code_hash,
                });
                if let Some(code) = &info.code {
                    if !code.is_empty() && !db.cache.contracts.contains_key(&info.code_hash) {
                        code_diff.push(CodeDiff {
                            hash: info.code_hash,
                            code: code.original_bytes(),
                        });
                    }
                }
            }
            None => {
                accounts_diff.push(AccountDiff {
                    address: addr,
                    exists: false,
                    balance: U256::ZERO,
                    nonce: 0,
                    code_hash: KECCAK256_EMPTY,
                });
            }
        }
    }
    for (&addr, acct_storage) in &overlay.storage {
        for (&slot, &val) in &acct_storage.slots {
            storage_diff.push(StorageDiff {
                address: addr,
                slot,
                value: val,
            });
        }
    }
    for (&hash, bytecode) in &overlay.contracts {
        if !bytecode.is_empty() && !db.cache.contracts.contains_key(&hash) {
            code_diff.push(CodeDiff {
                hash,
                code: bytecode.original_bytes(),
            });
        }
    }
    db.cache.merge(overlay.clone());

    let block = BlockRecord {
        header,
        hash: block_hash,
        transactions: raw_txs,
        senders,
        receipts,
        withdrawals: Vec::new(),
    };
    let diff = StateDiff {
        accounts: accounts_diff,
        storage: storage_diff,
        code: code_diff,
        cleared_storage: Vec::new(),
    };
    (block, diff, direct_geth_traces, parity_localized)
}

/// When the test chain changes its blob parameters, without a hard fork, to those of the second
/// such fork of Ethereum.
pub const BLOB_FORK: u64 = 1_700_000_007;

pub fn rules() -> StandardEvmRules {
    StandardEvmRules::new(CHAIN_ID, ForkSchedule::osaka())
        .with_blob_forks([(BLOB_FORK, BlobParams::bpo2())])
}

pub fn prepare(block: &BlockRecord, diff: &StateDiff) -> PreparedBlock {
    PreparedBlock::ethereum(block, diff, &rules()).unwrap()
}

/// A contract that block 3 of [`Chain`] deletes.
pub const DELETED: Address = Address::repeat_byte(0xd1);
/// A contract that block 3 of [`Chain`] deletes and creates again with other code and slots.
pub const RECREATED: Address = Address::repeat_byte(0xd2);
/// An account that only receives transfers.
pub const BOB: Address = Address::repeat_byte(0xb0);

/// Returns slot 1, slot 2, the word `context` pushes, and the hash of the parent block.
fn reporter(context: u8) -> Bytes {
    let mut code = bytes!("600154600052600254602052").to_vec();
    code.push(context);
    code.extend(bytes!("604052600143034060605260806000f3"));
    code.into()
}

/// Four executed blocks. Block 3 changes what every method answers about the latest block.
pub struct Chain {
    pub id: ChainIdentity,
    pub alice: Address,
    pub alloc: BTreeMap<Address, GenesisAccount>,
    pub blocks: Vec<BlockRecord>,
    pub prepared: Vec<PreparedBlock>,
}

impl Chain {
    pub fn new() -> Self {
        const NUMBER: u8 = 0x43;
        const TIMESTAMP: u8 = 0x42;
        const ETHER: u128 = 1_000_000_000_000_000_000;

        // The deleted and recreated contracts are not in the block transactions, so only the
        // Store knows them.
        let signer = PrivateKeySigner::from_bytes(&B256::repeat_byte(1)).unwrap();
        let alice = signer.address();
        let account = |nonce, balance: u128, code: Bytes, slots: &[(u64, u64)]| GenesisAccount {
            nonce,
            balance: U256::from(balance),
            code,
            storage: slots
                .iter()
                .map(|&(slot, value)| (U256::from(slot), U256::from(value)))
                .collect(),
        };
        let counter = counter_runtime_bytecode();
        let alloc = BTreeMap::from([
            (alice, account(0, 10 * ETHER, Bytes::new(), &[])),
            (CONTRACT_ADDR, account(1, 0, counter.clone(), &[])),
            (DELETED, account(1, 5, reporter(NUMBER), &[(1, 11)])),
            (
                RECREATED,
                account(1, 6, reporter(NUMBER), &[(1, 1), (2, 2)]),
            ),
        ]);
        let mut db = InMemoryDB::default();
        for (address, code) in [(alice, Bytes::new()), (CONTRACT_ADDR, counter)] {
            let account = &alloc[&address];
            let hash = keccak256(&code);
            let code = Bytecode::from_stored(code);
            let info = AccountInfo::new(account.balance, account.nonce, hash, Some(code.clone()));
            db.insert_account_info(&address, info);
            db.cache.contracts.insert(hash, code);
        }

        // Transactions of each block, as (counter increment or none for a transfer, tip).
        let txs: [&[(Option<u64>, u128)]; 4] = [
            &[],
            &[(Some(10), 1_000_000), (Some(25), 2_000_000)],
            &[(Some(7), 3_000_000), (None, 3_000_000)],
            &[
                (Some(8), 500_000_000),
                (None, 500_000_000),
                (Some(1), 500_000_000),
            ],
        ];
        let mut nonces = 0u64..;
        let mut blocks: Vec<(BlockRecord, StateDiff)> = Vec::new();
        for (number, txs) in (0u64..).zip(txs) {
            let sign = |&(delta, tip): &(Option<u64>, u128)| {
                let nonce = nonces.next().unwrap();
                let (to, value, input) = match delta {
                    Some(delta) => (CONTRACT_ADDR, U256::ZERO, add_calldata(delta)),
                    None => (BOB, U256::from(5), Bytes::new()),
                };
                sign_tx(
                    &signer,
                    nonce,
                    to,
                    value,
                    input,
                    200_000,
                    2_000_000_000,
                    tip,
                )
            };
            let txs: Vec<_> = txs.iter().map(sign).collect();
            let parent = blocks.last().map_or(B256::ZERO, |(block, _)| block.hash);
            let (mut block, mut diff, _, _) = execute_block_directly(
                &rules(),
                &mut db,
                number,
                parent,
                1_700_000_000 + 12 * number,
                Address::repeat_byte(0xf0 + number as u8),
                1_000_000_000 + number,
                &txs,
            );
            if number == 0 {
                // Genesis has no transactions, and its state is the allocation.
                diff = StateDiff::default();
            }
            if number > 0 {
                block.withdrawals = vec![Withdrawal {
                    index: number,
                    validator_index: 7,
                    address: BOB,
                    amount: number,
                }];
            }
            block.header.withdrawals_root = Some(calculate_withdrawals_root(&block.withdrawals));
            block.header.blob_gas_used = Some(131_072 * number);
            block.header.excess_blob_gas = Some(50_000_000 * number);
            block.hash = block.header.hash_slow();
            blocks.push((block, diff));
        }

        let code = reporter(TIMESTAMP);
        let hash = keccak256(&code);
        let account = |address, exists| AccountDiff {
            address,
            exists,
            balance: U256::from(9),
            nonce: 2,
            code_hash: hash,
        };
        let last = &mut blocks[3].1;
        last.accounts
            .extend([account(DELETED, false), account(RECREATED, true)]);
        last.cleared_storage.push(RECREATED);
        last.storage.push(StorageDiff {
            address: RECREATED,
            slot: U256::from(2),
            value: U256::from(22),
        });
        last.code.push(CodeDiff { hash, code });

        Self {
            id: ChainIdentity::from_alloc(CHAIN_ID, &alloc),
            alice,
            alloc,
            prepared: blocks.iter().map(|(b, diff)| prepare(b, diff)).collect(),
            blocks: blocks.into_iter().map(|(block, _)| block).collect(),
        }
    }

    /// Hash of transaction `index` in block `number`.
    pub fn tx(&self, number: usize, index: usize) -> B256 {
        keccak256(&self.blocks[number].transactions[index])
    }

    /// Stages the first `count` blocks under `space`.
    pub async fn stage(
        &self,
        space: &PrefixedStoreClient,
        count: usize,
        batch: &mut StoreWriteBatch,
    ) -> Writer {
        let writer = Writer::create(space.clone(), self.id, batch).await.unwrap();
        writer.stage_genesis(&self.alloc, batch).unwrap();
        for block in &self.prepared[..count] {
            writer.stage_block_atomic(block, batch).unwrap();
        }
        writer
    }

    /// Writes the first `count` blocks under `space`.
    pub async fn write(&self, space: &PrefixedStoreClient, count: usize) -> Writer {
        let mut batch = StoreWriteBatch::new();
        let writer = self.stage(space, count, &mut batch).await;
        batch.commit(space.client()).await.unwrap();
        writer
    }
}

pub fn space(client: &StoreClient, prefix: &str) -> PrefixedStoreClient {
    client.prefixed(StoreKeyPrefix::new(prefix.as_bytes().to_vec()).unwrap())
}

/// Builds a server with cold caches over `space`, which serves every namespace.
pub fn builder(
    space: PrefixedStoreClient,
    id: ChainIdentity,
) -> RpcBuilder<StandardEvmRules, ReadOnlyExtensions> {
    let config = RpcConfig {
        rate_limit_per_sec: 0,
        namespaces: NAMESPACES.iter().map(|s| (*s).to_owned()).collect(),
        ..RpcConfig::default()
    };
    let reader = Reader::from_store(space, id);
    RpcServer::builder(reader, rules(), ReadOnlyExtensions, config)
}

/// The same server without methods of its own.
pub fn server(space: PrefixedStoreClient, id: ChainIdentity) -> RpcServer<StandardEvmRules> {
    builder(space, id).build()
}

/// The reply to one call.
pub async fn call(server: &RpcServer<StandardEvmRules>, method: &str, params: Value) -> Value {
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let reply = server.handle(request.to_string().as_bytes()).await;
    serde_json::from_str(&reply.unwrap()).unwrap()
}

/// One Store request.
#[derive(Clone, Debug)]
pub struct StoreRequest {
    /// Families the request reads, in request order and without repeats. Every request also reads
    /// `META`, which is left out unless it is the only one. `TIP` is a search for the newest `HEAD`
    /// row. `TXS:1` and `RECEIPTS:1` take one row of a block, not all of them.
    pub reads: String,
    /// The write a replica must have seen to answer.
    pub min_sequence: Option<u64>,
}

/// Requests under one key prefix, and writes to make between them.
#[derive(Default)]
pub struct Log {
    pub requests: Vec<StoreRequest>,
    /// Sequence number of the newest batch committed between requests.
    pub committed: u64,
    /// Batches to commit right before the request with that number, counted from 1.
    writes: Vec<(usize, StoreWriteBatch)>,
}

impl Log {
    /// What each request read.
    pub fn reads(&self) -> Vec<&str> {
        self.requests.iter().map(|r| r.reads.as_str()).collect()
    }
}

/// A Store client that records every read request by key prefix, and can commit writes between two
/// requests of one prefix.
pub struct Recorder {
    client: StoreClient,
    transport: Transport,
}

#[derive(Clone)]
struct Transport {
    logs: Arc<Mutex<BTreeMap<String, Log>>>,
    /// Commits the writes made between requests.
    writer: StoreClient,
    inner: PreferZstdHttpClient,
}

impl Recorder {
    pub fn new(url: &str) -> Self {
        let transport = Transport {
            logs: Arc::default(),
            writer: StoreClient::new(url),
            inner: PreferZstdHttpClient::plaintext(),
        };
        let client = StoreClient::builder()
            .url(url)
            .client_transport(transport.clone())
            .retry_config(RetryConfig::disabled())
            .build()
            .unwrap();
        Self { client, transport }
    }

    /// The recorded client, for keys under `prefix`.
    pub fn space(&self, prefix: &str) -> PrefixedStoreClient {
        space(&self.client, prefix)
    }

    /// Commits `batches` in order, one before each request under `prefix`, the last one right
    /// before request `k`, counted from 1. Those that would come before the first request are
    /// written with it.
    pub fn write_before(&self, prefix: &str, k: usize, batches: Vec<StoreWriteBatch>) {
        let last = batches.len();
        let numbers = (1..).map(|part| (k + part).saturating_sub(last).max(1));
        let writes = numbers.zip(batches).collect();
        let mut logs = self.transport.logs.lock().unwrap();
        logs.entry(prefix.to_owned()).or_default().writes = writes;
    }

    /// Commits the batches under `prefix` whose request was never made.
    pub async fn flush(&self, prefix: &str) {
        let writes = {
            let mut logs = self.transport.logs.lock().unwrap();
            std::mem::take(&mut logs.entry(prefix.to_owned()).or_default().writes)
        };
        self.transport.commit(prefix, writes).await;
    }

    /// Returns what was recorded under `prefix`, and starts over.
    pub fn take(&self, prefix: &str) -> Log {
        let mut logs = self.transport.logs.lock().unwrap();
        logs.remove(prefix).unwrap_or_default()
    }
}

impl Transport {
    async fn commit(&self, prefix: &str, writes: Vec<(usize, StoreWriteBatch)>) {
        for (_, batch) in writes {
            let sequence = batch.commit(&self.writer).await.unwrap();
            let mut logs = self.logs.lock().unwrap();
            logs.entry(prefix.to_owned()).or_default().committed = sequence;
        }
    }

    /// Records a request. Returns its prefix, and the writes to make before sending it.
    fn record(&self, path: &str, body: &[u8]) -> (String, Vec<(usize, StoreWriteBatch)>) {
        let (prefix, request) = describe(path, body);
        let mut logs = self.logs.lock().unwrap();
        let log = logs.entry(prefix.clone()).or_default();
        log.requests.push(request);
        let number = log.requests.len();
        let (due, later) = std::mem::take(&mut log.writes)
            .into_iter()
            .partition(|(before, _)| *before <= number);
        log.writes = later;
        (prefix, due)
    }
}

/// Decodes a request into its key prefix and what it reads.
fn describe(path: &str, body: &[u8]) -> (String, StoreRequest) {
    // A streaming call sends flags and a length before the message. `Get` is not one.
    let message = &body[5..];
    let (bounds, min_sequence): (Vec<_>, _) = if path.ends_with("/RangeMany") {
        let request = RangeManyRequest::decode_from_slice(message).unwrap();
        let ranges = request.ranges.into_iter();
        let bounds = ranges.map(|range| (range.start, range.end, range.limit == Some(1)));
        (bounds.collect(), request.min_sequence_number)
    } else if path.ends_with("/Get") {
        let request = GetRequest::decode_from_slice(body).unwrap();
        let bounds = vec![(request.key.clone(), request.key, true)];
        (bounds, request.min_sequence_number)
    } else {
        assert!(path.ends_with("/GetMany"), "unexpected call to {path}");
        let request = GetManyRequest::decode_from_slice(message).unwrap();
        let keys = request.keys.into_iter();
        let bounds = keys.map(|key| (key.clone(), key, true)).collect();
        (bounds, request.min_sequence_number)
    };
    // Every read starts with the chain marker, whose key after the prefix is known.
    let marker = bounds[0].0.strip_suffix(b"\x00chain");
    let prefix = marker.expect("every read checks the chain").to_vec();
    let mut reads: Vec<&str> = Vec::new();
    for (start, end, one) in &bounds {
        let (start, end) = (&start[prefix.len()..], &end[prefix.len()..]);
        assert_eq!(start[0], end[0], "a range spans two families");
        let family = match start[0] {
            0x00 => "META",
            0x01 if start == end => "HEAD",
            0x01 => "TIP",
            0x02 => "HEADER",
            0x03 => "BLOCK_HASH",
            0x04 => "TX",
            0x05 if *one => "TXS:1",
            0x05 => "TXS",
            0x06 => "ITEM",
            0x07 => "EXEC",
            0x08 if *one => "RECEIPTS:1",
            0x08 => "RECEIPTS",
            0x0b => "ACCOUNT",
            0x0c => "STORAGE",
            0x0d => "ACCOUNT_CLEAR",
            0x0e => "CODE",
            0xf1 => "LOG",
            0xf2 => "LOG_ADDRESS",
            0xf3 => "LOG_TOPIC",
            other => panic!("unknown family {other:#x}"),
        };
        if !reads.contains(&family) {
            reads.push(family);
        }
    }
    if reads.len() > 1 {
        reads.remove(0);
    }
    let request = StoreRequest {
        reads: reads.join(" "),
        min_sequence,
    };
    (String::from_utf8(prefix).unwrap(), request)
}

impl ClientTransport for Transport {
    type ResponseBody = <PreferZstdHttpClient as ClientTransport>::ResponseBody;
    type Error = <PreferZstdHttpClient as ClientTransport>::Error;

    fn send(
        &self,
        request: Request<ClientBody>,
    ) -> BoxFuture<'static, Result<Response<Self::ResponseBody>, Self::Error>> {
        let transport = self.clone();
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            let body = body.collect().await?.to_bytes();
            let (prefix, writes) = transport.record(parts.uri.path(), &body);
            transport.commit(&prefix, writes).await;
            let body = Full::new(body).map_err(|never| match never {}).boxed();
            transport.inner.send(Request::from_parts(parts, body)).await
        })
    }
}
