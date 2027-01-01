//! Helpers shared by the integration tests: executed blocks, and a Store transport that records
//! requests, can write between them, and can play the subscription.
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
    proto::{
        common::Entry,
        query::{GetManyRequest, GetRequest, RangeManyRequest},
        stream::{SubscribeRequest, SubscribeResponse},
    },
    transport::{BoxFuture, ClientBody, ClientTransport, Request, Response},
    PreferZstdHttpClient, PrefixedStoreClient, RetryConfig, StoreClient, StoreKeyPrefix,
    StoreWriteBatch,
};
use futures::{SinkExt as _, StreamExt as _};
use http::{header::CONTENT_TYPE, HeaderValue};
use http_body::{Body, Frame};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt as _, Full, StreamBody};
use prometheus_client::{encoding::text, registry::Registry};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    net::{Ipv4Addr, SocketAddr},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt as _, BufReader, Lines},
    net::TcpStream,
    process::{Child, ChildStdout, Command},
    sync::{
        mpsc::{self, UnboundedReceiver, UnboundedSender},
        Semaphore,
    },
};
use tokio_tungstenite::{connect_async, tungstenite::Message, MaybeTlsStream, WebSocketStream};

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
        let typed = Recovered::new_unchecked(recovered.inner().clone().into(), recovered.signer());
        let res = evm
            .transact_with_inspector(&typed, &mut combo)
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
                &typed,
                &env,
                &res,
                evm.overlay_db_mut(),
            )
            .unwrap();
        direct_geth_traces.push(geth_trace);

        evm.overlay_db_mut().commit_pending(&res.pending_state);
        direct_parity_traces.push((idx, *tx_hash, parity_insp));
    }

    header.gas_used = cumulative_gas;
    header.logs_bloom = block_bloom;
    let block_hash = header.hash_slow();

    let mut parity_localized = Vec::new();
    for (idx, tx_hash, insp) in direct_parity_traces {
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

    let receipt_types = receipts.iter().map(|r| r.tx_type() as u8).collect();
    let block = BlockRecord {
        header,
        hash: block_hash,
        transactions: raw_txs,
        senders,
        receipts,
        receipt_types,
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
    /// What each block changed.
    diffs: Vec<StateDiff>,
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

        let prepared = blocks.iter().map(|(b, diff)| prepare(b, diff)).collect();
        let (blocks, diffs) = blocks.into_iter().unzip();
        Self {
            id: ChainIdentity::from_alloc(CHAIN_ID, &alloc),
            alice,
            alloc,
            blocks,
            prepared,
            diffs,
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
        self.stage_from(space, 0, count, batch).await
    }

    /// Stages blocks `first..count` under `space`, over the state before them: the allocation, or a
    /// snapshot if `first` is not 0.
    pub async fn stage_from(
        &self,
        space: &PrefixedStoreClient,
        first: usize,
        count: usize,
        batch: &mut StoreWriteBatch,
    ) -> Writer {
        let writer = Writer::create(space.clone(), self.id, batch).await.unwrap();
        let snapshot = first.checked_sub(1).map(|before| self.state_after(before));
        let state = snapshot.as_ref().unwrap_or(&self.alloc);
        writer.stage_genesis(state, batch).unwrap();
        for block in &self.prepared[first..count] {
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

    /// The whole state after block `number`.
    fn state_after(&self, number: usize) -> BTreeMap<Address, GenesisAccount> {
        let diffs = &self.diffs[..=number];
        let of_alloc = self.alloc.values().map(|account| account.code.clone());
        let of_blocks = diffs.iter().flat_map(|diff| &diff.code);
        let codes = of_alloc.chain(of_blocks.map(|code| code.code.clone()));
        let codes: BTreeMap<_, _> = codes.map(|code| (keccak256(&code), code)).collect();
        let mut state = self.alloc.clone();
        for diff in diffs {
            for address in &diff.cleared_storage {
                state.entry(*address).or_default().storage.clear();
            }
            for account in &diff.accounts {
                if !account.exists {
                    state.remove(&account.address);
                    continue;
                }
                let after = state.entry(account.address).or_default();
                (after.nonce, after.balance) = (account.nonce, account.balance);
                after.code = codes.get(&account.code_hash).cloned().unwrap_or_default();
            }
            for slot in &diff.storage {
                let account = state.get_mut(&slot.address).unwrap();
                account.storage.insert(slot.slot, slot.value);
            }
        }
        state
    }

    /// Writes blocks `first..count` under `space` at once, over the state before them. Returns the
    /// sequence of the write.
    pub async fn write_from(&self, space: &PrefixedStoreClient, first: usize, count: usize) -> u64 {
        let mut batch = StoreWriteBatch::new();
        self.stage_from(space, first, count, &mut batch).await;
        batch.commit(space.client()).await.unwrap()
    }
}

pub fn space(client: &StoreClient, prefix: &str) -> PrefixedStoreClient {
    client.prefixed(StoreKeyPrefix::new(prefix.as_bytes().to_vec()).unwrap())
}

/// Serves every namespace. Only the subscription moves the head, because the poll is too slow to
/// matter.
pub fn config() -> RpcConfig {
    RpcConfig {
        rate_limit_per_sec: 0,
        namespaces: NAMESPACES.iter().map(|s| (*s).to_owned()).collect(),
        max_filter_topics: 1_024,
        head_poll_interval: Duration::from_secs(3_600),
        ..RpcConfig::default()
    }
}

/// Builds a server with cold caches over `space`. It has no head task.
pub fn builder(
    space: PrefixedStoreClient,
    id: ChainIdentity,
    config: RpcConfig,
) -> RpcBuilder<StandardEvmRules, ReadOnlyExtensions> {
    let reader = Reader::from_store(space, id);
    RpcServer::builder(reader, rules(), ReadOnlyExtensions, config)
}

/// `wanted` and other values that are in no log, `count` in all. The more alternatives a filter has,
/// the fewer rows of each a log query reads at first.
pub fn among<T: From<[u8; N]>, const N: usize>(wanted: T, count: u16) -> Vec<T> {
    let others = (1..count).map(|other| {
        let mut bytes = [0x99; N];
        bytes[..2].copy_from_slice(&other.to_be_bytes());
        bytes.into()
    });
    others.chain([wanted]).collect()
}

/// A filter over all blocks of a [`Chain`] for each way to look logs up, and the requests it takes
/// after the head is known.
pub fn log_filters(chain: &Chain) -> Vec<(Value, Vec<&'static str>)> {
    let contract = CONTRACT_ADDR;
    // The contract, and so its topics, have rows in at least two blocks. That is one more than are
    // read at first of each alternative, if there are this many.
    let contracts = among(contract, 128);
    let events = among(EVENT_TOPIC, 32);
    let callers = among(chain.alice.into_word(), 800);
    vec![
        (json!({"fromBlock": "0x0"}), vec!["RECEIPTS"]),
        (
            json!({"fromBlock": "0x0", "address": contract}),
            vec!["LOG_ADDRESS"],
        ),
        (
            json!({"fromBlock": "0x0", "topics": [EVENT_TOPIC]}),
            vec!["LOG_TOPIC", "LOG_ADDRESS"],
        ),
        // All rows of the contract fit.
        (
            json!({"fromBlock": "0x0", "address": contract, "topics": [EVENT_TOPIC]}),
            vec!["LOG_ADDRESS LOG_TOPIC"],
        ),
        // Only the list of the event fits.
        (
            json!({"fromBlock": "0x0", "address": contracts, "topics": [EVENT_TOPIC]}),
            vec!["LOG_ADDRESS LOG_TOPIC", "LOG_ADDRESS"],
        ),
        // Nothing fits. The query goes on with the addresses, or without any, with one list.
        (
            json!({"fromBlock": "0x0", "address": contracts, "topics": [events]}),
            vec!["LOG_ADDRESS LOG_TOPIC", "LOG_ADDRESS"],
        ),
        (
            json!({"fromBlock": "0x0", "topics": [events, callers]}),
            vec!["LOG_TOPIC", "LOG_TOPIC", "LOG_ADDRESS"],
        ),
    ]
}

/// A server with cold caches over `space`, which serves every namespace. It has no head task.
pub fn server(space: PrefixedStoreClient, id: ChainIdentity) -> RpcServer<StandardEvmRules> {
    builder(space, id, config()).build()
}

/// A WebSocket client.
pub struct Ws(WebSocketStream<MaybeTlsStream<TcpStream>>);

impl Ws {
    /// Serves `server` on a free port, and connects to it.
    pub async fn connect<X: exoware_evm::RpcExtensions>(
        server: &RpcServer<StandardEvmRules, X>,
    ) -> Self {
        let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let (address, serving) = server.bind(any).await.unwrap();
        tokio::spawn(serving);
        Self(connect_async(format!("ws://{address}")).await.unwrap().0)
    }

    /// The next message.
    pub async fn next(&mut self) -> Value {
        let message = tokio::time::timeout(Duration::from_secs(60), self.0.next()).await;
        let message = message.expect("no message").unwrap().unwrap();
        serde_json::from_str(message.to_text().unwrap()).unwrap()
    }

    /// Makes a call. Returns the next message, which is the reply unless a notification came first.
    pub async fn call(&mut self, method: &str, params: Value) -> Value {
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let request = Message::text(request.to_string());
        self.0.send(request).await.unwrap();
        self.next().await
    }

    /// The numbers of the next `count` `newHeads` notifications.
    pub async fn heads(&mut self, count: usize) -> Vec<Value> {
        let mut numbers = Vec::new();
        for _ in 0..count {
            let message = self.next().await;
            numbers.push(message["params"]["result"]["number"].clone());
        }
        numbers
    }
}

/// Yields until `done` returns true. Fails after a minute, which only a broken test takes.
pub async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    let wait = async {
        while !done().await {
            tokio::task::yield_now().await;
        }
    };
    let result = tokio::time::timeout(Duration::from_secs(60), wait).await;
    result.unwrap_or_else(|_| panic!("timed out: {what}"));
}

/// The `evm-rpc` binary on a free port, for the chain `id` under `prefix`. It logs to the lines that
/// are returned, and ends when it is dropped.
pub fn binary(
    url: &str,
    prefix: &str,
    id: ChainIdentity,
    args: &[&str],
) -> (Child, Lines<BufReader<ChildStdout>>) {
    let mut binary = Command::new(env!("CARGO_BIN_EXE_evm-rpc"))
        .args(["--store-url", url, "--store-prefix", prefix, "--port", "0"])
        .args(["--chain-id", &id.chain_id.to_string()])
        .args(["--genesis-hash", &id.genesis.to_string()])
        .args(args)
        .env("RUST_LOG", "info")
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let lines = BufReader::new(binary.stdout.take().unwrap()).lines();
    (binary, lines)
}

/// The reply to one call.
pub async fn call(server: &RpcServer<StandardEvmRules>, method: &str, params: Value) -> Value {
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let reply = server.handle(request.to_string().as_bytes()).await;
    serde_json::from_str(&reply.unwrap()).unwrap()
}

/// Samples by name and labels.
pub type Samples = BTreeMap<String, f64>;

pub fn samples(exposition: &str) -> Samples {
    let lines = exposition.lines().filter(|line| !line.starts_with('#'));
    let samples = lines.map(|line| line.rsplit_once(' ').unwrap());
    samples
        .map(|(name, value)| (name.to_owned(), value.parse().unwrap()))
        .collect()
}

/// Watches the metrics of one server.
pub struct Scraper {
    registry: Registry,
    last: Samples,
}

impl Scraper {
    pub fn new(server: &RpcServer<StandardEvmRules>) -> Self {
        let mut registry = Registry::default();
        server.register_metrics(&mut registry);
        let mut scraper = Self {
            registry,
            last: Samples::new(),
        };
        scraper.last = scraper.scrape();
        scraper
    }

    pub fn scrape(&self) -> Samples {
        let mut text = String::new();
        text::encode(&mut text, &self.registry).unwrap();
        samples(&text)
    }

    /// Fails unless exactly `expected` was added since the last call, among the samples whose names
    /// start with one of `prefixes`. Leaves out buckets and times.
    #[track_caller]
    pub fn moved(&mut self, prefixes: &[&str], expected: &[(&str, f64)], what: &str) {
        let now = self.scrape();
        let watched = |name: &str| {
            prefixes.iter().any(|prefix| name.starts_with(prefix))
                && !name.contains("_bucket{")
                && !name.contains("_seconds_sum{")
        };
        let moved = now.iter().filter(|(name, _)| watched(name));
        let moved = moved.map(|(name, value)| {
            let before = self.last.get(name).copied().unwrap_or_default();
            (name.as_str(), value - before)
        });
        let moved: BTreeMap<_, _> = moved.filter(|(_, by)| *by != 0.0).collect();
        let expected: BTreeMap<_, _> = expected.iter().copied().collect();
        assert_eq!(moved, expected, "{what}");
        self.last = now;
    }
}

/// One Store request.
#[derive(Clone, Debug)]
pub struct StoreRequest {
    /// Families the request reads, in request order and without repeats. Every request also reads
    /// `META`, which is left out unless it is the only one. `TIP` is a search for the newest `HEAD`
    /// row. `TXS:1` and `RECEIPTS:1` take one row of a block, not all of them.
    pub reads: String,
    /// Blocks whose `HEAD` row the request reads by number.
    pub blocks: Vec<u64>,
    /// The write a replica must have seen to answer. For `SUBSCRIBE`, the first write to deliver.
    pub min_sequence: Option<u64>,
}

/// What the head task reads to add a block to memory.
pub const LOAD: &str = "HEAD HEADER TXS RECEIPTS ITEM EXEC";

/// Requests under one key prefix, and writes to make between them.
#[derive(Default)]
pub struct Log {
    pub requests: Vec<StoreRequest>,
    /// Sequence number of the newest batch committed between requests.
    pub committed: u64,
    /// Batches to commit right before the request with that number, counted from 1.
    writes: Vec<(usize, StoreWriteBatch)>,
    /// Called with the sequence of the last of those batches. The request is sent after it.
    written: Option<Box<dyn FnOnce(u64) -> BoxFuture<'static, ()> + Send>>,
}

/// Picks requests to change.
type Pick = Box<dyn FnMut(&StoreRequest) -> bool + Send>;

/// What the transport does to the requests under one key prefix. Outlives [`Recorder::take`].
#[derive(Default)]
struct Rules {
    /// Held while a request is recorded and the writes before it are made, so that requests sent at
    /// once do not write out of order.
    turn: Arc<tokio::sync::Mutex<()>>,
    /// Reads to refuse like a replica that has not caught up.
    refuse: Option<Pick>,
    /// Reads to leave without an answer.
    stall: Option<Pick>,
    /// Reads to leave without an answer until the semaphore is closed.
    hold: Option<(Pick, Arc<Semaphore>)>,
    /// Reads to answer without the chain marker.
    unmark: Option<Pick>,
    /// Where to hand subscriptions, instead of to the Store.
    streams: Option<UnboundedSender<Stream>>,
}

/// A subscription that the test plays. Silent until the test sends something.
pub struct Stream {
    /// The first write to deliver.
    pub since: Option<u64>,
    frames: UnboundedSender<Vec<u8>>,
}

impl Stream {
    fn send(&self, flags: u8, message: &[u8]) {
        let mut frame = vec![flags];
        frame.extend((message.len() as u32).to_be_bytes());
        frame.extend(message);
        // Fails if the task has closed the stream.
        let _ = self.frames.send(frame);
    }

    /// Delivers the `HEAD` rows of `blocks` under `prefix` as one write.
    pub fn heads(&self, prefix: &str, sequence_number: u64, blocks: &[&BlockRecord]) {
        let entries = blocks.iter().map(|block| Entry {
            key: [prefix.as_bytes(), &[1, 1], &block.number().to_be_bytes()]
                .concat()
                .into(),
            value: block.hash.to_vec().into(),
            ..Entry::default()
        });
        let response = SubscribeResponse {
            sequence_number,
            entries: entries.collect(),
            ..SubscribeResponse::default()
        };
        self.send(0, &response.encode_to_vec());
    }

    /// Waits until the task no longer reads the stream.
    pub async fn closed(&self) {
        self.frames.closed().await;
    }

    /// Ends the stream without an error.
    pub fn close(self) {
        self.send(2, b"{}");
    }

    /// Ends the stream because its cursor is no longer retained.
    pub fn evict(self) {
        self.send(
            2,
            br#"{"error":{"code":"out_of_range","message":"batch evicted"}}"#,
        );
    }
}

impl Log {
    /// The blocks loaded to memory, in order.
    pub fn loads(&self) -> Vec<u64> {
        let loads = self.requests.iter().filter(|r| r.reads == LOAD);
        loads.flat_map(|r| r.blocks.clone()).collect()
    }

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
    rules: Arc<Mutex<BTreeMap<String, Rules>>>,
    /// Commits the writes made between requests.
    writer: StoreClient,
    inner: PreferZstdHttpClient,
}

impl Recorder {
    pub fn new(url: &str) -> Self {
        let transport = Transport {
            logs: Arc::default(),
            rules: Arc::default(),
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

    /// Calls `then` after the last batch of [`Self::write_before`], with its sequence, before the
    /// request is sent.
    pub fn when_written(
        &self,
        prefix: &str,
        then: impl FnOnce(u64) -> BoxFuture<'static, ()> + Send + 'static,
    ) {
        let mut logs = self.transport.logs.lock().unwrap();
        logs.entry(prefix.to_owned()).or_default().written = Some(Box::new(then));
    }

    /// Refuses the reads under `prefix` that `pick` returns true for, like a replica that has not
    /// caught up.
    pub fn refuse(&self, prefix: &str, pick: impl FnMut(&StoreRequest) -> bool + Send + 'static) {
        let mut rules = self.transport.rules.lock().unwrap();
        rules.entry(prefix.to_owned()).or_default().refuse = Some(Box::new(pick));
    }

    /// Never answers the reads under `prefix` that `pick` returns true for.
    pub fn stall(&self, prefix: &str, pick: impl FnMut(&StoreRequest) -> bool + Send + 'static) {
        let mut rules = self.transport.rules.lock().unwrap();
        rules.entry(prefix.to_owned()).or_default().stall = Some(Box::new(pick));
    }

    /// Answers the reads under `prefix` that `pick` returns true for only once the returned semaphore
    /// is closed.
    pub fn hold(
        &self,
        prefix: &str,
        pick: impl FnMut(&StoreRequest) -> bool + Send + 'static,
    ) -> Arc<Semaphore> {
        let gate = Arc::new(Semaphore::new(0));
        let mut rules = self.transport.rules.lock().unwrap();
        rules.entry(prefix.to_owned()).or_default().hold = Some((Box::new(pick), gate.clone()));
        gate
    }

    /// Answers the reads under `prefix` that `pick` returns true for as if there were no chain
    /// marker.
    pub fn unmark(&self, prefix: &str, pick: impl FnMut(&StoreRequest) -> bool + Send + 'static) {
        let mut rules = self.transport.rules.lock().unwrap();
        rules.entry(prefix.to_owned()).or_default().unmark = Some(Box::new(pick));
    }

    /// Yields until `done` returns true for what was recorded under `prefix`.
    pub async fn until(&self, prefix: &str, what: &str, done: impl Fn(&Log) -> bool) {
        until(what, async || {
            let logs = self.transport.logs.lock().unwrap();
            logs.get(prefix).is_some_and(&done)
        })
        .await;
    }

    /// Hands every later subscription under `prefix` to the test, instead of to the Store.
    pub fn streams(&self, prefix: &str) -> UnboundedReceiver<Stream> {
        let (sender, receiver) = mpsc::unbounded_channel();
        let mut rules = self.transport.rules.lock().unwrap();
        rules.entry(prefix.to_owned()).or_default().streams = Some(sender);
        receiver
    }

    /// Starts a server under `prefix` whose head task holds block `head`, and which will not read
    /// anything more by itself. The test plays the subscription.
    ///
    /// All blocks are in memory, or none if `bytes` is 0.
    pub async fn follow(
        &self,
        prefix: &str,
        id: ChainIdentity,
        head: usize,
        bytes: usize,
    ) -> (
        RpcServer<StandardEvmRules>,
        UnboundedReceiver<Stream>,
        Stream,
    ) {
        let config = RpcConfig {
            recent_block_bytes: bytes,
            ..config()
        };
        self.follow_with(prefix, id, head, config).await
    }

    /// The same with another configuration.
    pub async fn follow_with(
        &self,
        prefix: &str,
        id: ChainIdentity,
        head: usize,
        config: RpcConfig,
    ) -> (
        RpcServer<StandardEvmRules>,
        UnboundedReceiver<Stream>,
        Stream,
    ) {
        let bytes = config.recent_block_bytes;
        let server = builder(self.space(prefix), id, config).build();
        self.follow_server(prefix, server, head, bytes).await
    }

    /// The same with `server`, which reads through [`Self::space`] and keeps up to `bytes` of blocks.
    pub async fn follow_server(
        &self,
        prefix: &str,
        server: RpcServer<StandardEvmRules>,
        head: usize,
        bytes: usize,
    ) -> (
        RpcServer<StandardEvmRules>,
        UnboundedReceiver<Stream>,
        Stream,
    ) {
        let mut streams = self.streams(prefix);
        server.start_head_task();
        // The task subscribes once it holds the head. Then it loads the blocks before it, or finds
        // that there is no room for the first of them.
        let stream = streams.recv().await.unwrap();
        let loads = if bytes == 0 {
            2.min(head + 1)
        } else {
            head + 1
        };
        self.until(prefix, "the first blocks are loaded", |log| {
            log.loads().len() == loads
        })
        .await;
        if bytes > 0 {
            until("the oldest block is in memory", async || {
                self.take(prefix);
                call(&server, "debug_getRawHeader", json!(["0x0"])).await;
                self.take(prefix).requests.is_empty()
            })
            .await;
        }
        self.take(prefix);
        (server, streams, stream)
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

    /// Records a request, and makes the writes before it.
    async fn admit(&self, path: &str, body: &[u8]) -> (String, StoreRequest) {
        let (prefix, request) = describe(path, body);
        let turn = {
            let mut rules = self.rules.lock().unwrap();
            rules.entry(prefix.clone()).or_default().turn.clone()
        };
        let turn = turn.lock().await;
        let writes = self.record(&prefix, request.clone());
        let any = !writes.is_empty();
        self.commit(&prefix, writes).await;
        drop(turn);

        let written = {
            let mut logs = self.logs.lock().unwrap();
            let log = logs.entry(prefix.clone()).or_default();
            let last = any && log.writes.is_empty();
            let written = log.written.take_if(|_| last);
            written.map(|written| written(log.committed))
        };
        if let Some(written) = written {
            written.await;
        }
        (prefix, request)
    }

    /// Whether `request` gets no answer by the rules of `prefix`.
    fn stalls(&self, prefix: &str, request: &StoreRequest) -> bool {
        let mut rules = self.rules.lock().unwrap();
        let stall = rules.get_mut(prefix).and_then(|rules| rules.stall.as_mut());
        stall.is_some_and(|pick| pick(request))
    }

    /// What an answer to `request` has to wait for by the rules of `prefix`.
    fn held(&self, prefix: &str, request: &StoreRequest) -> Option<Arc<Semaphore>> {
        let mut rules = self.rules.lock().unwrap();
        let (pick, gate) = rules.get_mut(prefix)?.hold.as_mut()?;
        pick(request).then(|| gate.clone())
    }

    /// Changes `body`, which holds `request`, by the rules of `prefix`.
    fn change(&self, prefix: &str, path: &str, request: &StoreRequest, body: &mut bytes::Bytes) {
        let mut rules = self.rules.lock().unwrap();
        let Some(rules) = rules.get_mut(prefix) else {
            return;
        };
        if rules.refuse.as_mut().is_some_and(|pick| pick(request)) {
            *body = beyond_every_write(path, body).into();
        }
        if rules.unmark.as_mut().is_some_and(|pick| pick(request)) {
            // Asks for another key of the same length, which no row has.
            let mut changed = body.to_vec();
            let marker = |body: &[u8]| body.windows(6).position(|key| key == b"\x00chain");
            while let Some(at) = marker(&changed) {
                changed[at] = 0xff;
            }
            *body = changed.into();
        }
    }

    /// Hands a subscription to the test, if it plays those under `prefix`.
    fn play<E>(
        &self,
        prefix: &str,
        since: Option<u64>,
    ) -> Option<Response<UnsyncBoxBody<bytes::Bytes, E>>>
    where
        E: 'static,
    {
        let rules = self.rules.lock().unwrap();
        let streams = rules.get(prefix)?.streams.as_ref()?;
        let (frames, sent) = mpsc::unbounded_channel::<Vec<u8>>();
        // Fails if the test needs no more streams. The new one then ends at once.
        let _ = streams.send(Stream { since, frames });
        let sent = futures::stream::unfold(sent, |mut sent| async {
            let frame = sent.recv().await?;
            Some((Ok::<_, Infallible>(Frame::data(frame.into())), sent))
        });
        let body = StreamBody::new(sent).map_err(|never| match never {});
        let mut response = Response::new(body.boxed_unsync());
        let content = HeaderValue::from_static("application/connect+proto");
        response.headers_mut().insert(CONTENT_TYPE, content);
        Some(response)
    }

    /// Records a request. Returns the writes to make before sending it.
    fn record(&self, prefix: &str, request: StoreRequest) -> Vec<(usize, StoreWriteBatch)> {
        let mut logs = self.logs.lock().unwrap();
        let log = logs.entry(prefix.to_owned()).or_default();
        log.requests.push(request);
        let number = log.requests.len();
        let (due, later) = std::mem::take(&mut log.writes)
            .into_iter()
            .partition(|(before, _)| *before <= number);
        log.writes = later;
        due
    }
}

/// Decodes a request into its key prefix and what it reads.
fn describe(path: &str, body: &[u8]) -> (String, StoreRequest) {
    // A streaming call sends flags and a length before the message. `Get` is not one.
    let message = &body[5..];
    if path.ends_with("/Subscribe") {
        let request = SubscribeRequest::decode_from_slice(message).unwrap();
        let [heads] = &request.selectors[..] else {
            panic!("a subscription selects more than heads");
        };
        let prefix = heads.prefix.strip_suffix(&[1, 1]).expect("heads").to_vec();
        let request = StoreRequest {
            reads: "SUBSCRIBE".to_owned(),
            blocks: Vec::new(),
            min_sequence: request.since_sequence_number,
        };
        return (String::from_utf8(prefix).unwrap(), request);
    }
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
    let mut blocks = Vec::new();
    for (start, end, one) in &bounds {
        let (start, end) = (&start[prefix.len()..], &end[prefix.len()..]);
        assert_eq!(start[0], end[0], "a range spans two families");
        let family = match start[0] {
            0x00 => "META",
            0x01 if start == end => {
                blocks.push(u64::from_be_bytes(start[2..].try_into().unwrap()));
                "HEAD"
            }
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
            0x09 => "LOG_ADDRESS",
            0x0a => "LOG_TOPIC",
            0x0b => "ACCOUNT",
            0x0c => "STORAGE",
            0x0d => "ACCOUNT_CLEAR",
            0x0e => "CODE",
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
        blocks,
        min_sequence,
    };
    (String::from_utf8(prefix).unwrap(), request)
}

/// Encodes the same read again, but for a write that no replica has.
fn beyond_every_write(path: &str, body: &[u8]) -> Vec<u8> {
    let message = if path.ends_with("/RangeMany") {
        let mut request = RangeManyRequest::decode_from_slice(&body[5..]).unwrap();
        request.min_sequence_number = Some(u64::MAX);
        request.encode_to_vec()
    } else {
        assert!(path.ends_with("/GetMany"), "cannot refuse {path}");
        let mut request = GetManyRequest::decode_from_slice(&body[5..]).unwrap();
        request.min_sequence_number = Some(u64::MAX);
        request.encode_to_vec()
    };
    let mut body = vec![0];
    body.extend((message.len() as u32).to_be_bytes());
    body.extend(message);
    body
}

type InnerBody = <PreferZstdHttpClient as ClientTransport>::ResponseBody;

impl ClientTransport for Transport {
    type ResponseBody = UnsyncBoxBody<bytes::Bytes, <InnerBody as Body>::Error>;
    type Error = <PreferZstdHttpClient as ClientTransport>::Error;

    fn send(
        &self,
        request: Request<ClientBody>,
    ) -> BoxFuture<'static, Result<Response<Self::ResponseBody>, Self::Error>> {
        let transport = self.clone();
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            let path = parts.uri.path().to_owned();
            let mut body = body.collect().await?.to_bytes();
            let (prefix, request) = transport.admit(&path, &body).await;
            if path.ends_with("/Subscribe") {
                if let Some(response) = transport.play(&prefix, request.min_sequence) {
                    return Ok(response);
                }
            }
            if transport.stalls(&prefix, &request) {
                return std::future::pending().await;
            }
            if let Some(gate) = transport.held(&prefix, &request) {
                // Fails once the gate is closed.
                let _ = gate.acquire().await;
            }
            transport.change(&prefix, &path, &request, &mut body);
            let body = Full::new(body).map_err(|never| match never {}).boxed();
            let response = transport
                .inner
                .send(Request::from_parts(parts, body))
                .await?;
            Ok(response.map(|body| body.boxed_unsync()))
        })
    }
}
