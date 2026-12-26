//! End-to-end integration tests for `exoware-evm` against the in-process Exoware simulator.

use alloy_consensus::{
    constants::EMPTY_WITHDRAWALS,
    proofs::calculate_withdrawals_root,
    transaction::{Recovered, SignerRecoverable as _},
    Eip658Value, Header, Receipt, ReceiptEnvelope, SignableTransaction as _, TxEip1559,
    TxEnvelope as SignedEnvelope,
};
use alloy_eips::eip2718::Encodable2718 as _;
use alloy_primitives::{
    address, bytes, hex, keccak256, Address, Bloom, Bytes, Log as PrimitiveLog, TxKind, B256,
    KECCAK256_EMPTY, U256,
};
use alloy_rpc_types_eth::{EIP1186AccountProofResponse, Filter};
use alloy_serde::JsonStorageKey;
use alloy_signer::SignerSync as _;
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{Revert, SolError as _};
use evm2::{
    bytecode::Bytecode,
    env::BlockEnv,
    ethereum::{default_settle_gas, eip1559, eip2930, eip7702, legacy, TxEnvelope},
    evm::{
        handler::{GasSettlement, TxHandlerHooks},
        AccountInfo, CacheDB, DynDatabase, InMemoryDB,
    },
    registry::{handler, HandlerResult, TxRegistry},
    BaseEvmTypes, Evm, EvmFeatures, ExecutionConfig, Precompiles, SpecId, TxResult, Version,
};
use evm2_inspectors::tracing::{
    DebugInspector, TracingInspector, TracingInspectorConfig, TransactionContext,
};
use exoware_evm::{
    AccountDiff, BlockRecord, ChainIdentity, CodeDiff, ExecutionError, ExecutionRules, Executor,
    ExtensionError, ForkSchedule, GenesisAccount, PoolContent, PreparedBlock, ReadError, Reader,
    RpcConfig, RpcExtensions, RpcServer, StandardEvmRules, StateDiff, StorageDiff, StoreConfig,
    WriteError, Writer, NAMESPACES,
};
use exoware_sdk::{Key, RetryConfig, StoreClient, StoreKeyPrefix, StoreWriteBatch};
use futures::{future::BoxFuture, SinkExt as _, StreamExt as _};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    sync::Arc,
    time::Duration,
};
use tokio::sync::Mutex;
use tokio_tungstenite::{connect_async, tungstenite::Message as WsMessage};

const CHAIN_ID: u64 = 42_161;
const CONTRACT_ADDR: Address = address!("0x1000000000000000000000000000000000000001");
const EVENT_TOPIC: B256 = B256::new([0xee; 32]);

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
fn counter_runtime_bytecode() -> Bytes {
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

fn add_calldata(delta: u64) -> Bytes {
    let mut data = vec![0x01];
    data.extend_from_slice(&U256::from(delta).to_be_bytes::<32>());
    Bytes::from(data)
}

#[allow(clippy::too_many_arguments)]
fn sign_tx(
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
fn execute_block_directly<R: ExecutionRules>(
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

fn synthetic_block(number: u64, parent_hash: B256, logs: Vec<PrimitiveLog>) -> BlockRecord {
    let mut bloom = Bloom::default();
    for log in &logs {
        bloom.accrue_log(log);
    }
    let header = Header {
        number,
        parent_hash,
        timestamp: 1_700_000_000 + number,
        gas_limit: 30_000_000,
        gas_used: 21_000,
        base_fee_per_gas: Some(1_000_000_000),
        logs_bloom: bloom,
        ..Header::default()
    };
    let receipt = Receipt {
        status: Eip658Value::Eip658(true),
        cumulative_gas_used: 21_000,
        logs,
    }
    .with_bloom();
    let tx = TxEip1559 {
        chain_id: CHAIN_ID,
        nonce: number,
        gas_limit: 21_000,
        max_fee_per_gas: 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000,
        to: TxKind::Call(Address::repeat_byte(0xa2)),
        ..TxEip1559::default()
    };
    let sig = alloy_primitives::Signature::test_signature();
    let raw = Bytes::from(SignedEnvelope::from(tx.into_signed(sig)).encoded_2718());
    BlockRecord::new(
        header,
        vec![raw],
        vec![Address::repeat_byte(0xa1)],
        vec![ReceiptEnvelope::Eip1559(receipt)],
    )
}

fn prepare(block: &BlockRecord, diff: &StateDiff) -> PreparedBlock {
    PreparedBlock::ethereum(block, diff).unwrap()
}

async fn rpc_post(client: &reqwest::Client, url: &str, body: Value) -> Value {
    let text = client
        .post(url)
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    serde_json::from_str(&text).unwrap()
}

/// 1. Stage EVM blocks alongside custom application rows in the Exoware simulator,
///    interrupt a split write before publication, verify readers only see the previous complete
///    block, restart and retry, and verify publication with zero duplicate logs.
#[tokio::test(flavor = "multi_thread")]
async fn split_write_interruption_restart_retry_and_app_row_composition() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let evm_space = client.prefixed(StoreKeyPrefix::new(b"evm/".to_vec()).unwrap());
    let app_space = client.prefixed(StoreKeyPrefix::new(b"app/".to_vec()).unwrap());

    let alice = Address::repeat_byte(0x11);
    let ephemeral = Address::repeat_byte(0x22);
    let emitter = Address::repeat_byte(0xee);
    let topic0 = B256::repeat_byte(0xaa);
    let topic1 = B256::repeat_byte(0xbb);

    let mut alloc = BTreeMap::new();
    alloc.insert(
        alice,
        GenesisAccount {
            nonce: 0,
            balance: U256::from(10_000u64),
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        ephemeral,
        GenesisAccount {
            nonce: 1,
            balance: U256::from(500u64),
            code: bytes!("6000"),
            storage: BTreeMap::from([(U256::from(7), U256::from(99))]),
        },
    );

    let chain = ChainIdentity::from_alloc(CHAIN_ID, &alloc);
    let mut initial = StoreWriteBatch::new();
    let writer = Writer::create(evm_space.clone(), chain, &mut initial)
        .await
        .unwrap();
    let reader = Reader::connect(
        &StoreConfig {
            url: url.clone(),
            write_url: None,
            prefix: Some("evm/".into()),
        },
        chain,
    )
    .unwrap();

    // Commit genesis + block 0 + block 1 alongside an application metadata row in one atomic batch.
    let b0 = BlockRecord::new(Header::default(), vec![], vec![], vec![]);
    let log1 = PrimitiveLog::new_unchecked(emitter, vec![topic0, topic1], bytes!("deadbeef"));
    let b1_diff = StateDiff {
        accounts: vec![AccountDiff {
            address: alice,
            exists: true,
            balance: U256::from(9_000u64),
            nonce: 1,
            code_hash: KECCAK256_EMPTY,
        }],
        storage: vec![StorageDiff {
            address: ephemeral,
            slot: U256::from(7),
            value: U256::from(123),
        }],
        code: vec![],
        cleared_storage: vec![],
    };
    let b1 = synthetic_block(1, b0.hash, vec![log1]);

    writer.stage_genesis(&alloc, &mut initial).unwrap();
    writer
        .stage_block_atomic(&prepare(&b0, &StateDiff::default()), &mut initial)
        .unwrap();
    writer
        .stage_block_atomic(&prepare(&b1, &b1_diff), &mut initial)
        .unwrap();
    initial
        .push(
            &app_space,
            &Key::from_static(b"meta/height"),
            b"1".as_slice(),
        )
        .unwrap();
    let seq = initial.commit(&client).await.unwrap();
    reader.advance_min_sequence(seq);

    assert_eq!(reader.cursor().await.unwrap(), Some(1));
    assert_eq!(
        reader.balance_at(alice, 0).await.unwrap(),
        U256::from(10_000)
    );
    assert_eq!(
        reader.balance_at(alice, 1).await.unwrap(),
        U256::from(9_000)
    );
    assert_eq!(
        reader
            .storage_at(ephemeral, U256::from(7), 0)
            .await
            .unwrap(),
        U256::from(99)
    );
    assert_eq!(
        reader
            .storage_at(ephemeral, U256::from(7), 1)
            .await
            .unwrap(),
        U256::from(123)
    );

    // Block 2: emits 2 logs, clears slot 7 to zero, deletes `ephemeral`, updates `alice`.
    let log2a = PrimitiveLog::new_unchecked(emitter, vec![topic0, topic1], bytes!("01"));
    let log2b = PrimitiveLog::new_unchecked(emitter, vec![topic0], bytes!("02"));
    let b2_diff = StateDiff {
        accounts: vec![
            AccountDiff {
                address: alice,
                exists: true,
                balance: U256::from(8_000u64),
                nonce: 2,
                code_hash: KECCAK256_EMPTY,
            },
            AccountDiff {
                address: ephemeral,
                exists: false,
                balance: U256::ZERO,
                nonce: 0,
                code_hash: B256::ZERO,
            },
        ],
        storage: vec![StorageDiff {
            address: ephemeral,
            slot: U256::from(7),
            value: U256::ZERO,
        }],
        code: vec![],
        cleared_storage: vec![],
    };
    let b2 = synthetic_block(2, b1.hash, vec![log2a, log2b]);
    let tx2_hash = keccak256(&b2.transactions[0]);

    // Split write step 1: stage block 2 data + co-staged app row and commit WITHOUT publication.
    let mut data_batch = StoreWriteBatch::new();
    writer
        .stage_block(&prepare(&b2, &b2_diff), &mut data_batch)
        .unwrap();
    data_batch
        .push(
            &app_space,
            &Key::from_static(b"block/2"),
            b"app-row-2".as_slice(),
        )
        .unwrap();
    let seq = data_batch.commit(&client).await.unwrap();
    reader.advance_min_sequence(seq);

    // --- Interruption before publication ---
    // Readers MUST still see only block 1 everywhere (including hash, tx, log, and state reads).
    assert_eq!(reader.cursor().await.unwrap(), Some(1));
    assert_eq!(reader.block_by_number(2).await.unwrap(), None);
    assert_eq!(reader.block_number_by_hash(b2.hash).await.unwrap(), None);
    assert_eq!(reader.block_by_hash(b2.hash).await.unwrap(), None);
    assert_eq!(reader.transaction_location(tx2_hash).await.unwrap(), None);
    assert_eq!(reader.transaction_by_hash(tx2_hash).await.unwrap(), None);
    assert!(matches!(
        reader.get_logs(&Filter::new(), 0, 2).await,
        Err(ReadError::NotAvailable {
            block: 2,
            published: Some(1)
        })
    ));
    assert_eq!(
        reader.get_logs(&Filter::new(), 0, 1).await.unwrap().len(),
        1
    );
    assert!(matches!(
        reader.at(2).await,
        Err(ReadError::NotAvailable {
            block: 2,
            published: Some(1)
        })
    ));
    assert_eq!(
        reader.balance_at(alice, 1).await.unwrap(),
        U256::from(9_000)
    );
    assert!(reader.account_at(ephemeral, 1).await.unwrap().is_some());

    // --- Restart and retry (brand-new Reader & Writer instances with cold caches) ---
    drop(reader);
    drop(writer);
    let reader = Reader::connect(
        &StoreConfig {
            url: url.clone(),
            write_url: None,
            prefix: Some("evm/".into()),
        },
        chain,
    )
    .unwrap();
    reader.advance_min_sequence(seq);
    assert_eq!(reader.cursor().await.unwrap(), Some(1));
    assert_eq!(reader.block_by_number(2).await.unwrap(), None);

    let restarted_writer = Writer::open(evm_space, chain).await.unwrap();
    let mut retry_data = StoreWriteBatch::new();
    restarted_writer
        .stage_block(&prepare(&b2, &b2_diff), &mut retry_data)
        .unwrap();
    let seq = retry_data.commit(&client).await.unwrap();
    reader.advance_min_sequence(seq);

    // Still unpublished until the head marker lands.
    assert_eq!(reader.cursor().await.unwrap(), Some(1));

    // Commit publication marker + app height update together.
    let mut pub_batch = StoreWriteBatch::new();
    restarted_writer
        .stage_head(b2.number(), b2.hash, &mut pub_batch)
        .unwrap();
    pub_batch
        .push(
            &app_space,
            &Key::from_static(b"meta/height"),
            b"2".as_slice(),
        )
        .unwrap();
    let seq = pub_batch.commit(&client).await.unwrap();
    reader.advance_min_sequence(seq);

    // Now block 2 is visible everywhere with zero duplicate logs.
    assert_eq!(reader.cursor().await.unwrap(), Some(2));
    assert_eq!(reader.block_by_number(2).await.unwrap(), Some(b2.clone()));
    assert_eq!(
        reader.block_by_hash(b2.hash).await.unwrap(),
        Some(b2.clone())
    );
    assert_eq!(
        reader
            .transaction_location(tx2_hash)
            .await
            .unwrap()
            .unwrap()
            .height,
        2
    );

    let all_logs = reader.get_logs(&Filter::new(), 0, 2).await.unwrap();
    assert_eq!(all_logs.len(), 3, "retry must produce zero duplicate logs");
    let by_addr = reader
        .get_logs(&Filter::new().address(emitter), 0, 2)
        .await
        .unwrap();
    assert_eq!(by_addr.len(), 3);
    let by_topic1 = reader
        .get_logs(
            &Filter::new()
                .address(emitter)
                .event_signature(topic0)
                .topic1(topic1),
            0,
            2,
        )
        .await
        .unwrap();
    assert_eq!(by_topic1.len(), 2);

    // Tombstones work at block 2 while block 1 retains prior state.
    assert_eq!(reader.account_at(ephemeral, 2).await.unwrap(), None);
    assert_eq!(
        reader
            .storage_at(ephemeral, U256::from(7), 2)
            .await
            .unwrap(),
        U256::ZERO
    );
    assert!(reader.account_at(ephemeral, 1).await.unwrap().is_some());
    assert_eq!(
        reader
            .storage_at(ephemeral, U256::from(7), 1)
            .await
            .unwrap(),
        U256::from(123)
    );

    // Verify co-staged application rows are intact.
    let app_session = app_space.create_session();
    let app_val = app_session
        .get(&Key::from_static(b"block/2"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(app_val.as_ref(), b"app-row-2");
}

/// 2. Resolving `latest` once keeps every subsequent state read pinned to that block even when
///    newer blocks are published halfway through the call.
#[tokio::test(flavor = "multi_thread")]
async fn latest_snapshot_stays_consistent_when_next_block_publishes_mid_call() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let space = client.prefixed(StoreKeyPrefix::identity());
    let addr = Address::repeat_byte(0x44);

    let mut alloc = BTreeMap::new();
    alloc.insert(
        addr,
        GenesisAccount {
            nonce: 0,
            balance: U256::from(100),
            code: Bytes::new(),
            storage: BTreeMap::from([(U256::from(0), U256::from(10))]),
        },
    );
    let chain = ChainIdentity::from_alloc(CHAIN_ID, &alloc);
    let mut batch = StoreWriteBatch::new();
    let writer = Writer::create(space.clone(), chain, &mut batch)
        .await
        .unwrap();
    let reader = Reader::from_store(space, chain);

    let b0 = BlockRecord::new(Header::default(), vec![], vec![], vec![]);
    let b1_diff = StateDiff {
        accounts: vec![AccountDiff {
            address: addr,
            exists: true,
            balance: U256::from(111),
            nonce: 1,
            code_hash: KECCAK256_EMPTY,
        }],
        storage: vec![StorageDiff {
            address: addr,
            slot: U256::from(0),
            value: U256::from(111),
        }],
        code: vec![],
        cleared_storage: vec![],
    };
    let b1 = synthetic_block(1, b0.hash, vec![]);
    writer.stage_genesis(&alloc, &mut batch).unwrap();
    writer
        .stage_block_atomic(&prepare(&b0, &StateDiff::default()), &mut batch)
        .unwrap();
    writer
        .stage_block_atomic(&prepare(&b1, &b1_diff), &mut batch)
        .unwrap();
    reader.advance_min_sequence(batch.commit(&client).await.unwrap());

    // Resolve `latest` ONCE -> pinned at block 1.
    let (resolved_block, pinned_db) = reader.at_latest().await.unwrap().unwrap();
    assert_eq!(resolved_block.number(), 1);
    assert_eq!(
        pinned_db.storage(addr, U256::ZERO).await.unwrap(),
        U256::from(111)
    );

    // Block 2 becomes visible while the call is still running!
    let b2_diff = StateDiff {
        accounts: vec![AccountDiff {
            address: addr,
            exists: true,
            balance: U256::from(222),
            nonce: 2,
            code_hash: KECCAK256_EMPTY,
        }],
        storage: vec![StorageDiff {
            address: addr,
            slot: U256::from(0),
            value: U256::from(222),
        }],
        code: vec![],
        cleared_storage: vec![],
    };
    let b2 = synthetic_block(2, b1.hash, vec![]);
    let mut batch2 = StoreWriteBatch::new();
    writer
        .stage_block_atomic(&prepare(&b2, &b2_diff), &mut batch2)
        .unwrap();
    reader.advance_min_sequence(batch2.commit(&client).await.unwrap());

    // The pinned handle STILL sees block 1's state, not block 2's.
    assert_eq!(
        pinned_db.account(addr).await.unwrap().unwrap().balance,
        U256::from(111)
    );
    assert_eq!(
        pinned_db.storage(addr, U256::ZERO).await.unwrap(),
        U256::from(111)
    );

    // A new `at_latest()` sees block 2.
    let (new_block, new_db) = reader.at_latest().await.unwrap().unwrap();
    assert_eq!(new_block.number(), 2);
    assert_eq!(
        new_db.storage(addr, U256::ZERO).await.unwrap(),
        U256::from(222)
    );
}

/// 3. Full HTTP + WebSocket JSON-RPC + tracing parity test: executes real signed transactions
///    through `evm2`, indexes them into the Exoware simulator, starts the standalone `RpcServer`,
///    and compares call results, gas estimates, access lists, Geth tracers, Parity traces, batches,
///    filters, and WS `newHeads`/`logs` subscriptions against direct `evm2` execution.
#[tokio::test(flavor = "multi_thread")]
async fn full_rpc_server_and_tracing_parity_with_evm2() {
    let (_sim, sim_url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&sim_url);
    let space = client.prefixed(StoreKeyPrefix::new(b"chain/".to_vec()).unwrap());

    let signer = PrivateKeySigner::random();
    let alice = signer.address();
    let beneficiary = Address::repeat_byte(0xfe);
    let runtime = counter_runtime_bytecode();
    let code_hash = keccak256(&runtime);

    let mut alloc = BTreeMap::new();
    alloc.insert(
        alice,
        GenesisAccount {
            nonce: 0,
            balance: U256::from(10_000_000_000_000_000_000u128),
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        CONTRACT_ADDR,
        GenesisAccount {
            nonce: 1,
            balance: U256::ZERO,
            code: runtime.clone(),
            storage: BTreeMap::new(),
        },
    );

    let chain = ChainIdentity::from_alloc(CHAIN_ID, &alloc);
    let rules = StandardEvmRules::new(CHAIN_ID, ForkSchedule::osaka());
    let mut batch = StoreWriteBatch::new();
    let writer = Writer::create(space, chain, &mut batch).await.unwrap();
    let reader = Reader::connect(
        &StoreConfig {
            url: sim_url.clone(),
            write_url: None,
            prefix: Some("chain/".into()),
        },
        chain,
    )
    .unwrap();

    // Seed InMemoryDB with the exact same genesis allocation for direct execution.
    let mut mem_db = InMemoryDB::default();
    mem_db.insert_account_info(
        &alice,
        AccountInfo::new(
            U256::from(10_000_000_000_000_000_000u128),
            0,
            KECCAK256_EMPTY,
            None,
        ),
    );
    mem_db.insert_account_info(
        &CONTRACT_ADDR,
        AccountInfo::new(
            U256::ZERO,
            1,
            code_hash,
            Some(Bytecode::from_stored(runtime.clone())),
        ),
    );
    mem_db
        .cache
        .contracts
        .insert(code_hash, Bytecode::from_stored(runtime));

    let b0 = BlockRecord::new(
        Header {
            number: 0,
            timestamp: 1_700_000_000,
            gas_limit: 30_000_000,
            base_fee_per_gas: Some(1_000_000_000),
            ..Header::default()
        },
        vec![],
        vec![],
        vec![],
    );

    // Block 1: 3 signed transactions modifying slot 0: +10, +25, +7 => final 42.
    let txs_b1 = vec![
        sign_tx(
            &signer,
            0,
            CONTRACT_ADDR,
            U256::ZERO,
            add_calldata(10),
            200_000,
            2_000_000_000,
            1_000_000,
        ),
        sign_tx(
            &signer,
            1,
            CONTRACT_ADDR,
            U256::ZERO,
            add_calldata(25),
            200_000,
            2_000_000_000,
            2_000_000,
        ),
        sign_tx(
            &signer,
            2,
            CONTRACT_ADDR,
            U256::ZERO,
            add_calldata(7),
            200_000,
            2_000_000_000,
            3_000_000,
        ),
    ];
    let (b1, b1_diff, direct_geth_b1, direct_parity_b1) = execute_block_directly(
        &rules,
        &mut mem_db,
        1,
        b0.hash,
        1_700_000_012,
        beneficiary,
        1_000_000_000,
        &txs_b1,
    );

    writer.stage_genesis(&alloc, &mut batch).unwrap();
    writer
        .stage_block_atomic(&prepare(&b0, &StateDiff::default()), &mut batch)
        .unwrap();
    writer
        .stage_block_atomic(&prepare(&b1, &b1_diff), &mut batch)
        .unwrap();
    reader.advance_min_sequence(batch.commit(&client).await.unwrap());

    let config = RpcConfig {
        rate_limit_per_sec: 0,
        head_poll_interval: Duration::from_millis(50),
        namespaces: NAMESPACES.iter().map(|s| (*s).to_owned()).collect(),
        ..RpcConfig::default()
    };
    let server = RpcServer::new(reader.clone(), rules.clone(), config);
    let (addr, serve_fut) = server
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let _srv = tokio::spawn(serve_fut);
    let http_url = format!("http://{addr}");
    let ws_url = format!("ws://{addr}");
    let http = reqwest::Client::new();

    // Basic chain/net/web3 reads + HTTP batch.
    let batch_res = rpc_post(
        &http,
        &http_url,
        json!([
            {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []},
            {"jsonrpc": "2.0", "id": 2, "method": "eth_blockNumber", "params": []},
            {"jsonrpc": "2.0", "id": 3, "method": "net_version", "params": []},
            {"jsonrpc": "2.0", "id": 4, "method": "eth_syncing", "params": []},
            {"jsonrpc": "2.0", "id": 5, "method": "eth_sendRawTransaction", "params": ["0x00"]},
            {"jsonrpc": "2.0", "id": 6, "method": "eth_getProof", "params": [format!("{alice:#x}"), [], "latest"]},
            {"jsonrpc": "2.0", "id": 7, "method": "txpool_status", "params": []},
        ]),
    )
    .await;
    let items = batch_res.as_array().unwrap();
    assert_eq!(items[0]["result"], format!("{CHAIN_ID:#x}"));
    assert_eq!(items[1]["result"], "0x1");
    assert_eq!(items[2]["result"], CHAIN_ID.to_string());
    assert_eq!(items[3]["result"], false);
    // Unsupported methods in read-only mode return -32601.
    assert_eq!(items[4]["error"]["code"], -32601);
    assert_eq!(items[5]["error"]["code"], -32601);
    assert_eq!(items[6]["error"]["code"], -32601);

    // State reads at block 0 vs block 1.
    let slot0_b0 = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc": "2.0", "id": 1, "method": "eth_getStorageAt", "params": [format!("{CONTRACT_ADDR:#x}"), "0x0", "0x0"]}),
    )
    .await;
    let slot0_b1 = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc": "2.0", "id": 2, "method": "eth_getStorageAt", "params": [format!("{CONTRACT_ADDR:#x}"), "0x0", "latest"]}),
    )
    .await;
    assert_eq!(slot0_b0["result"], format!("{:#x}", B256::ZERO));
    assert_eq!(
        slot0_b1["result"],
        format!("{:#x}", B256::from(U256::from(42)))
    );

    // eth_call (GET selector 0x02) at block 0 and block 1.
    let call_b1 = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": [{"to": format!("{CONTRACT_ADDR:#x}"), "data": "0x02"}, "latest"]}),
    )
    .await;
    assert_eq!(
        call_b1["result"],
        format!("0x{}", hex::encode(U256::from(42).to_be_bytes::<32>()))
    );

    // eth_call revert returns code 3 with decoded reason and raw revert bytes.
    let rev = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": [{"to": format!("{CONTRACT_ADDR:#x}"), "data": "0x03"}, "latest"]}),
    )
    .await;
    assert_eq!(rev["error"]["code"], 3);
    assert_eq!(rev["error"]["message"], "execution reverted: boom");
    assert!(rev["error"]["data"]
        .as_str()
        .unwrap()
        .starts_with("0x08c379a0"));

    // eth_call with StateOverride (override slot 0 to 999).
    let overridden = rpc_post(
        &http,
        &http_url,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_call",
            "params": [
                {"to": format!("{CONTRACT_ADDR:#x}"), "data": "0x02"},
                "latest",
                { format!("{CONTRACT_ADDR:#x}"): { "stateDiff": { format!("{:#x}", B256::ZERO): format!("{:#x}", B256::from(U256::from(999))) } } }
            ]
        }),
    )
    .await;
    assert_eq!(
        overridden["result"],
        format!("0x{}", hex::encode(U256::from(999).to_be_bytes::<32>()))
    );

    // eth_estimateGas and eth_createAccessList.
    let est = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc": "2.0", "id": 1, "method": "eth_estimateGas", "params": [{"from": format!("{alice:#x}"), "to": format!("{CONTRACT_ADDR:#x}"), "data": format!("{:#x}", add_calldata(5))}, "latest"]}),
    )
    .await;
    let est_gas =
        u64::from_str_radix(est["result"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    assert!(
        (21_000..200_000).contains(&est_gas),
        "unexpected gas estimate {est_gas}"
    );

    let acl = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc": "2.0", "id": 1, "method": "eth_createAccessList", "params": [{"from": format!("{alice:#x}"), "to": format!("{CONTRACT_ADDR:#x}"), "data": format!("{:#x}", add_calldata(5))}, "latest"]}),
    )
    .await;
    assert!(acl["result"]["error"].is_null());
    let acl_entries = acl["result"]["accessList"].as_array().unwrap();
    assert!(acl_entries.iter().any(|e| e["address"]
        .as_str()
        .unwrap()
        .eq_ignore_ascii_case(&format!("{CONTRACT_ADDR:#x}"))));

    // Trace the 3rd transaction (index 2) in block 1 with callTracer & compare against direct evm2 execution!
    let tx2_hash = txs_b1[2].1;
    let traced_tx2 = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc": "2.0", "id": 1, "method": "debug_traceTransaction", "params": [format!("{tx2_hash:#x}"), {"tracer": "callTracer"}]}),
    )
    .await;
    let expected_tx2 = serde_json::to_value(&direct_geth_b1[2]).unwrap();
    assert_eq!(
        traced_tx2["result"], expected_tx2,
        "replayed callTracer output for tx #2 must exactly match direct evm2 execution"
    );
    // Output of tx #2 must be 42 (proving tx #0 (+10) and tx #1 (+25) were replayed before tx #2 (+7)).
    assert_eq!(
        traced_tx2["result"]["output"],
        format!("0x{}", hex::encode(U256::from(42).to_be_bytes::<32>()))
    );

    // debug_traceBlockByNumber and debug_traceBlockByHash match all 3 direct traces.
    let traced_block = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc": "2.0", "id": 1, "method": "debug_traceBlockByNumber", "params": ["0x1", {"tracer": "callTracer"}]}),
    )
    .await;
    let traced_entries = traced_block["result"].as_array().unwrap();
    assert_eq!(traced_entries.len(), 3);
    for i in 0..3 {
        assert_eq!(
            traced_entries[i]["result"],
            serde_json::to_value(&direct_geth_b1[i]).unwrap()
        );
    }

    // Parity trace_block matches direct evm2 parity traces verbatim!
    let parity_block = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc": "2.0", "id": 1, "method": "trace_block", "params": ["0x1"]}),
    )
    .await;
    assert_eq!(
        parity_block["result"],
        serde_json::to_value(&direct_parity_b1).unwrap(),
        "trace_block must exactly match direct evm2 Parity traces"
    );

    // Parity trace_filter with pagination (`after: 1, count: 1`).
    let filtered = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc": "2.0", "id": 1, "method": "trace_filter", "params": [{"fromBlock": "0x1", "toBlock": "0x1", "toAddress": [format!("{CONTRACT_ADDR:#x}")], "after": 1, "count": 1}]}),
    )
    .await;
    assert_eq!(filtered["result"].as_array().unwrap().len(), 1);
    assert_eq!(
        filtered["result"][0]["transactionHash"],
        format!("{:#x}", txs_b1[1].1)
    );

    // eth_getLogs & eth_feeHistory.
    let logs_res = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc": "2.0", "id": 1, "method": "eth_getLogs", "params": [{"fromBlock": "0x0", "toBlock": "latest", "address": format!("{CONTRACT_ADDR:#x}"), "topics": [format!("{EVENT_TOPIC:#x}")]}]}),
    )
    .await;
    assert_eq!(logs_res["result"].as_array().unwrap().len(), 3);

    let fee_hist = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc": "2.0", "id": 1, "method": "eth_feeHistory", "params": ["0x2", "latest", [25.0, 75.0]]}),
    )
    .await;
    assert_eq!(
        fee_hist["result"]["baseFeePerGas"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // Installed block & log filters.
    let log_filter_id = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc": "2.0", "id": 1, "method": "eth_newFilter", "params": [{"fromBlock": "0x1", "address": format!("{CONTRACT_ADDR:#x}")}]}),
    )
    .await["result"]
        .as_str()
        .unwrap()
        .to_owned();
    let initial_changes = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc": "2.0", "id": 1, "method": "eth_getFilterChanges", "params": [&log_filter_id]}),
    )
    .await;
    assert_eq!(initial_changes["result"].as_array().unwrap().len(), 3);

    // WebSocket subscriptions (`newHeads` + `logs`): subscribe, publish block 2 to the Store,
    // and assert both notifications arrive over the WebSocket!
    let (mut ws, _) = connect_async(&ws_url).await.unwrap();
    ws.send(WsMessage::Text(
        json!({"jsonrpc": "2.0", "id": 10, "method": "eth_subscribe", "params": ["newHeads"]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let head_sub_reply: Value =
        serde_json::from_str(&ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    let head_sub_id = head_sub_reply["result"].as_str().unwrap().to_owned();

    ws.send(WsMessage::Text(
        json!({"jsonrpc": "2.0", "id": 11, "method": "eth_subscribe", "params": ["logs", {"address": format!("{CONTRACT_ADDR:#x}")}]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let log_sub_reply: Value =
        serde_json::from_str(&ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    let log_sub_id = log_sub_reply["result"].as_str().unwrap().to_owned();

    // Execute and publish Block 2 (+8 => 50) directly to the Store (no push API called!).
    let txs_b2 = vec![sign_tx(
        &signer,
        3,
        CONTRACT_ADDR,
        U256::ZERO,
        add_calldata(8),
        200_000,
        2_000_000_000,
        1_000_000,
    )];
    let (b2, b2_diff, _, _) = execute_block_directly(
        &rules,
        &mut mem_db,
        2,
        b1.hash,
        1_700_000_024,
        beneficiary,
        1_000_000_000,
        &txs_b2,
    );
    let mut batch2 = StoreWriteBatch::new();
    writer
        .stage_block_atomic(&prepare(&b2, &b2_diff), &mut batch2)
        .unwrap();
    reader.advance_min_sequence(batch2.commit(&client).await.unwrap());

    let mut saw_head = false;
    let mut saw_log = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !(saw_head && saw_log) {
        let msg = tokio::time::timeout_at(deadline, ws.next())
            .await
            .expect("timed out waiting for WS subscription notification")
            .unwrap()
            .unwrap();
        let val: Value = serde_json::from_str(&msg.into_text().unwrap()).unwrap();
        if val["method"] == "eth_subscription" {
            let sub = val["params"]["subscription"].as_str().unwrap();
            if sub == head_sub_id {
                assert_eq!(val["params"]["result"]["number"], "0x2");
                saw_head = true;
            } else if sub == log_sub_id {
                assert_eq!(val["params"]["result"]["blockNumber"], "0x2");
                saw_log = true;
            }
        }
    }

    // Filter also sees the new log from block 2 on next poll.
    let next_changes = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc": "2.0", "id": 1, "method": "eth_getFilterChanges", "params": [&log_filter_id]}),
    )
    .await;
    assert_eq!(next_changes["result"].as_array().unwrap().len(), 1);
    let uninstalled = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc": "2.0", "id": 1, "method": "eth_uninstallFilter", "params": [&log_filter_id]}),
    )
    .await;
    assert_eq!(uninstalled["result"], true);
}

/// 4. Pluggable extensions: transaction submission, pending nonce, txpool, and `eth_getProof`.
struct MockExtensions {
    submitted: Arc<Mutex<Vec<Bytes>>>,
}

impl RpcExtensions for MockExtensions {
    fn supports_submit(&self) -> bool {
        true
    }

    fn submit_raw_transaction(&self, raw: Bytes) -> BoxFuture<'_, Result<B256, ExtensionError>> {
        let submitted = Arc::clone(&self.submitted);
        Box::pin(async move {
            let hash = keccak256(&raw);
            submitted.lock().await.push(raw);
            Ok(hash)
        })
    }

    fn pending_nonce(&self, _address: Address) -> Option<u64> {
        Some(7)
    }

    fn pool_status(&self) -> Option<(u64, u64)> {
        Some((3, 1))
    }

    fn pool_content(&self) -> Option<PoolContent> {
        Some(PoolContent::default())
    }

    fn supports_proof(&self) -> bool {
        true
    }

    fn get_proof(
        &self,
        address: Address,
        _keys: Vec<JsonStorageKey>,
        _block: u64,
    ) -> BoxFuture<'_, Result<EIP1186AccountProofResponse, ExtensionError>> {
        Box::pin(async move {
            Ok(EIP1186AccountProofResponse {
                address,
                balance: U256::from(1234),
                code_hash: KECCAK256_EMPTY,
                nonce: 2,
                storage_hash: B256::ZERO,
                account_proof: vec![],
                storage_proof: vec![],
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pluggable_extensions_route_submit_pending_txpool_and_proof() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let space = client.prefixed(StoreKeyPrefix::identity());
    let chain = ChainIdentity::new(CHAIN_ID, B256::repeat_byte(1));
    let mut batch = StoreWriteBatch::new();
    let writer = Writer::create(space.clone(), chain, &mut batch)
        .await
        .unwrap();
    let reader = Reader::from_store(space, chain);
    let b0 = BlockRecord::new(Header::default(), vec![], vec![], vec![]);
    writer.stage_genesis(&BTreeMap::new(), &mut batch).unwrap();
    writer
        .stage_block_atomic(&prepare(&b0, &StateDiff::default()), &mut batch)
        .unwrap();
    reader.advance_min_sequence(batch.commit(&client).await.unwrap());

    let submitted = Arc::new(Mutex::new(Vec::new()));
    let ext = MockExtensions {
        submitted: Arc::clone(&submitted),
    };
    let cfg = RpcConfig {
        rate_limit_per_sec: 0,
        namespaces: NAMESPACES.iter().map(|s| (*s).to_owned()).collect(),
        ..RpcConfig::default()
    };
    let server = RpcServer::with_extensions(
        reader,
        StandardEvmRules::new(CHAIN_ID, ForkSchedule::osaka()),
        ext,
        cfg,
    );

    let raw = Bytes::from_static(&[0x02, 0xc0]);
    let send_res: Value = serde_json::from_str(
        &server
            .handle(
                json!({"jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction", "params": [format!("{raw:#x}")]})
                    .to_string()
                    .as_bytes(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(send_res["result"], format!("{:#x}", keccak256(&raw)));
    assert_eq!(submitted.lock().await.as_slice(), &[raw]);

    let pending_nonce: Value = serde_json::from_str(
        &server
            .handle(
                json!({"jsonrpc": "2.0", "id": 2, "method": "eth_getTransactionCount", "params": [format!("{:#x}", Address::ZERO), "pending"]})
                    .to_string()
                    .as_bytes(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(pending_nonce["result"], "0x7");

    let proof: Value = serde_json::from_str(
        &server
            .handle(
                json!({"jsonrpc": "2.0", "id": 3, "method": "eth_getProof", "params": [format!("{:#x}", Address::repeat_byte(5)), [], "latest"]})
                    .to_string()
                    .as_bytes(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(proof["result"]["balance"], "0x4d2");

    let status: Value = serde_json::from_str(
        &server
            .handle(
                json!({"jsonrpc": "2.0", "id": 4, "method": "txpool_status", "params": []})
                    .to_string()
                    .as_bytes(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(status["result"]["pending"], "0x3");
    assert_eq!(status["result"]["queued"], "0x1");
}

/// 5. Custom execution rules: redirects base fees to a dedicated fee collector instead of burning,
///    and verifies `debug_traceTransaction` (`prestateTracer`) reproduces the exact custom fee
///    settlement during replay!
const FEE_COLLECTOR: Address = address!("0x000000000000000000000000000000000000f33c");

struct FeeCollectorHooks;

impl TxHandlerHooks<BaseEvmTypes> for FeeCollectorHooks {
    fn settle_transaction(
        host: &mut Evm<'_, BaseEvmTypes>,
        _envelope: &TxEnvelope,
        gas: GasSettlement<BaseEvmTypes>,
    ) -> HandlerResult<TxResult<BaseEvmTypes>> {
        let base_fee = host.block().basefee;
        let charge_fee = host.feature(EvmFeatures::FEE_CHARGE);
        let result = default_settle_gas(host, gas)?;
        // Credit the normally-burned base fee to FEE_COLLECTOR.
        if charge_fee {
            let collected = base_fee.saturating_mul(U256::from(result.tx_gas_used()));
            if !collected.is_zero() {
                host.state_mut()
                    .account(&FEE_COLLECTOR)?
                    .add_balance(collected);
            }
        }
        Ok(result)
    }
}

#[derive(Clone)]
struct FeeCollectorRules {
    inner: StandardEvmRules,
}

impl FeeCollectorRules {
    fn custom_registry() -> TxRegistry<BaseEvmTypes, TxResult<BaseEvmTypes>> {
        TxRegistry::new()
            .with_handler(
                0,
                TxEnvelope::as_legacy,
                handler(
                    legacy::prepare_with_hooks::<BaseEvmTypes, FeeCollectorHooks>,
                    legacy::execute_prepared::<BaseEvmTypes, FeeCollectorHooks>,
                ),
            )
            .with_handler(
                1,
                TxEnvelope::as_eip2930,
                handler(
                    eip2930::prepare_with_hooks::<BaseEvmTypes, FeeCollectorHooks>,
                    eip2930::execute_prepared::<BaseEvmTypes, FeeCollectorHooks>,
                ),
            )
            .with_handler(
                2,
                TxEnvelope::as_eip1559,
                handler(
                    eip1559::prepare_with_hooks::<BaseEvmTypes, FeeCollectorHooks>,
                    eip1559::execute_prepared::<BaseEvmTypes, FeeCollectorHooks>,
                ),
            )
            .with_handler(
                4,
                TxEnvelope::as_eip7702,
                handler(
                    eip7702::prepare_with_hooks::<BaseEvmTypes, FeeCollectorHooks>,
                    eip7702::execute_prepared::<BaseEvmTypes, FeeCollectorHooks>,
                ),
            )
    }

    fn config(&self, spec: SpecId, call_mode: bool) -> ExecutionConfig<BaseEvmTypes> {
        let mut version = Version::new(spec);
        version.chain_id = self.inner.chain_id();
        if call_mode {
            for &f in exoware_evm::execution::CALL_DISABLED_FEATURES {
                version.features.set(f, false);
            }
        }
        ExecutionConfig::for_spec_and_version(spec, version)
    }
}

impl ExecutionRules for FeeCollectorRules {
    type Types = BaseEvmTypes;

    fn chain_id(&self) -> u64 {
        self.inner.chain_id()
    }

    fn spec_at(&self, number: u64, timestamp: u64) -> Result<SpecId, ExecutionError> {
        self.inner.spec_at(number, timestamp)
    }

    fn block_env(&self, header: &Header) -> BlockEnv<BaseEvmTypes> {
        self.inner.block_env(header)
    }

    fn next_base_fee(&self, parent: &Header) -> u64 {
        self.inner.next_base_fee(parent)
    }

    fn build_evm<'a>(
        &self,
        spec: SpecId,
        block: BlockEnv<BaseEvmTypes>,
        database: impl DynDatabase + 'a,
        call_mode: bool,
    ) -> Evm<'a, BaseEvmTypes> {
        Evm::new_with_execution_config(
            self.config(spec, call_mode),
            spec,
            block,
            Self::custom_registry(),
            database,
            Precompiles::base(spec),
        )
    }

    fn configure_evm(
        &self,
        evm: &mut Evm<'static, BaseEvmTypes>,
        spec: SpecId,
        block: BlockEnv<BaseEvmTypes>,
        call_mode: bool,
    ) {
        evm.set_block_and_execution_config(
            block,
            self.config(spec, call_mode),
            spec,
            Self::custom_registry(),
            Precompiles::base(spec),
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn custom_execution_rules_reproduce_fee_hooks_during_replay() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let space = client.prefixed(StoreKeyPrefix::identity());

    let signer = PrivateKeySigner::random();
    let alice = signer.address();
    let bob = Address::repeat_byte(0x99);
    let beneficiary = Address::repeat_byte(0xfe);

    let mut alloc = BTreeMap::new();
    alloc.insert(
        alice,
        GenesisAccount {
            nonce: 0,
            balance: U256::from(10_000_000_000_000_000_000u128),
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
    let chain = ChainIdentity::from_alloc(CHAIN_ID, &alloc);
    let rules = FeeCollectorRules {
        inner: StandardEvmRules::new(CHAIN_ID, ForkSchedule::osaka()),
    };
    let mut batch = StoreWriteBatch::new();
    let writer = Writer::create(space.clone(), chain, &mut batch)
        .await
        .unwrap();
    let reader = Reader::from_store(space, chain);

    let mut mem_db = InMemoryDB::default();
    mem_db.insert_account_info(
        &alice,
        AccountInfo::new(
            U256::from(10_000_000_000_000_000_000u128),
            0,
            KECCAK256_EMPTY,
            None,
        ),
    );

    let b0 = BlockRecord::new(
        Header {
            number: 0,
            timestamp: 1_700_000_000,
            gas_limit: 30_000_000,
            base_fee_per_gas: Some(1_000_000_000),
            ..Header::default()
        },
        vec![],
        vec![],
        vec![],
    );
    let tx = sign_tx(
        &signer,
        0,
        bob,
        U256::from(1_000u64),
        Bytes::new(),
        21_000,
        2_000_000_000,
        1_000_000,
    );
    let tx_hash = tx.1;
    let (b1, b1_diff, _, _) = execute_block_directly(
        &rules,
        &mut mem_db,
        1,
        b0.hash,
        1_700_000_012,
        beneficiary,
        1_000_000_000,
        &[tx],
    );

    writer.stage_genesis(&alloc, &mut batch).unwrap();
    writer
        .stage_block_atomic(&prepare(&b0, &StateDiff::default()), &mut batch)
        .unwrap();
    writer
        .stage_block_atomic(&prepare(&b1, &b1_diff), &mut batch)
        .unwrap();
    reader.advance_min_sequence(batch.commit(&client).await.unwrap());

    let cfg = RpcConfig {
        rate_limit_per_sec: 0,
        namespaces: NAMESPACES.iter().map(|s| (*s).to_owned()).collect(),
        ..RpcConfig::default()
    };
    let server = RpcServer::new(reader, rules, cfg);

    let trace: Value = serde_json::from_str(
        &server
            .handle(
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "debug_traceTransaction",
                    "params": [format!("{tx_hash:#x}"), {"tracer": "prestateTracer", "tracerConfig": {"diffMode": true}}]
                })
                .to_string()
                .as_bytes(),
            )
            .await
            .unwrap(),
    )
    .unwrap();

    // Expected base fee credit to FEE_COLLECTOR: 21_000 * 1_000_000_000 = 21_000_000_000_000.
    let expected_balance = format!("{:#x}", 21_000u128 * 1_000_000_000u128);
    let post: HashMap<String, Value> =
        serde_json::from_value(trace["result"]["post"].clone()).unwrap();
    let collector_entry = post
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(&format!("{FEE_COLLECTOR:#x}")))
        .expect("FEE_COLLECTOR must appear in replayed prestateTracer post-diff");
    assert_eq!(collector_entry.1["balance"], expected_balance);
}

/// 6. Chain identity mismatch and prefix isolation on a shared Store.
#[tokio::test(flavor = "multi_thread")]
async fn chain_mismatch_and_prefix_isolation() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let space_a = client.prefixed(StoreKeyPrefix::new(b"chain-a/".to_vec()).unwrap());
    let space_b = client.prefixed(StoreKeyPrefix::new(b"chain-b/".to_vec()).unwrap());

    let chain_a = ChainIdentity::new(1, B256::repeat_byte(0xaa));
    let chain_b = ChainIdentity::new(2, B256::repeat_byte(0xbb));
    let mut batch = StoreWriteBatch::new();
    let writer_a = Writer::create(space_a.clone(), chain_a, &mut batch)
        .await
        .unwrap();
    let writer_b = Writer::create(space_b.clone(), chain_b, &mut batch)
        .await
        .unwrap();

    let b0 = BlockRecord::new(Header::default(), vec![], vec![], vec![]);
    writer_a
        .stage_genesis(&BTreeMap::new(), &mut batch)
        .unwrap();
    writer_a
        .stage_block_atomic(&prepare(&b0, &StateDiff::default()), &mut batch)
        .unwrap();
    writer_b
        .stage_genesis(&BTreeMap::new(), &mut batch)
        .unwrap();
    writer_b
        .stage_block_atomic(&prepare(&b0, &StateDiff::default()), &mut batch)
        .unwrap();
    let seq = batch.commit(&client).await.unwrap();

    let reader_a = Reader::from_store(space_a.clone(), chain_a);
    let reader_b = Reader::from_store(space_b, chain_b);
    let wrong_reader = Reader::from_store(space_a.clone(), chain_b);
    reader_a.advance_min_sequence(seq);
    reader_b.advance_min_sequence(seq);
    wrong_reader.advance_min_sequence(seq);

    assert_eq!(reader_a.cursor().await.unwrap(), Some(0));
    assert_eq!(reader_b.cursor().await.unwrap(), Some(0));
    assert!(matches!(
        wrong_reader.cursor().await,
        Err(ReadError::ChainMismatch {
            chain: 2,
            found_chain: 1,
            ..
        })
    ));

    // A writer for another chain cannot be built, whether it resumes or starts.
    let mut batch = StoreWriteBatch::new();
    for result in [
        Writer::open(space_a.clone(), chain_b).await,
        Writer::create(space_a.clone(), chain_b, &mut batch).await,
    ] {
        assert!(matches!(
            result,
            Err(WriteError::Read(ReadError::ChainMismatch {
                chain: 2,
                found_chain: 1,
                ..
            }))
        ));
    }

    // Starting a chain that was already started resumes it.
    assert!(Writer::create(space_a.clone(), chain_a, &mut batch)
        .await
        .is_ok());
    assert!(batch.is_empty());
    assert!(Writer::open(space_a, chain_a).await.is_ok());

    // Nothing to resume.
    let empty = client.prefixed(StoreKeyPrefix::new(b"chain-c/".to_vec()).unwrap());
    assert!(matches!(
        Writer::open(empty, chain_a).await,
        Err(WriteError::Uninitialized)
    ));

    // The longest row key does not fit under this prefix, so no writer exists that could stage
    // part of a block.
    let long = client.prefixed(StoreKeyPrefix::new(vec![b'x'; 194]).unwrap());
    assert!(matches!(
        Writer::create(long, chain_a, &mut batch).await,
        Err(WriteError::Store(_))
    ));
    assert!(batch.is_empty());

    // A marker that cannot be read is a read failure. Nothing listens on the closed port.
    let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dead = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let dead = StoreClient::with_retry_config(&dead, RetryConfig::disabled())
        .prefixed(StoreKeyPrefix::identity());
    for result in [
        Writer::open(dead.clone(), chain_a).await,
        Writer::create(dead, chain_a, &mut batch).await,
    ] {
        assert!(
            matches!(result, Err(WriteError::Read(ReadError::Store(_)))),
            "{result:?}"
        );
    }
    assert!(batch.is_empty());
}

/// Rows of another format version are refused before anything else in them is interpreted.
#[tokio::test(flavor = "multi_thread")]
async fn other_format_versions_fail_closed() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let space = client.prefixed(StoreKeyPrefix::identity());
    let chain = ChainIdentity::new(1, B256::repeat_byte(0xaa));

    // Start a valid chain, then replace its marker with one of version 1.
    let mut batch = StoreWriteBatch::new();
    let writer = Writer::create(space.clone(), chain, &mut batch)
        .await
        .unwrap();
    let b0 = BlockRecord::new(Header::default(), vec![], vec![], vec![]);
    writer
        .stage_block_atomic(&prepare(&b0, &StateDiff::default()), &mut batch)
        .unwrap();
    batch.commit(&client).await.unwrap();
    let mut marker = StoreWriteBatch::new();
    marker
        .push(
            &space,
            &Key::from_static(b"\x00chain"),
            b"\x01future".as_slice(),
        )
        .unwrap();
    let seq = marker.commit(&client).await.unwrap();

    let reader = Reader::from_store(space.clone(), chain);
    reader.advance_min_sequence(seq);
    let address = Address::repeat_byte(1);
    for result in [
        reader.check_chain().await.map(|_| ()),
        reader.chain_marker().await.map(|_| ()),
        reader.cursor().await.map(|_| ()),
        reader.block_hash(0).await.map(|_| ()),
        reader.block_by_number(0).await.map(|_| ()),
        reader.block_by_hash(b0.hash).await.map(|_| ()),
        reader.transaction_location(b0.hash).await.map(|_| ()),
        reader.balance_at(address, 0).await.map(|_| ()),
        reader.storage_at(address, U256::ZERO, 0).await.map(|_| ()),
        reader.get_logs(&Filter::new(), 0, 0).await.map(|_| ()),
    ] {
        assert!(
            matches!(
                result,
                Err(ReadError::VersionMismatch {
                    found: 1,
                    supported: 0
                })
            ),
            "{result:?}"
        );
    }

    let mut batch = StoreWriteBatch::new();
    for result in [
        Writer::open(space.clone(), chain).await,
        Writer::create(space, chain, &mut batch).await,
    ] {
        assert!(matches!(
            result,
            Err(WriteError::Read(ReadError::VersionMismatch {
                found: 1,
                supported: 0
            }))
        ));
    }
    assert!(batch.is_empty());
}

/// Slots of an account stay hidden after it is deleted, recreated in a later block, and cleared
/// and recreated within one block, on both slot read paths.
#[tokio::test(flavor = "multi_thread")]
async fn slot_reads_across_deletion_and_recreation() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let space = client.prefixed(StoreKeyPrefix::identity());
    let address = Address::repeat_byte(0x33);
    let account = |exists| AccountDiff {
        address,
        exists,
        balance: U256::ZERO,
        nonce: 1,
        code_hash: B256::ZERO,
    };
    let slot = |slot: u64, value: u64| StorageDiff {
        address,
        slot: U256::from(slot),
        value: U256::from(value),
    };

    let alloc = BTreeMap::from([(
        address,
        GenesisAccount {
            storage: BTreeMap::from([(U256::from(1), U256::from(11))]),
            ..GenesisAccount::default()
        },
    )]);
    // Each block's changes, and slots 1 to 3 after it.
    let blocks = [
        (StateDiff::default(), [11, 0, 0]),
        // Deleted, without a row for the slot.
        (
            StateDiff {
                accounts: vec![account(false)],
                ..StateDiff::default()
            },
            [0, 0, 0],
        ),
        (StateDiff::default(), [0, 0, 0]),
        // Recreated in a later block.
        (
            StateDiff {
                accounts: vec![account(true)],
                storage: vec![slot(2, 22)],
                ..StateDiff::default()
            },
            [0, 22, 0],
        ),
        // Cleared and recreated in one block.
        (
            StateDiff {
                accounts: vec![account(true)],
                storage: vec![slot(3, 33)],
                cleared_storage: vec![address],
                ..StateDiff::default()
            },
            [0, 0, 33],
        ),
        // Written without a change to the account itself.
        (
            StateDiff {
                storage: vec![slot(1, 15)],
                ..StateDiff::default()
            },
            [15, 0, 33],
        ),
        // Cleared, recreated, written, and deleted again in one block.
        (
            StateDiff {
                accounts: vec![account(false)],
                storage: vec![slot(2, 99)],
                cleared_storage: vec![address],
                ..StateDiff::default()
            },
            [0, 0, 0],
        ),
    ];

    let chain = ChainIdentity::from_alloc(CHAIN_ID, &alloc);
    let mut batch = StoreWriteBatch::new();
    let writer = Writer::create(space.clone(), chain, &mut batch)
        .await
        .unwrap();
    writer.stage_genesis(&alloc, &mut batch).unwrap();
    let mut parent_hash = B256::ZERO;
    for (number, (diff, _)) in (0u64..).zip(&blocks) {
        let header = Header {
            number,
            parent_hash,
            ..Header::default()
        };
        let block = BlockRecord::new(header, vec![], vec![], vec![]);
        parent_hash = block.hash;
        writer
            .stage_block_atomic(&prepare(&block, diff), &mut batch)
            .unwrap();
    }
    let reader = Reader::from_store(space, chain);
    reader.advance_min_sequence(batch.commit(&client).await.unwrap());

    let slots = [1, 2, 3].map(U256::from);
    for (number, (_, expected)) in (0u64..).zip(blocks) {
        let state = reader.at(number).await.unwrap();
        let expected = expected.map(U256::from);
        assert_eq!(
            state.storage_many(address, &slots).await.unwrap(),
            expected,
            "block {number}"
        );
        for (slot, expected) in slots.into_iter().zip(expected) {
            assert_eq!(
                state.storage(address, slot).await.unwrap(),
                expected,
                "block {number} slot {slot}"
            );
        }
    }
}

/// 7. RPC validation, zero blooms, call balance semantics, and replay divergence detection:
///    - Default `RpcConfig` disables `debug` and `trace` (`-32601`).
///    - Missing/invalid `"jsonrpc": "2.0"` returns `-32600`.
///    - Unsupported `eth_getProof` returns `-32601` even with invalid params.
///    - `eth_call` with `value` > sender balance fails (no `BALANCE_TOP_UP` fabrication).
///    - Zero blooms do not hide logs on `eth_getLogs {blockHash}`.
///    - Replay verifies gas and status against stored receipts and fails on divergence.
///    - `PreparedBlock` rejects mismatched `CodeDiff.hash` and invalid transaction bytes.
#[tokio::test(flavor = "multi_thread")]
async fn rpc_validation_zero_blooms_balance_and_replay_divergence() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let space = client.prefixed(StoreKeyPrefix::identity());

    let signer = PrivateKeySigner::random();
    let alice = signer.address();
    let poor = Address::repeat_byte(0x77);
    let beneficiary = Address::repeat_byte(0xfe);
    let runtime = counter_runtime_bytecode();
    let code_hash = keccak256(&runtime);

    let mut alloc = BTreeMap::new();
    alloc.insert(
        alice,
        GenesisAccount {
            nonce: 0,
            balance: U256::from(10_000_000_000_000_000_000u128),
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        CONTRACT_ADDR,
        GenesisAccount {
            nonce: 1,
            balance: U256::ZERO,
            code: runtime.clone(),
            storage: BTreeMap::new(),
        },
    );

    let chain = ChainIdentity::from_alloc(CHAIN_ID, &alloc);
    let rules = StandardEvmRules::new(CHAIN_ID, ForkSchedule::osaka());
    let mut batch = StoreWriteBatch::new();
    let writer = Writer::create(space.clone(), chain, &mut batch)
        .await
        .unwrap();
    let reader = Reader::from_store(space, chain);

    // PreparedBlock rejects mismatched CodeDiff.hash and unparseable tx bytes.
    let bad_code_block_diff = StateDiff {
        code: vec![CodeDiff {
            hash: B256::repeat_byte(0x11),
            code: Bytes::from_static(&[0x60, 0x00]),
        }],
        ..StateDiff::default()
    };
    let bad_code_block = BlockRecord::new(
        Header {
            number: 1,
            ..Header::default()
        },
        vec![],
        vec![],
        vec![],
    );
    assert!(PreparedBlock::ethereum(&bad_code_block, &bad_code_block_diff).is_err());

    let bad_tx_block = BlockRecord::new(
        Header {
            number: 1,
            ..Header::default()
        },
        vec![Bytes::from_static(&[0xff, 0xff, 0xff])],
        vec![alice],
        vec![ReceiptEnvelope::Eip1559(
            Receipt {
                status: Eip658Value::Eip658(true),
                cumulative_gas_used: 21_000,
                logs: vec![],
            }
            .with_bloom(),
        )],
    );
    assert!(PreparedBlock::ethereum(&bad_tx_block, &StateDiff::default()).is_err());

    // Build genesis + Block 1 (with zeroed blooms!) + Block 2 (with tampered receipt gas!).
    let mut mem_db = InMemoryDB::default();
    mem_db.insert_account_info(
        &alice,
        AccountInfo::new(
            U256::from(10_000_000_000_000_000_000u128),
            0,
            KECCAK256_EMPTY,
            None,
        ),
    );
    mem_db.insert_account_info(
        &CONTRACT_ADDR,
        AccountInfo::new(
            U256::ZERO,
            1,
            code_hash,
            Some(Bytecode::from_stored(runtime.clone())),
        ),
    );
    mem_db
        .cache
        .contracts
        .insert(code_hash, Bytecode::from_stored(runtime));

    let b0 = BlockRecord::new(
        Header {
            number: 0,
            timestamp: 1_700_000_000,
            gas_limit: 30_000_000,
            base_fee_per_gas: Some(1_000_000_000),
            ..Header::default()
        },
        vec![],
        vec![],
        vec![],
    );

    let tx1 = sign_tx(
        &signer,
        0,
        CONTRACT_ADDR,
        U256::ZERO,
        add_calldata(10),
        200_000,
        2_000_000_000,
        1_000_000,
    );
    let (mut b1, b1_diff, _, _) = execute_block_directly(
        &rules,
        &mut mem_db,
        1,
        b0.hash,
        1_700_000_012,
        beneficiary,
        1_000_000_000,
        &[tx1],
    );
    // Zero out blooms on Block 1 and its receipt to verify blockHash eth_getLogs still finds logs.
    b1.header.logs_bloom = Bloom::ZERO;
    for r in &mut b1.receipts {
        if let ReceiptEnvelope::Eip1559(inner) = r {
            inner.logs_bloom = Bloom::ZERO;
        }
    }
    b1.hash = b1.header.hash_slow();

    // Block 2 with tampered receipt cumulative_gas_used to trigger replay divergence detection.
    let tx2 = sign_tx(
        &signer,
        1,
        CONTRACT_ADDR,
        U256::ZERO,
        add_calldata(5),
        200_000,
        2_000_000_000,
        1_000_000,
    );
    let tx2_hash = tx2.1;
    let (mut b2, b2_diff, _, _) = execute_block_directly(
        &rules,
        &mut mem_db,
        2,
        b1.hash,
        1_700_000_024,
        beneficiary,
        1_000_000_000,
        &[tx2],
    );
    if let Some(ReceiptEnvelope::Eip1559(inner)) = b2.receipts.first_mut() {
        inner.receipt.cumulative_gas_used = 999_999;
    }

    writer.stage_genesis(&alloc, &mut batch).unwrap();
    writer
        .stage_block_atomic(&prepare(&b0, &StateDiff::default()), &mut batch)
        .unwrap();
    writer
        .stage_block_atomic(&prepare(&b1, &b1_diff), &mut batch)
        .unwrap();
    writer
        .stage_block_atomic(&prepare(&b2, &b2_diff), &mut batch)
        .unwrap();
    reader.advance_min_sequence(batch.commit(&client).await.unwrap());

    // 1) Default RpcConfig disables debug/trace and rejects missing jsonrpc: "2.0".
    let default_server = RpcServer::new(reader.clone(), rules.clone(), RpcConfig::default());
    let dbg_default: Value = serde_json::from_str(
        &default_server
            .handle(
                json!({"jsonrpc": "2.0", "id": 1, "method": "debug_traceTransaction", "params": [format!("{tx2_hash:#x}")]})
                    .to_string()
                    .as_bytes(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(dbg_default["error"]["code"], -32601);

    let missing_ver: Value = serde_json::from_str(
        &default_server
            .handle(
                json!({"id": 2, "method": "eth_chainId", "params": []})
                    .to_string()
                    .as_bytes(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(missing_ver["error"]["code"], -32600);

    // Unsupported eth_getProof with invalid params returns -32601 (not -32602).
    let bad_proof: Value = serde_json::from_str(
        &default_server
            .handle(
                json!({"jsonrpc": "2.0", "id": 3, "method": "eth_getProof", "params": ["not-an-address"]})
                    .to_string()
                    .as_bytes(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(bad_proof["error"]["code"], -32601);

    // 2) eth_call sending value > sender's 0 balance must NOT fabricate balance.
    let over_balance: Value = serde_json::from_str(
        &default_server
            .handle(
                json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "eth_call",
                    "params": [{"from": format!("{poor:#x}"), "to": format!("{CONTRACT_ADDR:#x}"), "value": "0xde0b6b3a7640000", "data": "0x02"}, "latest"]
                })
                .to_string()
                .as_bytes(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        over_balance["error"].is_object(),
        "eth_call with value > balance must fail instead of topping up: {over_balance}"
    );

    // 3) Zeroed blooms must NOT hide logs in eth_getLogs {blockHash}.
    let zero_bloom_logs: Value = serde_json::from_str(
        &default_server
            .handle(
                json!({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "eth_getLogs",
                    "params": [{"blockHash": format!("{:#x}", b1.hash), "address": format!("{CONTRACT_ADDR:#x}")}]
                })
                .to_string()
                .as_bytes(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(zero_bloom_logs["result"].as_array().unwrap().len(), 1);

    // 4) Replay divergence against tampered receipt fails loudly instead of returning silent garbage.
    let trace_cfg = RpcConfig {
        rate_limit_per_sec: 0,
        namespaces: NAMESPACES.iter().map(|s| (*s).to_owned()).collect(),
        ..RpcConfig::default()
    };
    let trace_server = RpcServer::new(reader, rules, trace_cfg);
    let diverged: Value = serde_json::from_str(
        &trace_server
            .handle(
                json!({"jsonrpc": "2.0", "id": 6, "method": "debug_traceTransaction", "params": [format!("{tx2_hash:#x}"), {"tracer": "callTracer"}]})
                    .to_string()
                    .as_bytes(),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        diverged["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("replay diverged"),
        "expected replay divergence error, got {diverged}"
    );
}

/// 8. Multi-part block (> 8 MiB RLP payload) round-trips across Store parts via Writer + Reader.
#[tokio::test(flavor = "multi_thread")]
async fn multipart_block_over_8mib_round_trips_through_store() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let space = client.prefixed(StoreKeyPrefix::identity());
    let chain = ChainIdentity::new(CHAIN_ID, B256::repeat_byte(0x42));
    let mut genesis_batch = StoreWriteBatch::new();
    let writer = Writer::create(space.clone(), chain, &mut genesis_batch)
        .await
        .unwrap();

    // 9 MiB log payload forces the RLP-encoded BlockRecord across 2 BLOCK parts (> 8 MiB each).
    let big_log = PrimitiveLog::new_unchecked(
        Address::repeat_byte(0x55),
        vec![B256::repeat_byte(0xaa)],
        Bytes::from(vec![0xab; 9 * 1024 * 1024]),
    );
    let b0 = BlockRecord::new(Header::default(), vec![], vec![], vec![]);
    let b1 = synthetic_block(1, b0.hash, vec![big_log]);
    assert!(b1.encode_rlp().len() > 8 * 1024 * 1024);

    writer
        .stage_genesis(&BTreeMap::new(), &mut genesis_batch)
        .unwrap();
    writer
        .stage_block_atomic(&prepare(&b0, &StateDiff::default()), &mut genesis_batch)
        .unwrap();
    genesis_batch.commit(&client).await.unwrap();

    // Commit b1 in a separate batch (multi-part block).
    let mut b1_batch = StoreWriteBatch::new();
    writer
        .stage_block_atomic(&prepare(&b1, &StateDiff::default()), &mut b1_batch)
        .unwrap();
    let seq = b1_batch.commit(&client).await.unwrap();

    let reader = Reader::from_store(space, chain);
    reader.advance_min_sequence(seq);
    assert_eq!(reader.cursor().await.unwrap(), Some(1));
    assert_eq!(reader.block_by_number(1).await.unwrap(), Some(b1.clone()));
    assert_eq!(reader.block_by_hash(b1.hash).await.unwrap(), Some(b1));
}

/// 9. Direct Rust `Executor` API covers call, estimate_gas, create_access_list, and Geth/Parity traces.
#[tokio::test(flavor = "multi_thread")]
async fn executor_api_covers_call_estimate_access_list_and_traces() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let space = client.prefixed(StoreKeyPrefix::identity());

    let signer = PrivateKeySigner::random();
    let alice = signer.address();
    let beneficiary = Address::repeat_byte(0xfe);
    let runtime = counter_runtime_bytecode();
    let code_hash = keccak256(&runtime);

    let mut alloc = BTreeMap::new();
    alloc.insert(
        alice,
        GenesisAccount {
            nonce: 0,
            balance: U256::from(10_000_000_000_000_000_000u128),
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
    alloc.insert(
        CONTRACT_ADDR,
        GenesisAccount {
            nonce: 1,
            balance: U256::ZERO,
            code: runtime.clone(),
            storage: BTreeMap::new(),
        },
    );

    let chain = ChainIdentity::from_alloc(CHAIN_ID, &alloc);
    let rules = StandardEvmRules::new(CHAIN_ID, ForkSchedule::osaka());
    let mut batch = StoreWriteBatch::new();
    let writer = Writer::create(space.clone(), chain, &mut batch)
        .await
        .unwrap();
    let reader = Reader::from_store(space, chain);

    let mut mem_db = InMemoryDB::default();
    mem_db.insert_account_info(
        &alice,
        AccountInfo::new(
            U256::from(10_000_000_000_000_000_000u128),
            0,
            KECCAK256_EMPTY,
            None,
        ),
    );
    mem_db.insert_account_info(
        &CONTRACT_ADDR,
        AccountInfo::new(
            U256::ZERO,
            1,
            code_hash,
            Some(Bytecode::from_stored(runtime.clone())),
        ),
    );
    mem_db
        .cache
        .contracts
        .insert(code_hash, Bytecode::from_stored(runtime));

    let b0 = BlockRecord::new(
        Header {
            number: 0,
            timestamp: 1_700_000_000,
            gas_limit: 30_000_000,
            base_fee_per_gas: Some(1_000_000_000),
            ..Header::default()
        },
        vec![],
        vec![],
        vec![],
    );
    let tx1 = sign_tx(
        &signer,
        0,
        CONTRACT_ADDR,
        U256::ZERO,
        add_calldata(19),
        200_000,
        2_000_000_000,
        1_000_000,
    );
    let tx1_hash = tx1.1;
    let (b1, b1_diff, direct_geth, direct_parity) = execute_block_directly(
        &rules,
        &mut mem_db,
        1,
        b0.hash,
        1_700_000_012,
        beneficiary,
        1_000_000_000,
        &[tx1],
    );

    writer.stage_genesis(&alloc, &mut batch).unwrap();
    writer
        .stage_block_atomic(&prepare(&b0, &StateDiff::default()), &mut batch)
        .unwrap();
    writer
        .stage_block_atomic(&prepare(&b1, &b1_diff), &mut batch)
        .unwrap();
    reader.advance_min_sequence(batch.commit(&client).await.unwrap());

    let exec = Executor::new(reader, rules)
        .with_gas_cap(10_000_000)
        .with_max_trace_bytes(8 * 1024 * 1024);

    // Dropping a clone of Executor must not close the shared simulation pool.
    let exec_clone = exec.clone();
    drop(exec_clone);

    let call_req = alloy_rpc_types_eth::TransactionRequest::default()
        .to(CONTRACT_ADDR)
        .input(bytes!("02").into());
    let out = exec.call(call_req.clone(), 1, None, None).await.unwrap();
    assert!(matches!(
        out,
        exoware_evm::Outcome::Success { output, .. }
            if output == Bytes::from(U256::from(19).to_be_bytes::<32>())
    ));

    let add_req = alloy_rpc_types_eth::TransactionRequest::default()
        .from(alice)
        .to(CONTRACT_ADDR)
        .input(add_calldata(3).into());
    let est = exec
        .estimate_gas(add_req.clone(), 1, None, None)
        .await
        .unwrap();
    assert!((21_000..200_000).contains(&est));

    let acl = exec.create_access_list(add_req, 1, None).await.unwrap();
    assert!(acl.error.is_none());

    let call_trace = exec
        .trace_call(
            call_req,
            1,
            alloy_rpc_types_trace::geth::GethDebugTracingCallOptions::default()
                .with_tracing_options(
                    alloy_rpc_types_trace::geth::GethDebugTracingOptions::call_tracer(
                        Default::default(),
                    ),
                ),
        )
        .await
        .unwrap();
    assert!(matches!(
        call_trace,
        alloy_rpc_types_trace::geth::GethTrace::CallTracer(_)
    ));

    let tx_trace = exec
        .trace_transaction(
            tx1_hash,
            alloy_rpc_types_trace::geth::GethDebugTracingOptions::call_tracer(Default::default()),
        )
        .await
        .unwrap();
    assert_eq!(tx_trace, direct_geth[0]);

    let block_geth = exec
        .trace_block_geth(
            b1.clone(),
            alloy_rpc_types_trace::geth::GethDebugTracingOptions::call_tracer(Default::default()),
        )
        .await
        .unwrap();
    assert_eq!(block_geth.len(), 1);

    let block_parity = exec.trace_block_parity(b1).await.unwrap();
    assert_eq!(block_parity, direct_parity);
}

/// 10. Log planner (>64 addresses), destroyed account storage without zero diffs,
///     concurrent filter polling, conflicting fee fields, batch/content-type/health hardening.
#[tokio::test(flavor = "multi_thread")]
async fn log_planner_destroyed_storage_filters_and_transport_hardening() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let space = client.prefixed(StoreKeyPrefix::identity());

    let target_emitter = Address::repeat_byte(0x70);
    let destroyed = Address::repeat_byte(0x88);
    let topic0 = B256::repeat_byte(0xcc);

    let mut alloc = BTreeMap::new();
    alloc.insert(
        destroyed,
        GenesisAccount {
            nonce: 1,
            balance: U256::from(100u64),
            code: Bytes::new(),
            storage: BTreeMap::from([(U256::from(1), U256::from(777))]),
        },
    );
    let chain = ChainIdentity::from_alloc(CHAIN_ID, &alloc);
    let mut batch = StoreWriteBatch::new();
    let writer = Writer::create(space.clone(), chain, &mut batch)
        .await
        .unwrap();
    let reader = Reader::from_store(space, chain);

    let b0 = BlockRecord::new(Header::default(), vec![], vec![], vec![]);
    // Block 1 deletes `destroyed` WITHOUT emitting a zero StorageDiff row, and emits a log.
    let b1_diff = StateDiff {
        accounts: vec![AccountDiff {
            address: destroyed,
            exists: false,
            balance: U256::ZERO,
            nonce: 0,
            code_hash: B256::ZERO,
        }],
        storage: vec![],
        code: vec![],
        cleared_storage: vec![],
    };
    let b1 = synthetic_block(
        1,
        b0.hash,
        vec![PrimitiveLog::new_unchecked(
            target_emitter,
            vec![topic0],
            bytes!("cafe"),
        )],
    );
    writer.stage_genesis(&alloc, &mut batch).unwrap();
    writer
        .stage_block_atomic(&prepare(&b0, &StateDiff::default()), &mut batch)
        .unwrap();
    writer
        .stage_block_atomic(&prepare(&b1, &b1_diff), &mut batch)
        .unwrap();
    reader.advance_min_sequence(batch.commit(&client).await.unwrap());

    // Destroyed account returns 0 on storage_at & storage_many_at at block 1, but 777 at block 0.
    assert_eq!(
        reader
            .storage_at(destroyed, U256::from(1), 0)
            .await
            .unwrap(),
        U256::from(777)
    );
    assert_eq!(
        reader
            .storage_at(destroyed, U256::from(1), 1)
            .await
            .unwrap(),
        U256::ZERO
    );
    assert_eq!(
        reader
            .storage_many_at(destroyed, &[U256::from(1)], 1)
            .await
            .unwrap(),
        vec![U256::ZERO]
    );

    // Log planner handles >64 addresses (70 addresses) via index and returns exact match.
    let mut addrs: Vec<Address> = (1u8..70u8).map(Address::repeat_byte).collect();
    addrs.push(target_emitter);
    let filter = Filter::new().address(addrs).event_signature(topic0);
    let found = reader.get_logs(&filter, 0, 1).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].address(), target_emitter);

    // Server hardening checks over live HTTP.
    let cfg = RpcConfig {
        max_batch: 2,
        rate_limit_per_sec: 100,
        namespaces: NAMESPACES.iter().map(|s| (*s).to_owned()).collect(),
        ..RpcConfig::default()
    };
    let server = RpcServer::new(
        reader,
        StandardEvmRules::new(CHAIN_ID, ForkSchedule::osaka()),
        cfg,
    );
    let (addr, serve_fut) = server
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let _srv = tokio::spawn(serve_fut);
    let http_url = format!("http://{addr}");
    let http = reqwest::Client::new();

    // Non-JSON Content-Type rejected with 415.
    let bad_ct = http
        .post(&http_url)
        .header("content-type", "text/plain")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ct.status(), reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Oversized batch rejected pre-parse with -32005.
    let big_batch = rpc_post(
        &http,
        &http_url,
        json!([
            {"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]},
            {"jsonrpc":"2.0","id":2,"method":"eth_chainId","params":[]},
            {"jsonrpc":"2.0","id":3,"method":"eth_chainId","params":[]}
        ]),
    )
    .await;
    assert_eq!(big_batch["error"]["code"], -32005);

    // Conflicting gasPrice + maxFeePerGas rejected with -32602.
    let conflict_fee = rpc_post(
        &http,
        &http_url,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_call",
            "params": [{"to": format!("{target_emitter:#x}"), "gasPrice": "0x1", "maxFeePerGas": "0x2"}, "latest"]
        }),
    )
    .await;
    assert_eq!(conflict_fee["error"]["code"], -32602);

    // Invalid tracer timeout rejected with -32602.
    let bad_timeout = rpc_post(
        &http,
        &http_url,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "debug_traceCall",
            "params": [{"to": format!("{target_emitter:#x}")}, "latest", {"timeout": "not-a-duration"}]
        }),
    )
    .await;
    assert_eq!(bad_timeout["error"]["code"], -32602);

    // Concurrent eth_getFilterChanges on one filter returns the log exactly once across all callers.
    let fid = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc":"2.0","id":1,"method":"eth_newFilter","params":[{"fromBlock":"0x0"}]}),
    )
    .await["result"]
        .as_str()
        .unwrap()
        .to_owned();
    let futs = (0..8).map(|_| {
        rpc_post(
            &http,
            &http_url,
            json!({"jsonrpc":"2.0","id":1,"method":"eth_getFilterChanges","params":[&fid]}),
        )
    });
    let results = futures::future::join_all(futs).await;
    let total_logs: usize = results
        .iter()
        .map(|r| r["result"].as_array().unwrap().len())
        .sum();
    assert_eq!(
        total_logs, 1,
        "concurrent eth_getFilterChanges must not return duplicate logs"
    );

    // GET /health returns 200 with head: 1.
    let health_resp = http.get(format!("{http_url}/health")).send().await.unwrap();
    assert_eq!(health_resp.status(), reqwest::StatusCode::OK);
    let health_json: Value = serde_json::from_str(&health_resp.text().await.unwrap()).unwrap();
    assert_eq!(health_json["head"], 1);

    // Mounted `server.router()` works directly on a plain `tokio::net::TcpListener` without `Peer`.
    let plain_listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let plain_addr = plain_listener.local_addr().unwrap();
    let plain_router = server.router();
    let _plain_srv = tokio::spawn(async move {
        let _ = axum::serve(plain_listener, plain_router).await;
    });
    let plain_res = rpc_post(
        &http,
        &format!("http://{plain_addr}"),
        json!({"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}),
    )
    .await;
    assert_eq!(plain_res["result"], format!("{CHAIN_ID:#x}"));
}

/// 11. Account recreation storage isolation, range publication, blob fees/calls,
///     pre-London calls, txpool_contentFrom independence, block-filter byte pagination,
///     WebSocket Origin enforcement, ID-less subscribe notifications, and ordered gap backfill.
#[tokio::test(flavor = "multi_thread")]
async fn recreation_range_pub_blob_fees_ws_origin_and_ordered_backfill() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let space = client.prefixed(StoreKeyPrefix::identity());

    let account = Address::repeat_byte(0x44);
    let blob_reader = Address::repeat_byte(0x55);
    // Bytecode: PUSH1 0x00, BLOBHASH (0x49), PUSH1 0x00, MSTORE (0x52), PUSH1 0x20, PUSH1 0x00, RETURN (0xf3)
    let blobhash_code = bytes!("60004960005260206000f3");

    let mut alloc = BTreeMap::new();
    alloc.insert(
        account,
        GenesisAccount {
            nonce: 1,
            balance: U256::from(100u64),
            code: Bytes::new(),
            storage: BTreeMap::from([(U256::from(1), U256::from(777))]),
        },
    );
    alloc.insert(
        blob_reader,
        GenesisAccount {
            nonce: 1,
            balance: U256::ZERO,
            code: blobhash_code.clone(),
            storage: BTreeMap::new(),
        },
    );
    let chain = ChainIdentity::from_alloc(CHAIN_ID, &alloc);
    let mut init_batch = StoreWriteBatch::new();
    let writer = Writer::create(space.clone(), chain, &mut init_batch)
        .await
        .unwrap();
    let reader = Reader::from_store(space.clone(), chain);

    // Mismatched Reader vs ExecutionRules chain IDs panic fast at construction.
    let wrong_rules = StandardEvmRules::new(CHAIN_ID + 1, ForkSchedule::osaka());
    let reader_clone = reader.clone();
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _ = Executor::new(reader_clone, wrong_rules);
        }))
        .is_err()
    );

    let b0 = BlockRecord::new(
        Header {
            number: 0,
            timestamp: 1_000,
            gas_limit: 30_000_000,
            base_fee_per_gas: Some(1_000_000_000),
            withdrawals_root: Some(EMPTY_WITHDRAWALS),
            excess_blob_gas: Some(0),
            blob_gas_used: Some(0),
            ..Header::default()
        },
        vec![],
        vec![],
        vec![],
    );
    // Block 1 deletes `account` without per-slot zero diffs.
    let b1_diff = StateDiff {
        accounts: vec![AccountDiff {
            address: account,
            exists: false,
            balance: U256::ZERO,
            nonce: 0,
            code_hash: B256::ZERO,
        }],
        storage: vec![],
        code: vec![],
        cleared_storage: vec![],
    };
    let b1 = BlockRecord::new(
        Header {
            number: 1,
            parent_hash: b0.hash,
            timestamp: 1_012,
            gas_limit: 30_000_000,
            base_fee_per_gas: Some(1_000_000_000),
            withdrawals_root: Some(EMPTY_WITHDRAWALS),
            excess_blob_gas: Some(0),
            blob_gas_used: Some(262_144), // 2 blobs
            ..Header::default()
        },
        vec![],
        vec![],
        vec![],
    );
    // Block 2 recreates `account` and sets only slot 2 = 999 (old slot 1 must stay 0!).
    let b2_diff = StateDiff {
        accounts: vec![AccountDiff {
            address: account,
            exists: true,
            balance: U256::from(50u64),
            nonce: 1,
            code_hash: KECCAK256_EMPTY,
        }],
        storage: vec![StorageDiff {
            address: account,
            slot: U256::from(2),
            value: U256::from(999),
        }],
        code: vec![],
        cleared_storage: vec![],
    };
    let b2 = BlockRecord::new(
        Header {
            number: 2,
            parent_hash: b1.hash,
            timestamp: 1_024,
            gas_limit: 30_000_000,
            base_fee_per_gas: Some(1_000_000_000),
            withdrawals_root: Some(EMPTY_WITHDRAWALS),
            excess_blob_gas: Some(0),
            blob_gas_used: Some(131_072), // 1 blob
            ..Header::default()
        },
        vec![],
        vec![],
        vec![],
    );
    // Block 3 for atomic range publication.
    let b3 = BlockRecord::new(
        Header {
            number: 3,
            parent_hash: b2.hash,
            timestamp: 1_036,
            gas_limit: 30_000_000,
            base_fee_per_gas: Some(1_000_000_000),
            withdrawals_root: Some(EMPTY_WITHDRAWALS),
            excess_blob_gas: Some(0),
            blob_gas_used: Some(0),
            ..Header::default()
        },
        vec![],
        vec![],
        vec![],
    );

    // Stage genesis + b0 + b1, then stage b2 + b3 data and publish via stage_head_range.
    writer.stage_genesis(&alloc, &mut init_batch).unwrap();
    writer
        .stage_block_atomic(&prepare(&b0, &StateDiff::default()), &mut init_batch)
        .unwrap();
    writer
        .stage_block_atomic(&prepare(&b1, &b1_diff), &mut init_batch)
        .unwrap();
    reader.advance_min_sequence(init_batch.commit(&client).await.unwrap());

    let mut data_batch = StoreWriteBatch::new();
    writer
        .stage_block(&prepare(&b2, &b2_diff), &mut data_batch)
        .unwrap();
    writer
        .stage_block(&prepare(&b3, &StateDiff::default()), &mut data_batch)
        .unwrap();
    data_batch.commit(&client).await.unwrap();

    // Non-contiguous range is rejected without mutating batch.
    let mut pub_batch = StoreWriteBatch::new();
    assert!(writer
        .stage_head_range(&[(2, b2.hash), (4, b3.hash)], &mut pub_batch)
        .is_err());
    assert!(pub_batch.is_empty());
    writer
        .stage_head_range(&[(2, b2.hash), (3, b3.hash)], &mut pub_batch)
        .unwrap();
    reader.advance_min_sequence(pub_batch.commit(&client).await.unwrap());

    // Recreated account at block 2 & 3 sees 0 for old slot 1 and 999 for new slot 2.
    assert_eq!(
        reader.storage_at(account, U256::from(1), 0).await.unwrap(),
        U256::from(777)
    );
    assert_eq!(
        reader.storage_at(account, U256::from(1), 1).await.unwrap(),
        U256::ZERO
    );
    assert_eq!(
        reader.storage_at(account, U256::from(1), 2).await.unwrap(),
        U256::ZERO
    );
    assert_eq!(
        reader.storage_at(account, U256::from(2), 2).await.unwrap(),
        U256::from(999)
    );
    assert_eq!(
        reader
            .storage_many_at(account, &[U256::from(1), U256::from(2)], 3)
            .await
            .unwrap(),
        vec![U256::ZERO, U256::from(999)]
    );
    assert_eq!(reader.block_hash(2).await.unwrap(), Some(b2.hash));
    assert_eq!(reader.block_hash(3).await.unwrap(), Some(b3.hash));

    // Pre-London (Berlin) fee-less eth_call succeeds on an Executor with Berlin schedule.
    let berlin_exec = Executor::new(
        reader.clone(),
        StandardEvmRules::new(CHAIN_ID, ForkSchedule::fixed(SpecId::BERLIN)),
    );
    let berlin_out = berlin_exec
        .call(
            alloy_rpc_types_eth::TransactionRequest {
                to: Some(TxKind::Call(account)),
                ..Default::default()
            },
            2,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(matches!(berlin_out, exoware_evm::Outcome::Success { .. }));

    // Extension that implements ONLY `pool_content_from` (pool_status returns None).
    struct ContentFromOnly;
    impl RpcExtensions for ContentFromOnly {
        fn pool_content_from(&self, _address: Address) -> Option<PoolContent> {
            Some(PoolContent::default())
        }
    }

    let cfg = RpcConfig {
        cors_origins: vec!["https://allowed.example".to_owned()],
        namespaces: NAMESPACES.iter().map(|s| (*s).to_owned()).collect(),
        head_poll_interval: Duration::from_millis(25),
        ..RpcConfig::default()
    };
    let server = RpcServer::with_extensions(
        reader.clone(),
        StandardEvmRules::new(CHAIN_ID, ForkSchedule::cancun()),
        ContentFromOnly,
        cfg,
    );
    let (addr, serve_fut) = server
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let _srv = tokio::spawn(serve_fut);
    let http_url = format!("http://{addr}");
    let http = reqwest::Client::new();

    // eth_feeHistory reports non-zero Cancun blob base fees & non-zero blob utilization.
    let fh = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc":"2.0","id":1,"method":"eth_feeHistory","params":["0x3","0x2",[]]}),
    )
    .await;
    let blob_fees = fh["result"]["baseFeePerBlobGas"].as_array().unwrap();
    assert_eq!(blob_fees.len(), 4);
    assert_eq!(blob_fees[0], "0x1");
    let blob_ratios = fh["result"]["blobGasUsedRatio"].as_array().unwrap();
    assert!(
        blob_ratios[1].as_f64().unwrap() > 0.0,
        "block 1 had 2 blobs"
    );

    // Cancun eth_call with blobVersionedHashes exposes BLOBHASH(0).
    let expected_blob_hash = B256::repeat_byte(0x01);
    let blob_call = rpc_post(
        &http,
        &http_url,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_call",
            "params": [{
                "to": format!("{blob_reader:#x}"),
                "blobVersionedHashes": [format!("{expected_blob_hash:#x}")],
                "maxFeePerBlobGas": "0x10"
            }, "latest"]
        }),
    )
    .await;
    assert_eq!(blob_call["result"], format!("{expected_blob_hash:#x}"));

    // txpool_contentFrom works even when pool_status() returns None.
    let cf = rpc_post(
        &http,
        &http_url,
        json!({"jsonrpc":"2.0","id":1,"method":"txpool_contentFrom","params":[format!("{account:#x}")]}),
    )
    .await;
    assert!(cf.get("error").is_none(), "expected success: {cf}");
    assert!(cf["result"]["pending"].is_object());

    // WebSocket upgrade rejects disallowed Origin with 403 Forbidden.
    let mut bad_ws_req =
        tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(format!(
            "ws://{addr}/"
        ))
        .unwrap();
    bad_ws_req.headers_mut().insert(
        "Origin",
        tokio_tungstenite::tungstenite::http::HeaderValue::from_static("https://evil.example"),
    );
    let ws_err = connect_async(bad_ws_req).await.unwrap_err();
    match ws_err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status().as_u16(), 403);
        }
        other => panic!("expected HTTP 403 error, got {other:?}"),
    }

    // Allowed Origin succeeds; ID-less eth_subscribe notification gets no reply, and normal
    // subscription receives blocks 4 and 5 in strict order even if notify_block(5) fires first!
    let mut ok_ws_req =
        tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(format!(
            "ws://{addr}/"
        ))
        .unwrap();
    ok_ws_req.headers_mut().insert(
        "Origin",
        tokio_tungstenite::tungstenite::http::HeaderValue::from_static("https://allowed.example"),
    );
    let (mut ws, _) = connect_async(ok_ws_req).await.unwrap();

    // Send ID-less eth_subscribe notification followed by a normal eth_chainId request;
    // the very first response must be eth_chainId (id: 99), never an id:null subscription reply!
    ws.send(WsMessage::Text(
        r#"{"jsonrpc":"2.0","method":"eth_subscribe","params":["newHeads"]}"#.into(),
    ))
    .await
    .unwrap();
    ws.send(WsMessage::Text(
        r#"{"jsonrpc":"2.0","id":99,"method":"eth_chainId","params":[]}"#.into(),
    ))
    .await
    .unwrap();
    let first_msg: Value =
        serde_json::from_str(&ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(first_msg["id"], 99);

    // Subscribe normally to newHeads, then commit blocks 4 and 5 and hint notify_block(5) first.
    ws.send(WsMessage::Text(
        r#"{"jsonrpc":"2.0","id":100,"method":"eth_subscribe","params":["newHeads"]}"#.into(),
    ))
    .await
    .unwrap();
    let sub_ack: Value =
        serde_json::from_str(&ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(sub_ack["id"], 100);

    let b4 = BlockRecord::new(
        Header {
            number: 4,
            parent_hash: b3.hash,
            timestamp: 1_048,
            ..Header::default()
        },
        vec![],
        vec![],
        vec![],
    );
    let b5 = BlockRecord::new(
        Header {
            number: 5,
            parent_hash: b4.hash,
            timestamp: 1_060,
            ..Header::default()
        },
        vec![],
        vec![],
        vec![],
    );
    let mut b45 = StoreWriteBatch::new();
    writer
        .stage_block_atomic(&prepare(&b4, &StateDiff::default()), &mut b45)
        .unwrap();
    writer
        .stage_block_atomic(&prepare(&b5, &StateDiff::default()), &mut b45)
        .unwrap();
    reader.advance_min_sequence(b45.commit(&client).await.unwrap());
    // Out-of-order hint for block 5 must NOT skip block 4!
    server.notify_block(Arc::new(b5));

    let n1: Value = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_text()
        .map(|s| serde_json::from_str(&s).unwrap())
        .unwrap();
    let n2: Value = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_text()
        .map(|s| serde_json::from_str(&s).unwrap())
        .unwrap();
    assert_eq!(n1["params"]["result"]["number"], "0x4");
    assert_eq!(n2["params"]["result"]["number"], "0x5");

    // Small response cap paginates eth_getFilterChanges on a block filter instead of getting stuck.
    let tiny_cfg = RpcConfig {
        max_response_bytes: 256,
        namespaces: NAMESPACES.iter().map(|s| (*s).to_owned()).collect(),
        ..RpcConfig::default()
    };
    let tiny_server = RpcServer::new(
        reader.clone(),
        StandardEvmRules::new(CHAIN_ID, ForkSchedule::cancun()),
        tiny_cfg,
    );
    let install: Value = serde_json::from_str(
        &tiny_server
            .handle(br#"{"jsonrpc":"2.0","id":1,"method":"eth_newBlockFilter","params":[]}"#)
            .await
            .unwrap(),
    )
    .unwrap();
    let bfid = install["result"].as_str().unwrap();
    // Publish 4 more blocks (6..=9) so all 4 hashes (>276 bytes) wouldn't fit in 256 bytes at once.
    let mut prev = b5_hash_for_chain(&reader).await;
    let mut more = StoreWriteBatch::new();
    for num in 6..=9u64 {
        let blk = BlockRecord::new(
            Header {
                number: num,
                parent_hash: prev,
                timestamp: 1_000 + num * 12,
                ..Header::default()
            },
            vec![],
            vec![],
            vec![],
        );
        prev = blk.hash;
        writer
            .stage_block_atomic(&prepare(&blk, &StateDiff::default()), &mut more)
            .unwrap();
    }
    reader.advance_min_sequence(more.commit(&client).await.unwrap());

    let mut seen_hashes = Vec::new();
    for _ in 0..6 {
        let page: Value = serde_json::from_str(
            &tiny_server
                .handle(
                    format!(
                        r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getFilterChanges","params":["{bfid}"]}}"#
                    )
                    .as_bytes(),
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(page.get("error").is_none(), "page failed: {page}");
        let items = page["result"].as_array().unwrap();
        if items.is_empty() {
            break;
        }
        seen_hashes.extend(items.iter().map(|v| v.as_str().unwrap().to_owned()));
    }
    assert_eq!(
        seen_hashes.len(),
        4,
        "must paginate all 4 block hashes under tiny cap"
    );
}

async fn b5_hash_for_chain(reader: &Reader) -> B256 {
    reader.block_hash(5).await.unwrap().unwrap()
}

/// 12. Post-Shanghai block withdrawals round-trip through RPC and `debug_getRawBlock`,
///     same-block account clear+recreate preserves new writes while hiding old slots,
///     and empty live accounts with storage preserve their slots.
#[tokio::test(flavor = "multi_thread")]
async fn withdrawals_same_block_recreation_and_empty_live_account_storage() {
    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let space = client.prefixed(StoreKeyPrefix::identity());

    let same_block_acct = Address::repeat_byte(0x61);
    let empty_live_acct = Address::repeat_byte(0x62);
    let withdrawal_recipient = Address::repeat_byte(0x63);

    let mut alloc = BTreeMap::new();
    // Account that will be cleared and recreated inside block 1.
    alloc.insert(
        same_block_acct,
        GenesisAccount {
            nonce: 1,
            balance: U256::from(100u64),
            code: Bytes::new(),
            storage: BTreeMap::from([(U256::from(1), U256::from(555))]),
        },
    );
    // Live account with zero nonce, zero balance, empty code, and non-zero storage.
    alloc.insert(
        empty_live_acct,
        GenesisAccount {
            nonce: 0,
            balance: U256::ZERO,
            code: Bytes::new(),
            storage: BTreeMap::from([(U256::from(7), U256::from(123))]),
        },
    );

    let chain = ChainIdentity::from_alloc(CHAIN_ID, &alloc);
    let mut batch = StoreWriteBatch::new();
    let writer = Writer::create(space.clone(), chain, &mut batch)
        .await
        .unwrap();
    let reader = Reader::from_store(space, chain);

    let b0 = BlockRecord::new(
        Header {
            number: 0,
            base_fee_per_gas: Some(1_000_000_000),
            withdrawals_root: Some(EMPTY_WITHDRAWALS),
            ..Header::default()
        },
        vec![],
        vec![],
        vec![],
    );
    let withdrawal = alloy_eips::eip4895::Withdrawal {
        index: 42,
        validator_index: 7,
        address: withdrawal_recipient,
        amount: 1_000_000,
    };
    // Block 1 clears `same_block_acct` storage and recreates it in the SAME block with slot 2 = 888,
    // and carries a post-Shanghai withdrawal.
    let b1_diff = StateDiff {
        accounts: vec![AccountDiff {
            address: same_block_acct,
            exists: true,
            balance: U256::from(200u64),
            nonce: 1,
            code_hash: KECCAK256_EMPTY,
        }],
        storage: vec![StorageDiff {
            address: same_block_acct,
            slot: U256::from(2),
            value: U256::from(888),
        }],
        code: vec![],
        cleared_storage: vec![same_block_acct],
    };
    let b1 = BlockRecord::new(
        Header {
            number: 1,
            parent_hash: b0.hash,
            base_fee_per_gas: Some(1_000_000_000),
            withdrawals_root: Some(calculate_withdrawals_root(&[withdrawal])),
            ..Header::default()
        },
        vec![],
        vec![],
        vec![],
    )
    .with_withdrawals(vec![withdrawal]);

    // Pre-Shanghai header (withdrawals_root = None) with non-empty withdrawals is rejected.
    let invalid_w = BlockRecord::new(
        Header {
            number: 1,
            parent_hash: b0.hash,
            withdrawals_root: None,
            ..Header::default()
        },
        vec![],
        vec![],
        vec![],
    )
    .with_withdrawals(vec![withdrawal]);
    assert!(PreparedBlock::ethereum(&invalid_w, &StateDiff::default()).is_err());

    writer.stage_genesis(&alloc, &mut batch).unwrap();
    writer
        .stage_block_atomic(&prepare(&b0, &StateDiff::default()), &mut batch)
        .unwrap();
    writer
        .stage_block_atomic(&prepare(&b1, &b1_diff), &mut batch)
        .unwrap();
    reader.advance_min_sequence(batch.commit(&client).await.unwrap());

    // Empty live account preserves its storage on both storage_at and storage_many_at.
    assert_eq!(
        reader
            .storage_at(empty_live_acct, U256::from(7), 0)
            .await
            .unwrap(),
        U256::from(123)
    );
    assert_eq!(
        reader
            .storage_many_at(empty_live_acct, &[U256::from(7)], 1)
            .await
            .unwrap(),
        vec![U256::from(123)]
    );
    // It is an account with nothing in it, not a deleted one.
    let empty_live = reader
        .account_at(empty_live_acct, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (empty_live.nonce, empty_live.balance, empty_live.code_hash),
        (0, U256::ZERO, KECCAK256_EMPTY)
    );

    // Same-block clear+recreate hides pre-existing slot 1 (0) while keeping new slot 2 (888).
    assert_eq!(
        reader
            .storage_at(same_block_acct, U256::from(1), 0)
            .await
            .unwrap(),
        U256::from(555)
    );
    assert_eq!(
        reader
            .storage_at(same_block_acct, U256::from(1), 1)
            .await
            .unwrap(),
        U256::ZERO
    );
    assert_eq!(
        reader
            .storage_at(same_block_acct, U256::from(2), 1)
            .await
            .unwrap(),
        U256::from(888)
    );
    assert_eq!(
        reader
            .storage_many_at(same_block_acct, &[U256::from(1), U256::from(2)], 1)
            .await
            .unwrap(),
        vec![U256::ZERO, U256::from(888)]
    );

    // RPC eth_getBlockByNumber, debug_getRawBlock, and block size faithfully preserve withdrawals.
    let server = RpcServer::new(
        reader,
        StandardEvmRules::new(CHAIN_ID, ForkSchedule::osaka()),
        RpcConfig {
            namespaces: NAMESPACES.iter().map(|s| (*s).to_owned()).collect(),
            ..RpcConfig::default()
        },
    );
    let blk: Value = serde_json::from_str(
        &server
            .handle(
                br#"{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x1",false]}"#,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    let ws = blk["result"]["withdrawals"].as_array().unwrap();
    assert_eq!(ws.len(), 1);
    assert_eq!(ws[0]["index"], "0x2a");
    assert_eq!(ws[0]["validatorIndex"], "0x7");
    assert_eq!(ws[0]["address"], format!("{withdrawal_recipient:#x}"));
    assert_eq!(ws[0]["amount"], "0xf4240");

    let raw_blk: Value = serde_json::from_str(
        &server
            .handle(br#"{"jsonrpc":"2.0","id":2,"method":"debug_getRawBlock","params":["0x1"]}"#)
            .await
            .unwrap(),
    )
    .unwrap();
    let raw_hex = raw_blk["result"].as_str().unwrap();
    let raw_bytes = hex::decode(raw_hex.trim_start_matches("0x")).unwrap();
    let decoded: alloy_consensus::Block<SignedEnvelope> =
        alloy_rlp::Decodable::decode(&mut raw_bytes.as_slice()).unwrap();
    assert_eq!(decoded.body.withdrawals.unwrap().to_vec(), vec![withdrawal]);
    // Reported RPC block size matches the exact RLP byte length of the consensus block.
    assert_eq!(blk["result"]["size"], format!("{:#x}", raw_bytes.len()));
}

/// 13. Optional typed JSON-RPC overrides (`.method` / `.wrap`), custom typed & one-liner methods,
///     `RpcModule` composition, `MethodContext` simulation/state helpers, batch + WS dispatch,
///     namespace gating, and startup panic guards.
#[tokio::test(flavor = "multi_thread")]
async fn typed_method_overrides_wrappers_custom_methods_and_modules() {
    use exoware_evm::{
        rpc::methods, MethodContext, Override, ReadOnlyExtensions, RpcBuilder, RpcMethod,
        RpcModule, PUBLIC_NAMESPACES,
    };

    let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
    let client = StoreClient::new(&url);
    let space = client.prefixed(StoreKeyPrefix::identity());

    let contract = CONTRACT_ADDR;
    let oracle = Address::repeat_byte(0x99);
    let mut alloc = BTreeMap::new();
    alloc.insert(
        contract,
        GenesisAccount {
            nonce: 1,
            balance: U256::from(10u64),
            code: counter_runtime_bytecode(),
            storage: BTreeMap::from([(U256::ZERO, U256::from(42u64))]),
        },
    );
    let chain = ChainIdentity::from_alloc(CHAIN_ID, &alloc);
    let mut batch = StoreWriteBatch::new();
    let writer = Writer::create(space.clone(), chain, &mut batch)
        .await
        .unwrap();
    let reader = Reader::from_store(space, chain);

    let b0 = BlockRecord::new(
        Header {
            number: 0,
            gas_limit: 30_000_000,
            base_fee_per_gas: Some(1_000_000_000),
            ..Header::default()
        },
        vec![],
        vec![],
        vec![],
    );
    writer.stage_genesis(&alloc, &mut batch).unwrap();
    let b0 = prepare(&b0, &StateDiff::default());
    writer.stage_block_atomic(&b0, &mut batch).unwrap();
    reader.advance_min_sequence(batch.commit(&client).await.unwrap());

    // 1. Custom typed RpcMethod descriptor with trailing Option<BlockId>.
    struct MyGetSlot;
    impl RpcMethod for MyGetSlot {
        const NAME: &'static str = "mychain_getSlot";
        const COST: u32 = 2;
        type Params = (Address, U256, Option<alloy_eips::BlockId>);
        type Output = U256;
    }

    // 2. Reusable struct RpcModule.
    struct FlatTipModule {
        tip: u64,
    }
    impl<R: ExecutionRules, X: RpcExtensions> RpcModule<R, X> for FlatTipModule {
        fn register(self, b: RpcBuilder<R, X>) -> RpcBuilder<R, X> {
            b.method(methods::EthGasPrice, move |ctx, ()| async move {
                let head = ctx.head().await?;
                Ok(U256::from(ctx.rules().next_base_fee(&head.header)) + U256::from(self.tip))
            })
        }
    }

    // 3. Reusable function RpcModule with conditional `.wrap(methods::EthCall, ...)`.
    fn oracle_wrap<R: ExecutionRules, X: RpcExtensions>(b: RpcBuilder<R, X>) -> RpcBuilder<R, X> {
        let oracle_addr = Address::repeat_byte(0x99);
        let rewrite_trigger = Address::repeat_byte(0x9a);
        b.wrap(
            methods::EthCall,
            move |_ctx, (mut tx, block, state, overrides)| async move {
                if tx.to == Some(TxKind::Call(oracle_addr)) {
                    return Ok(Override::Respond(bytes!("deadbeef")));
                }
                if tx.to == Some(TxKind::Call(rewrite_trigger)) {
                    tx.to = Some(TxKind::Call(CONTRACT_ADDR));
                    tx.input = alloy_rpc_types_eth::TransactionInput::new(bytes!("02"));
                    return Ok(Override::Rewrite((tx, block, state, overrides)));
                }
                Ok(Override::Continue)
            },
        )
    }

    // Startup safety guards: string shadowing a built-in, WS lifecycle, and duplicates panic.
    let shadow_err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = RpcServer::builder(
            reader.clone(),
            StandardEvmRules::new(CHAIN_ID, ForkSchedule::osaka()),
            ReadOnlyExtensions,
            RpcConfig::default(),
        )
        .method("eth_gasprice", |_ctx, ()| async move { Ok(U256::ZERO) });
    }));
    assert!(shadow_err.is_err(), "string must not shadow built-in");

    let ws_err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = RpcServer::builder(
            reader.clone(),
            StandardEvmRules::new(CHAIN_ID, ForkSchedule::osaka()),
            ReadOnlyExtensions,
            RpcConfig::default(),
        )
        .method("eth_subscribe", |_ctx, ()| async move { Ok(U256::ZERO) });
    }));
    assert!(ws_err.is_err(), "eth_subscribe must be rejected");

    let dup_err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = RpcServer::builder(
            reader.clone(),
            StandardEvmRules::new(CHAIN_ID, ForkSchedule::osaka()),
            ReadOnlyExtensions,
            RpcConfig::default(),
        )
        .method(
            methods::EthGasPrice,
            |_ctx, ()| async move { Ok(U256::ZERO) },
        )
        .method(
            methods::EthGasPrice,
            |_ctx, ()| async move { Ok(U256::ONE) },
        );
    }));
    assert!(dup_err.is_err(), "duplicate registration must panic");

    // Build server with PUBLIC_NAMESPACES only (debug disabled) + overrides + custom methods.
    let cfg = RpcConfig {
        namespaces: PUBLIC_NAMESPACES.iter().map(|s| (*s).to_owned()).collect(),
        ..RpcConfig::default()
    };
    let server = RpcServer::builder(
        reader,
        StandardEvmRules::new(CHAIN_ID, ForkSchedule::osaka()),
        ReadOnlyExtensions,
        cfg,
    )
    .with(FlatTipModule { tip: 77 })
    .with(oracle_wrap)
    .method(
        MyGetSlot,
        |ctx: MethodContext<_, _>, (addr, slot, block)| async move {
            let (_, state) = ctx.state_at(block.unwrap_or_default()).await?;
            Ok(state.storage(addr, slot).await?)
        },
    )
    .method("mychain_ping", |ctx, ()| async move {
        let head = ctx.head().await?;
        Ok(head.number())
    })
    .method_cost("mychain_ping", 2)
    .method("mychain_echo", |_ctx, raw: Value| async move { Ok(raw) })
    .method("mychain_readCounter", |ctx, ()| async move {
        let out = ctx
            .call(
                alloy_rpc_types_eth::TransactionRequest {
                    to: Some(TxKind::Call(CONTRACT_ADDR)),
                    input: alloy_rpc_types_eth::TransactionInput::new(bytes!("02")),
                    ..Default::default()
                },
                alloy_eips::BlockId::latest(),
                None,
                None,
            )
            .await?;
        match out {
            exoware_evm::Outcome::Success { output, .. } => Ok(output),
            other => Err(exoware_evm::RpcError::server(format!(
                "unexpected: {other:?}"
            ))),
        }
    })
    .method(methods::DebugGetRawHeader, |_ctx, (_id,)| async move {
        Ok(Some(bytes!("aa")))
    })
    .build();

    // 1. Overridden eth_gasPrice uses FlatTipModule (empty block 0 decreases base_fee by 12.5% -> 875_000_000 + tip 77).
    let gp: Value = serde_json::from_str(
        &server
            .handle(br#"{"jsonrpc":"2.0","id":1,"method":"eth_gasPrice","params":[]}"#)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(gp["result"], format!("{:#x}", 875_000_000u64 + 77));

    // 2. Wrapped eth_call: Respond, Rewrite, and Continue all work in one batch!
    let batch_req = json!([
        {"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to": format!("{oracle:#x}")}]},
        {"jsonrpc":"2.0","id":2,"method":"eth_call","params":[{"to": format!("{:#x}", Address::repeat_byte(0x9a))}]},
        {"jsonrpc":"2.0","id":3,"method":"eth_call","params":[{"to": format!("{contract:#x}"), "data": "0x02"}, "latest"]},
        {"jsonrpc":"2.0","id":4,"method":"mychain_getSlot","params":[format!("{contract:#x}"), "0x0"]},
        {"jsonrpc":"2.0","id":5,"method":"mychain_ping","params":[]},
        {"jsonrpc":"2.0","id":6,"method":"mychain_echo","params":{"hello": "world"}},
        {"jsonrpc":"2.0","id":7,"method":"mychain_readCounter","params":[]},
        {"jsonrpc":"2.0","id":8,"method":"debug_getRawHeader","params":["latest"]}
    ]);
    let batch_res: Vec<Value> = serde_json::from_str(
        &server
            .handle(&serde_json::to_vec(&batch_req).unwrap())
            .await
            .unwrap(),
    )
    .unwrap();
    let expected_42 = format!("{:#x}", B256::from(U256::from(42u64)));
    assert_eq!(batch_res[0]["result"], "0xdeadbeef", "Override::Respond");
    assert_eq!(batch_res[1]["result"], expected_42, "Override::Rewrite");
    assert_eq!(batch_res[2]["result"], expected_42, "Override::Continue");
    assert_eq!(batch_res[3]["result"], "0x2a", "typed custom RpcMethod");
    assert_eq!(batch_res[4]["result"], 0, "quick custom string method");
    assert_eq!(batch_res[5]["result"]["hello"], "world", "raw Value params");
    assert_eq!(
        batch_res[6]["result"], expected_42,
        "MethodContext::call on SimPool"
    );
    assert_eq!(
        batch_res[7]["error"]["code"], -32601,
        "namespace gate still blocks debug_* override when debug namespace is disabled"
    );

    // Bad params on custom typed method return -32602 automatically.
    let bad_params: Value = serde_json::from_str(
        &server
            .handle(
                br#"{"jsonrpc":"2.0","id":9,"method":"mychain_getSlot","params":["not-an-addr"]}"#,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(bad_params["error"]["code"], -32602);

    // Custom method also works over live WebSocket.
    let (addr, serve_fut) = server
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let _srv = tokio::spawn(serve_fut);
    let (mut ws, _) = connect_async(format!("ws://{addr}/")).await.unwrap();
    ws.send(WsMessage::Text(
        json!({"jsonrpc":"2.0","id":10,"method":"mychain_getSlot","params":[format!("{contract:#x}"), "0x0"]})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let ws_reply: Value =
        serde_json::from_str(&ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(ws_reply["id"], 10);
    assert_eq!(ws_reply["result"], "0x2a");
}
