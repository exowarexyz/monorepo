//! Starts an in-process Exoware simulator, executes and indexes a few blocks with a counter
//! contract, and serves standard Ethereum JSON-RPC over HTTP and WebSocket.
//!
//! Run with:
//! ```sh
//! cargo run -p exoware-evm --example local_rpc -- --port 8545
//! ```
//! Then query it with Foundry `cast` or `viem`:
//! ```sh
//! cast chain-id --rpc-url http://127.0.0.1:8545
//! cast block-number --rpc-url http://127.0.0.1:8545
//! cast call 0x1000000000000000000000000000000000000001 0x02 --rpc-url http://127.0.0.1:8545
//! ```

use alloy_consensus::{
    transaction::{Recovered, SignerRecoverable as _},
    Eip658Value, Header, Receipt, ReceiptEnvelope, SignableTransaction as _, TxEip1559,
    TxEnvelope as SignedEnvelope,
};
use alloy_eips::eip2718::Encodable2718 as _;
use alloy_primitives::{
    address, keccak256, Address, Bloom, Bytes, TxKind, B256, KECCAK256_EMPTY, U256,
};
use alloy_signer::SignerSync as _;
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{Revert, SolError as _};
use evm2::{
    bytecode::Bytecode,
    ethereum::TxEnvelope,
    evm::{AccountInfo, CacheDB, InMemoryDB},
};
use exoware_evm::{
    AccountDiff, BlockRecord, ChainIdentity, CodeDiff, ExecutionRules as _, ForkSchedule,
    GenesisAccount, PreparedBlock, Reader, RpcConfig, RpcServer, StandardEvmRules, StateDiff,
    StorageDiff, Writer, NAMESPACES,
};
use exoware_sdk::{StoreClient, StoreKeyPrefix, StoreWriteBatch};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
};

const CHAIN_ID: u64 = 31_337;
const CONTRACT_ADDR: Address = address!("0x1000000000000000000000000000000000000001");
const EVENT_TOPIC: B256 = B256::new([0xee; 32]);

/// Runtime bytecode:
/// - `0x01 || uint256(delta)`: adds `delta` to slot 0, logs `EVENT_TOPIC`, returns new sum
/// - `0x02`: returns slot 0
/// - `0x03`: reverts with `Error("boom")`
fn counter_bytecode() -> Bytes {
    let revert_data = Revert::from("boom").abi_encode();
    let mut code = Vec::new();
    let push_u8 = |buf: &mut Vec<u8>, v: u8| {
        buf.push(0x60);
        buf.push(v);
    };
    push_u8(&mut code, 0);
    code.push(0x35);
    push_u8(&mut code, 0);
    code.push(0x1a);
    code.push(0x80);
    push_u8(&mut code, 1);
    code.push(0x14);
    code.push(0x61);
    let add_dest_pos = code.len();
    code.extend_from_slice(&[0, 0]);
    code.push(0x57);
    code.push(0x80);
    push_u8(&mut code, 2);
    code.push(0x14);
    code.push(0x61);
    let get_dest_pos = code.len();
    code.extend_from_slice(&[0, 0]);
    code.push(0x57);
    push_u8(&mut code, 3);
    code.push(0x14);
    code.push(0x61);
    let rev_dest_pos = code.len();
    code.extend_from_slice(&[0, 0]);
    code.push(0x57);
    code.push(0x00);

    let add_dest = u16::try_from(code.len()).unwrap();
    code.push(0x5b);
    code.push(0x50);
    push_u8(&mut code, 1);
    code.push(0x35);
    push_u8(&mut code, 0);
    code.push(0x54);
    code.push(0x01);
    code.push(0x80);
    push_u8(&mut code, 0);
    code.push(0x55);
    code.push(0x80);
    push_u8(&mut code, 0);
    code.push(0x52);
    code.push(0x33);
    code.push(0x7f);
    code.extend_from_slice(EVENT_TOPIC.as_slice());
    push_u8(&mut code, 32);
    push_u8(&mut code, 0);
    code.push(0xa2);
    push_u8(&mut code, 32);
    push_u8(&mut code, 0);
    code.push(0xf3);

    let get_dest = u16::try_from(code.len()).unwrap();
    code.push(0x5b);
    code.push(0x50);
    push_u8(&mut code, 0);
    code.push(0x54);
    push_u8(&mut code, 0);
    code.push(0x52);
    push_u8(&mut code, 32);
    push_u8(&mut code, 0);
    code.push(0xf3);

    let rev_dest = u16::try_from(code.len()).unwrap();
    code.push(0x5b);
    for (idx, chunk) in revert_data.chunks(32).enumerate() {
        let mut word = [0u8; 32];
        word[..chunk.len()].copy_from_slice(chunk);
        code.push(0x7f);
        code.extend_from_slice(&word);
        push_u8(&mut code, u8::try_from(idx * 32).unwrap());
        code.push(0x52);
    }
    push_u8(&mut code, u8::try_from(revert_data.len()).unwrap());
    push_u8(&mut code, 0);
    code.push(0xfd);

    code[add_dest_pos..add_dest_pos + 2].copy_from_slice(&add_dest.to_be_bytes());
    code[get_dest_pos..get_dest_pos + 2].copy_from_slice(&get_dest.to_be_bytes());
    code[rev_dest_pos..rev_dest_pos + 2].copy_from_slice(&rev_dest.to_be_bytes());
    Bytes::from(code)
}

fn add_calldata(delta: u64) -> Bytes {
    let mut data = Vec::with_capacity(33);
    data.push(0x01);
    data.extend_from_slice(&U256::from(delta).to_be_bytes::<32>());
    Bytes::from(data)
}

fn sign_tx(
    signer: &PrivateKeySigner,
    nonce: u64,
    input: Bytes,
) -> (Bytes, B256, Recovered<TxEnvelope>) {
    let tx = TxEip1559 {
        chain_id: CHAIN_ID,
        nonce,
        gas_limit: 200_000,
        max_fee_per_gas: 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000,
        to: TxKind::Call(CONTRACT_ADDR),
        value: U256::ZERO,
        input,
        ..TxEip1559::default()
    };
    let sig = signer.sign_hash_sync(&tx.signature_hash()).unwrap();
    let signed = SignedEnvelope::from(tx.clone().into_signed(sig));
    let raw = Bytes::from(signed.encoded_2718());
    let hash = *signed.tx_hash();
    let sender = signed.recover_signer().unwrap();
    (
        raw,
        hash,
        Recovered::new_unchecked(TxEnvelope::Eip1559(tx), sender),
    )
}

fn execute_block(
    rules: &StandardEvmRules,
    db: &mut InMemoryDB,
    number: u64,
    parent_hash: B256,
    timestamp: u64,
    txs: &[(Bytes, B256, Recovered<TxEnvelope>)],
) -> (BlockRecord, StateDiff) {
    let beneficiary = Address::repeat_byte(0xfe);
    let base_fee = 1_000_000_000u64;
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

    let mut cumulative_gas = 0u64;
    let mut receipts = Vec::with_capacity(txs.len());
    let mut bloom = Bloom::default();
    let mut raw_txs = Vec::with_capacity(txs.len());
    let mut senders = Vec::with_capacity(txs.len());

    for (raw, _, recovered) in txs {
        let res = evm.transact(recovered).unwrap().detach();
        cumulative_gas = cumulative_gas.saturating_add(res.result.tx_gas_used());
        let receipt = Receipt {
            status: Eip658Value::Eip658(res.result.is_success()),
            cumulative_gas_used: cumulative_gas,
            logs: res.result.logs.clone(),
        }
        .with_bloom();
        bloom.accrue_bloom(&receipt.logs_bloom);
        receipts.push(ReceiptEnvelope::Eip1559(receipt));
        raw_txs.push(raw.clone());
        senders.push(recovered.signer());
        evm.overlay_db_mut().commit_pending(&res.pending_state);
    }

    header.gas_used = cumulative_gas;
    header.logs_bloom = bloom;
    let overlay = &evm.overlay_db().cache;
    let mut diff = StateDiff::default();
    for (&addr, maybe_info) in &overlay.accounts {
        match maybe_info {
            Some(info) => diff.accounts.push(AccountDiff {
                address: addr,
                exists: true,
                balance: info.balance,
                nonce: info.nonce,
                code_hash: info.code_hash,
            }),
            None => diff.accounts.push(AccountDiff {
                address: addr,
                exists: false,
                balance: U256::ZERO,
                nonce: 0,
                code_hash: KECCAK256_EMPTY,
            }),
        }
    }
    for (&addr, acct_storage) in &overlay.storage {
        for (&slot, &value) in &acct_storage.slots {
            diff.storage.push(StorageDiff {
                address: addr,
                slot,
                value,
            });
        }
    }
    for (&hash, bytecode) in &overlay.contracts {
        if !bytecode.is_empty() && !db.cache.contracts.contains_key(&hash) {
            diff.code.push(CodeDiff {
                hash,
                code: bytecode.original_bytes(),
            });
        }
    }
    db.cache.merge(overlay.clone());

    let block = BlockRecord::new(header, raw_txs, senders, receipts);
    (block, diff)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let port: u16 = std::env::args()
        .skip_while(|arg| arg != "--port")
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(8545);

    let (_sim, store_url) = exoware_simulator::open_temp().await?;
    let client = StoreClient::new(&store_url);
    let space = client.prefixed(StoreKeyPrefix::identity());

    let signer = PrivateKeySigner::random();
    let alice = signer.address();
    let runtime = counter_bytecode();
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
    let writer = Writer::create(space.clone(), chain, &mut batch).await?;
    let reader = Reader::from_store(space, chain);

    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &alice,
        AccountInfo::new(
            U256::from(10_000_000_000_000_000_000u128),
            0,
            KECCAK256_EMPTY,
            None,
        ),
    );
    db.insert_account_info(
        &CONTRACT_ADDR,
        AccountInfo::new(
            U256::ZERO,
            1,
            code_hash,
            Some(Bytecode::from_stored(runtime.clone())),
        ),
    );
    db.cache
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
    let txs_b1 = vec![
        sign_tx(&signer, 0, add_calldata(10)),
        sign_tx(&signer, 1, add_calldata(25)),
        sign_tx(&signer, 2, add_calldata(7)),
    ];
    let tx2_hash = txs_b1[2].1;
    let (b1, b1_diff) = execute_block(&rules, &mut db, 1, b0.hash, 1_700_000_012, &txs_b1);

    let b0 = PreparedBlock::ethereum(&b0, &StateDiff::default(), &rules)?;
    let b1 = PreparedBlock::ethereum(&b1, &b1_diff, &rules)?;
    writer.stage_genesis(&alloc, &mut batch)?;
    writer.stage_block_atomic(&b0, &mut batch)?;
    writer.stage_block_atomic(&b1, &mut batch)?;
    reader.advance_min_sequence(batch.commit(&client).await?);

    let config = RpcConfig {
        rate_limit_per_sec: 0,
        namespaces: NAMESPACES.iter().map(|s| (*s).to_owned()).collect(),
        ..RpcConfig::default()
    };
    let server = RpcServer::new(reader, rules, config);
    let (bound, serve_fut) = server
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .await?;

    println!("RPC_URL=http://{bound}");
    println!("CHAIN_ID={CHAIN_ID}");
    println!("ALICE={alice:#x}");
    println!("CONTRACT={CONTRACT_ADDR:#x}");
    println!("TX2={tx2_hash:#x}");

    tokio::select! {
        res = serve_fut => { res?; }
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}
