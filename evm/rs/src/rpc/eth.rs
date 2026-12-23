//! Method dispatch and `eth_*`, `net_*`, `web3_*`, and `txpool_*` JSON-RPC handlers.
//!
//! Every request that reads the chain takes one snapshot, and makes all reads through it. So a block
//! published meanwhile never mixes two heights within one call. A handler registered with
//! [`RpcBuilder`](crate::RpcBuilder) and the built-in method it delegates to share the snapshot. Only
//! `eth_sendRawTransactionSync` takes more, because it waits for a later block.

use crate::{
    blocks::{BlockRef, MinedReceipt},
    execution::{
        sim::{compute_access_list, estimate_gas, CallTx, Outcome, Runner, SimContext, SimMode},
        ExecutionError, ExecutionRules,
    },
    logs,
    reader::{ReadError, Snapshot},
    recent::Block,
    rows::{Exec, Tx},
    rpc::{
        convert, debug,
        error::{RpcError, RpcResult, LIMIT_EXCEEDED, METHOD_NOT_FOUND, SYNC_TIMEOUT},
        filters::{Kind, Poll},
        height,
        limits::{Exhausted, LogBudget},
        params::{none, one, parse},
        Elements, ExtensionError, Inner, Payload, Request, RpcExtensions,
    },
    types::{log_json_bytes, HeaderRecord},
};
use alloy_consensus::{transaction::Recovered, Transaction as _, TxEnvelope};
use alloy_eips::{eip2718::Encodable2718 as _, BlockId, BlockNumberOrTag};
use alloy_primitives::{keccak256, Address, Bytes, B256, U256, U64};
use alloy_rpc_types_eth::{
    state::StateOverride, AccessListResult, BlockOverrides, FeeHistory, Filter, FilterBlockOption,
    FilterChanges, Index, Log, TransactionReceipt, TransactionRequest,
};
use alloy_rpc_types_txpool::{
    TxpoolContent, TxpoolContentFrom, TxpoolInspect, TxpoolInspectSummary, TxpoolStatus,
};
use alloy_serde::JsonStorageKey;
use evm2::evm::{r#async::AsyncDatabase as _, AccountInfo};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::broadcast::{self, error::RecvError};

const TIP_SAMPLE_BLOCKS: u64 = 20;
const TIP_PERCENTILE: usize = 60;
const MAX_FEE_HISTORY: u64 = 1_024;
const MAX_REWARD_PERCENTILES: usize = 100;
const YIELD_EVERY: u64 = 16;
const SYNC_MARGIN: Duration = Duration::from_secs(1);
const MIN_ARRAY_ENVELOPE: usize = r#"{"jsonrpc":"2.0","id":1,"result":[]}"#.len();

type CallParams = (
    TransactionRequest,
    Option<BlockId>,
    Option<StateOverride>,
    Option<Box<BlockOverrides>>,
);

async fn breathe(step: u64) {
    if step % YIELD_EVERY == YIELD_EVERY.saturating_sub(1) {
        tokio::task::yield_now().await;
    }
}

fn nullary<T: Serialize + ?Sized>(req: &Request, params: &Value, value: &T) -> RpcResult<Payload> {
    none(params)?;
    req.result(value)
}

/// Answers with `view` of what `read` returns for block `id`, or null if it is not published.
pub(crate) async fn of_block<R: ExecutionRules, X: RpcExtensions, T, V: Serialize, F>(
    node: &Inner<R, X>,
    req: &Request,
    id: impl Into<BlockId>,
    read: impl FnOnce(Snapshot, BlockRef) -> F,
    view: impl FnOnce(T) -> Result<V, ReadError>,
) -> RpcResult<Payload>
where
    F: Future<Output = Result<Option<T>, ReadError>>,
{
    let found = match node.snapshot(req).await? {
        Some(snapshot) => match node.locate(&snapshot, id.into()).await? {
            Some(at) => read(snapshot, at).await?,
            None => None,
        },
        None => None,
    };
    req.result(&found.map(view).transpose()?)
}

pub(crate) async fn call<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    method: &str,
    params: Value,
) -> RpcResult<Payload> {
    if !node.serves(method) {
        return Err(RpcError::method_not_found(method));
    }
    match method.split_once('_').map_or(method, |(ns, _)| ns) {
        "web3" | "net" | "txpool" => node_info(node, req, method, params),
        "debug" | "trace" => Box::pin(debug::call(node, req, method, params)).await,
        _ => Box::pin(chain(node, req, method, params)).await,
    }
}

fn node_info<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    method: &str,
    params: Value,
) -> RpcResult<Payload> {
    let ext = &node.extensions;
    match method {
        "web3_clientVersion" => nullary(req, &params, &node.config.client_version),
        "web3_sha3" => req.result(&keccak256(one::<Bytes>(params)?)),
        "net_version" => nullary(req, &params, &node.rules.chain_id().to_string()),
        "net_listening" => nullary(req, &params, &true),
        "net_peerCount" => nullary(req, &params, &U64::from(ext.peer_count())),
        "txpool_status" => {
            let (pending, queued) = ext
                .pool_status()
                .ok_or_else(|| RpcError::method_not_found(method))?;
            none(&params)?;
            req.result(&TxpoolStatus { pending, queued })
        }
        "txpool_content" => {
            let content = ext
                .pool_content()
                .ok_or_else(|| RpcError::method_not_found(method))?;
            none(&params)?;
            let pooled = |txs| by_sender(txs, convert::pending_transaction);
            req.result(&TxpoolContent {
                pending: pooled(content.pending),
                queued: pooled(content.queued),
            })
        }
        "txpool_contentFrom" => {
            let address: Address = match one(params) {
                Ok(address) => address,
                Err(param_err) => {
                    if ext.pool_content_from(Address::ZERO).is_none() {
                        return Err(RpcError::method_not_found(method));
                    }
                    return Err(param_err);
                }
            };
            let content = ext
                .pool_content_from(address)
                .ok_or_else(|| RpcError::method_not_found(method))?;
            let from = |txs: Vec<Recovered<TxEnvelope>>| {
                txs.into_iter()
                    .map(|tx| (tx.nonce().to_string(), convert::pending_transaction(tx)))
                    .collect()
            };
            req.result(&TxpoolContentFrom {
                pending: from(content.pending),
                queued: from(content.queued),
            })
        }
        "txpool_inspect" => {
            let content = ext
                .pool_content()
                .ok_or_else(|| RpcError::method_not_found(method))?;
            none(&params)?;
            let inspect = |txs| by_sender(txs, |tx| TxpoolInspectSummary::from_tx(tx.into_inner()));
            req.result(&TxpoolInspect {
                pending: inspect(content.pending),
                queued: inspect(content.queued),
            })
        }
        _ => Err(RpcError::method_not_found(method)),
    }
}

async fn chain<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    method: &str,
    params: Value,
) -> RpcResult<Payload> {
    match method {
        "eth_chainId" => nullary(req, &params, &U64::from(node.rules.chain_id())),
        "eth_blockNumber" => {
            none(&params)?;
            let snapshot = node.snapshot(req).await?;
            let head = snapshot.map_or(0, |snapshot| snapshot.head().number);
            req.result(&U64::from(head))
        }
        "eth_syncing" => nullary(req, &params, &node.extensions.sync_status()),
        "eth_hashrate" => nullary(req, &params, &U64::ZERO),
        "eth_blobBaseFee" => {
            none(&params)?;
            let fee = match node.snapshot(req).await? {
                Some(snapshot) => {
                    let head = snapshot.head_header().await?;
                    node.rules.blob_base_fee(&head.header)
                }
                None => 0,
            };
            req.result(&U256::from(fee))
        }
        "eth_accounts" => nullary::<[Address]>(req, &params, &[]),
        "eth_mining" => nullary(req, &params, &false),
        "eth_protocolVersion" => nullary(req, &params, &U64::from(69)),
        "eth_gasPrice" => {
            none(&params)?;
            let snapshot = node.snapshot(req).await?.ok_or_else(no_blocks)?;
            let (head, tip) = suggested_tip(node, &snapshot).await?;
            let base = u128::from(node.rules.next_base_fee(&head.header));
            req.result(&U256::from(base.saturating_add(tip)))
        }
        "eth_maxPriorityFeePerGas" => {
            none(&params)?;
            let tip = match node.snapshot(req).await? {
                Some(snapshot) => suggested_tip(node, &snapshot).await?.1,
                None => node.config.min_priority_fee,
            };
            req.result(&U256::from(tip))
        }
        "eth_feeHistory" => fee_history(node, req, params).await,
        "eth_coinbase" => {
            none(&params)?;
            let snapshot = node.snapshot(req).await?.ok_or_else(no_blocks)?;
            let head = snapshot.head_header().await?;
            req.result(&node.extensions.coinbase(&head.header))
        }
        "eth_getBalance" => {
            let (address, block): (Address, Option<BlockId>) = parse(params, 2)?;
            let account = account_at(node, req, address, block.unwrap_or_default()).await?;
            req.result(&account.map_or(U256::ZERO, |info| info.balance))
        }
        "eth_getTransactionCount" => {
            let (address, block): (Address, Option<BlockId>) = parse(params, 2)?;
            let block = block.unwrap_or_default();
            let nonce = account_at(node, req, address, block)
                .await?
                .map_or(0, |info| info.nonce);
            let pooled = if block == BlockId::pending() {
                node.extensions.pending_nonce(address)
            } else {
                None
            };
            req.result(&U64::from(nonce.max(pooled.unwrap_or_default())))
        }
        "eth_getCode" => {
            let (address, block): (Address, Option<BlockId>) = parse(params, 2)?;
            req.result(&code_at(node, req, address, block.unwrap_or_default()).await?)
        }
        "eth_getStorageAt" => {
            let (address, slot, block): (Address, U256, Option<BlockId>) = parse(params, 3)?;
            let (_, mut state) = node.state_at(req, block.unwrap_or_default()).await?;
            req.result(&B256::from(state.get_storage(address, slot).await?))
        }
        "eth_getProof" => get_proof(node, req, params).await,
        _ => transactions(node, req, method, params).await,
    }
}

async fn get_proof<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    params: Value,
) -> RpcResult<Payload> {
    if !node.extensions.supports_proof() {
        return Err(RpcError::method_not_found("eth_getProof"));
    }
    let (address, keys, block): (Address, Vec<JsonStorageKey>, Option<BlockId>) = parse(params, 3)?;
    let (number, _) = node.state_at(req, block.unwrap_or_default()).await?;
    match node.extensions.get_proof(address, keys, number).await {
        Ok(proof) => req.result(&proof),
        Err(ExtensionError::Unsupported) => Err(RpcError::method_not_found("eth_getProof")),
        Err(ExtensionError::Rejected(msg)) => Err(RpcError::server(msg)),
        Err(ExtensionError::Unavailable(detail)) => {
            Err(RpcError::server("proof service unavailable").with_detail(detail))
        }
    }
}

async fn transactions<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    method: &str,
    params: Value,
) -> RpcResult<Payload> {
    match method {
        "eth_call" => {
            let (request, block, state, overrides): CallParams = parse(params, 4)?;
            let run = |req: &Request, runner: &mut Runner<R>, call: CallTx| {
                let outcome = runner.call(&call.build(call.gas())?)?;
                let output = match outcome {
                    Outcome::Success { output, .. } => output,
                    Outcome::Revert { output, .. } => return Err(req.reverted(&output)),
                    Outcome::Halt { reason, .. } => return Err(RpcError::server(reason)),
                };
                req.result(&output)
            };
            simulate_call(
                node,
                req,
                request,
                block.unwrap_or_default(),
                state,
                overrides,
                run,
            )
            .await
        }
        "eth_estimateGas" => {
            let (request, block, state, overrides): CallParams = parse(params, 4)?;
            let run = |req: &Request, runner: &mut Runner<R>, call: CallTx| {
                let estimated = match estimate_gas(runner, &call) {
                    Ok(gas) => gas,
                    Err(ExecutionError::Reverted(output)) => return Err(req.reverted(&output)),
                    Err(err) => return Err(err.into()),
                };
                req.result(&U64::from(estimated))
            };
            simulate_call(
                node,
                req,
                request,
                block.unwrap_or_else(BlockId::pending),
                state,
                overrides,
                run,
            )
            .await
        }
        "eth_createAccessList" => create_access_list(node, req, params).await,
        "eth_sendRawTransaction" => {
            if !node.extensions.supports_submit() {
                return Err(RpcError::method_not_found(method));
            }
            let raw: Bytes = one(params)?;
            req.reserve_for_result(68)?;
            req.result(&submit(node, raw).await?)
        }
        "eth_sendRawTransactionSync" => {
            if !node.extensions.supports_submit() {
                return Err(RpcError::method_not_found(method));
            }
            send_raw_sync(node, req, params).await
        }
        "eth_getTransactionByHash" => transaction_by_hash(node, req, one(params)?).await,
        "eth_getRawTransactionByHash" => raw_transaction_by_hash(node, req, one(params)?).await,
        "eth_getTransactionByBlockHashAndIndex" => {
            let (hash, index): (B256, Index) = parse(params, 2)?;
            transaction_at(node, req, hash, index).await
        }
        "eth_getTransactionByBlockNumberAndIndex" => {
            let (tag, index): (BlockNumberOrTag, Index) = parse(params, 2)?;
            transaction_at(node, req, tag, index).await
        }
        "eth_getTransactionReceipt" => {
            let hash = one(params)?;
            let receipt = match node.snapshot(req).await? {
                Some(snapshot) => snapshot.receipt(hash).await?,
                None => None,
            };
            req.result(&receipt.map(convert::receipt))
        }
        _ => blocks(node, req, method, params).await,
    }
}

async fn transaction_at<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    id: impl Into<BlockId>,
    Index(index): Index,
) -> RpcResult<Payload> {
    // No block has a transaction at the largest index.
    let index = u32::try_from(index).unwrap_or(u32::MAX);
    let read = async |snapshot: Snapshot, at| snapshot.transaction_at(at, index).await;
    of_block(node, req, id, read, |(header, tx)| {
        let tx = tx.map(|tx| convert::transaction(&header, &*node.rules, index, tx));
        Ok(tx.transpose()?)
    })
    .await
}

pub(crate) async fn find_transaction<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    hash: B256,
) -> RpcResult<Option<(HeaderRecord, u32, Tx)>> {
    Ok(match node.snapshot(req).await? {
        Some(snapshot) => snapshot.transaction(hash).await?,
        None => None,
    })
}

/// Looks for a receipt at the newest head, which may be above that of the request, because the
/// transaction was just submitted.
async fn find_new_receipt<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    hash: B256,
) -> RpcResult<Option<MinedReceipt>> {
    Ok(match node.reader.snapshot().await? {
        Some(snapshot) => snapshot.receipt(hash).await?,
        None => None,
    })
}

async fn transaction_by_hash<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    hash: B256,
) -> RpcResult<Payload> {
    if let Some((header, index, tx)) = find_transaction(node, req, hash).await? {
        let tx = convert::transaction(&header, &*node.rules, index, tx);
        return req.result(&tx.map_err(ReadError::from)?);
    }
    let pending = node.extensions.pending_transaction(hash);
    req.result(&pending.map(convert::pending_transaction))
}

async fn raw_transaction_by_hash<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    hash: B256,
) -> RpcResult<Payload> {
    if let Some((_, _, tx)) = find_transaction(node, req, hash).await? {
        return req.result(&tx.raw);
    }
    let pending = node.extensions.pending_transaction(hash);
    req.result(&pending.map(|tx| Bytes::from(tx.inner().encoded_2718())))
}

async fn block<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    id: impl Into<BlockId>,
    full: bool,
) -> RpcResult<Payload> {
    if full {
        let read = async |snapshot: Snapshot, at| snapshot.body(at).await;
        return of_block(node, req, id, read, |body| {
            Ok(convert::full_block(body, &*node.rules)?)
        })
        .await;
    }
    let read = async |snapshot: Snapshot, at| snapshot.tx_hashes(at).await;
    of_block(node, req, id, read, |(header, hashes, withdrawals)| {
        Ok(convert::hashed_block(header, hashes, withdrawals))
    })
    .await
}

async fn header<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    id: impl Into<BlockId>,
) -> RpcResult<Payload> {
    let read = async |snapshot: Snapshot, at| snapshot.header(at).await;
    of_block(node, req, id, read, |header| Ok(convert::header(header))).await
}

async fn tx_count<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    id: impl Into<BlockId>,
) -> RpcResult<Payload> {
    let read = async |snapshot: Snapshot, at| snapshot.header(at).await;
    of_block(node, req, id, read, |header| {
        Ok(U64::from(header.tx_count as u64))
    })
    .await
}

/// Zero for every published block, which has no uncles.
async fn uncle_count<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    id: impl Into<BlockId>,
) -> RpcResult<Payload> {
    let read = async |snapshot: Snapshot, at| {
        let published = snapshot.is_published(at).await?;
        Ok(published.then_some(U64::ZERO))
    };
    of_block(node, req, id, read, Ok).await
}

async fn blocks<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    method: &str,
    params: Value,
) -> RpcResult<Payload> {
    match method {
        "eth_getBlockByNumber" => {
            let (tag, full): (BlockNumberOrTag, Option<bool>) = parse(params, 2)?;
            block(node, req, tag, full.unwrap_or_default()).await
        }
        "eth_getBlockByHash" => {
            let (hash, full): (B256, Option<bool>) = parse(params, 2)?;
            block(node, req, hash, full.unwrap_or_default()).await
        }
        "eth_getHeaderByNumber" => header(node, req, one::<BlockNumberOrTag>(params)?).await,
        "eth_getHeaderByHash" => header(node, req, one::<B256>(params)?).await,
        "eth_getBlockReceipts" => {
            let read = async |snapshot: Snapshot, at| snapshot.receipts(at).await;
            of_block(node, req, one::<BlockId>(params)?, read, |receipts| {
                Ok(receipts
                    .into_iter()
                    .map(convert::receipt)
                    .collect::<Vec<_>>())
            })
            .await
        }
        "eth_getBlockTransactionCountByNumber" => {
            tx_count(node, req, one::<BlockNumberOrTag>(params)?).await
        }
        "eth_getBlockTransactionCountByHash" => tx_count(node, req, one::<B256>(params)?).await,
        "eth_getUncleCountByBlockNumber" => {
            uncle_count(node, req, one::<BlockNumberOrTag>(params)?).await
        }
        "eth_getUncleCountByBlockHash" => uncle_count(node, req, one::<B256>(params)?).await,
        "eth_getUncleByBlockNumberAndIndex" => {
            parse::<(BlockNumberOrTag, Index)>(params, 2)?;
            req.result(&Value::Null)
        }
        "eth_getUncleByBlockHashAndIndex" => {
            parse::<(B256, Index)>(params, 2)?;
            req.result(&Value::Null)
        }
        "eth_getLogs" => get_logs(node, req, &one(params)?).await,
        "eth_newFilter" => {
            let filter: Filter = one(params)?;
            node.check_filter(&filter)?;
            let FilterBlockOption::Range { from_block, .. } = filter.block_option else {
                return Err(RpcError::invalid_params("filters cannot use blockHash"));
            };
            let next = match (node.snapshot(req).await?, from_block) {
                (_, Some(BlockNumberOrTag::Number(number))) => number,
                (Some(snapshot), Some(tag)) => height(&snapshot, tag),
                (Some(snapshot), None) => snapshot.head().number.saturating_add(1),
                (None, _) => 0,
            };
            req.reserve_for_result(68)?;
            req.result(&node.filters.install(
                req.client,
                Kind::Logs {
                    filter: Box::new(filter),
                    next,
                },
            )?)
        }
        "eth_newBlockFilter" => {
            none(&params)?;
            let snapshot = node.snapshot(req).await?;
            let next = snapshot.map_or(0, |snapshot| snapshot.head().number.saturating_add(1));
            req.reserve_for_result(68)?;
            req.result(&node.filters.install(req.client, Kind::Blocks { next })?)
        }
        "eth_newPendingTransactionFilter" => {
            let Some(hashes) = node.extensions.subscribe_pending() else {
                return Err(RpcError::method_not_found(method));
            };
            if one::<Option<bool>>(params)? == Some(true) {
                return Err(RpcError::invalid_params(
                    "full pending transaction filters are not supported",
                ));
            }
            req.reserve_for_result(68)?;
            req.result(&node.filters.install(req.client, Kind::Pending { hashes })?)
        }
        "eth_uninstallFilter" => req.result(&node.filters.uninstall(one(params)?)),
        "eth_getFilterChanges" => filter_changes(node, req, one(params)?).await,
        "eth_getFilterLogs" => {
            let filter = node.filters.log_filter(one(params)?)?;
            get_logs(node, req, &filter).await
        }
        "eth_subscribe" | "eth_unsubscribe" => Err(RpcError::new(
            METHOD_NOT_FOUND,
            "eth_subscribe and eth_unsubscribe need a WebSocket, and cannot be part of a batch",
        )),
        "eth_simulateV1" => Err(RpcError::unsupported(method, "use eth_call with overrides")),
        "eth_sign"
        | "eth_signTransaction"
        | "eth_signTypedData"
        | "eth_signTypedData_v3"
        | "eth_signTypedData_v4"
        | "eth_sendTransaction"
        | "personal_sign" => Err(RpcError::unsupported(
            method,
            "this server holds no user keys",
        )),
        _ => Err(RpcError::method_not_found(method)),
    }
}

async fn account_at<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    address: Address,
    block: BlockId,
) -> RpcResult<Option<AccountInfo>> {
    let (_, mut state) = node.state_at(req, block).await?;
    Ok(state.get_account(address).await?)
}

async fn code_at<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    address: Address,
    block: BlockId,
) -> RpcResult<Bytes> {
    let (_, mut state) = node.state_at(req, block).await?;
    let account = state
        .get_account(address)
        .await?
        .filter(|account| !account.is_empty_code_hash());
    let Some(account) = account else {
        return Ok(Bytes::new());
    };
    Ok(state
        .get_code_by_hash(account.code_hash)
        .await?
        .original_bytes())
}

pub(crate) fn no_blocks() -> RpcError {
    RpcError::server("no blocks published yet")
}

/// Computes the tip to suggest at the head of `snapshot`. Also returns the header of the head, which
/// comes with the rows the tip needs.
async fn suggested_tip<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    snapshot: &Snapshot,
) -> RpcResult<(HeaderRecord, u128)> {
    let head = snapshot.head().number;
    let oldest = head.saturating_sub(TIP_SAMPLE_BLOCKS - 1);
    let fees = snapshot.fees(oldest, head).await?;
    let (header, execs) = fees.ok_or_else(no_blocks)?;
    let mut tips: Vec<u128> = Vec::new();
    for exec in execs {
        let txs = exec.map_err(ReadError::from)?.txs;
        tips.extend(txs.iter().filter(|tx| tx.sampled).map(|tx| tx.tip));
    }
    tips.sort_unstable();
    let index = tips.len().saturating_mul(TIP_PERCENTILE) / 100;
    let sampled = tips
        .get(index)
        .or_else(|| tips.last())
        .copied()
        .unwrap_or_default();
    Ok((header, sampled.max(node.config.min_priority_fee)))
}

async fn fee_history<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    params: Value,
) -> RpcResult<Payload> {
    let (count, newest_tag, percentiles): (U64, BlockNumberOrTag, Option<Vec<f64>>) =
        parse(params, 3)?;
    let count = count.to::<u64>().min(MAX_FEE_HISTORY);
    if let Some(percentiles) = &percentiles {
        if percentiles.len() > MAX_REWARD_PERCENTILES {
            return Err(RpcError::invalid_params(format!(
                "at most {MAX_REWARD_PERCENTILES} reward percentiles are allowed"
            )));
        }
        let ordered = percentiles
            .windows(2)
            .all(|pair| matches!(pair, [a, b] if a <= b));
        if !ordered || percentiles.iter().any(|p| !(0.0..=100.0).contains(p)) {
            return Err(RpcError::invalid_params("invalid reward percentiles"));
        }
    }
    let mut history = FeeHistory::default();
    if count == 0 {
        return req.result(&history);
    }
    let Some(snapshot) = node.snapshot(req).await? else {
        return req.result(&history);
    };
    let newest = height(&snapshot, newest_tag).min(snapshot.head().number);
    let oldest = newest.saturating_add(1).saturating_sub(count);
    let Some((header, execs)) = snapshot.fees(oldest, newest).await? else {
        return req.result(&history);
    };
    history.oldest_block = oldest;
    let mut rewards = Vec::new();
    for (step, exec) in (0u64..).zip(execs) {
        breathe(step).await;
        let exec = exec.map_err(ReadError::from)?;
        history.base_fee_per_gas.push(u128::from(exec.base_fee));
        history
            .gas_used_ratio
            .push(ratio(exec.gas_used, exec.gas_limit));
        history.base_fee_per_blob_gas.push(exec.blob_base_fee);
        history
            .blob_gas_used_ratio
            .push(ratio(exec.blob_gas_used, exec.blob_gas_limit));
        if let Some(percentiles) = &percentiles {
            rewards.push(block_rewards(&exec, percentiles));
        }
    }
    history
        .base_fee_per_gas
        .push(u128::from(node.rules.next_base_fee(&header.header)));
    history
        .base_fee_per_blob_gas
        .push(node.rules.next_blob_base_fee(&header.header));
    history.reward = percentiles.map(|_| rewards);
    req.result(&history)
}

async fn submit<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    raw: Bytes,
) -> RpcResult<B256> {
    node.extensions
        .submit_raw_transaction(raw)
        .await
        .map_err(|err| match err {
            ExtensionError::Unsupported => RpcError::method_not_found("eth_sendRawTransaction"),
            ExtensionError::Rejected(msg) => RpcError::server(msg),
            ExtensionError::Unavailable(detail) => {
                RpcError::server("transaction submission service unavailable").with_detail(detail)
            }
        })
}

fn with_tx_hash(err: RpcError, hash: B256) -> RpcError {
    err.with_data(Value::String(format!("{hash:#x}")))
}

fn with_tx_hash_fitting(req: &Request, err: RpcError, hash: B256) -> RpcError {
    let full = with_tx_hash(err, hash);
    if req.error_fits_reserved(&full) {
        return full;
    }
    let compact = with_tx_hash(RpcError::new(full.code, "transaction admitted"), hash);
    if req.error_fits_reserved(&compact) {
        compact
    } else {
        full
    }
}

fn reserve_sync_error(req: &Request, timeout: Duration) -> RpcResult<()> {
    let timeout_err = with_tx_hash(
        RpcError::new(
            SYNC_TIMEOUT,
            format!(
                "The transaction was added to the transaction pool but wasn't processed in {}ms.",
                timeout.as_millis()
            ),
        ),
        B256::ZERO,
    );
    let limit_err = with_tx_hash(RpcError::from(Exhausted::Client), B256::ZERO);
    req.reserve_for_error(&timeout_err)?;
    req.reserve_for_error(&limit_err)
}

/// Waits until the transaction with `hash` is published. `blocks` must have been opened before it was
/// submitted, so that no block is missed between the lookup and the wait.
async fn wait_included<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    hash: B256,
    mut blocks: broadcast::Receiver<Arc<Block>>,
) -> RpcResult<TransactionReceipt> {
    let mut found = find_new_receipt(node, hash).await?;
    loop {
        if let Some(receipt) = found {
            return Ok(convert::receipt(receipt));
        }
        found = match blocks.recv().await {
            Ok(block) => block.receipt(hash).map_err(ReadError::from)?,
            Err(RecvError::Lagged(_)) => find_new_receipt(node, hash).await?,
            Err(RecvError::Closed) => return Err(RpcError::server("server is shutting down")),
        };
    }
}

async fn send_raw_sync<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    params: Value,
) -> RpcResult<Payload> {
    let (raw, timeout_ms): (Bytes, Option<U64>) = parse(params, 2)?;
    let timeout = timeout_ms
        .map_or(node.config.send_sync_timeout, |ms| {
            Duration::from_millis(ms.to::<u64>())
        })
        .min(node.config.send_sync_max_timeout);
    reserve_sync_error(req, timeout)?;
    let started = Instant::now();
    let latest = req.deadline.checked_sub(SYNC_MARGIN).unwrap_or(started);
    let give_up = started
        .checked_add(timeout)
        .map_or(latest, |at| at.min(latest));
    let blocks = node.feed.subscribe();
    let raw_hash = keccak256(&raw);
    let hash = match submit(node, raw).await {
        Ok(hash) => hash,
        Err(err) => {
            if let Ok(Some(receipt)) = find_new_receipt(node, raw_hash).await {
                return req
                    .result(&convert::receipt(receipt))
                    .map_err(|err| with_tx_hash_fitting(req, err, raw_hash));
            }
            return Err(err);
        }
    };
    match tokio::time::timeout_at(give_up.into(), wait_included(node, hash, blocks)).await {
        Ok(Ok(receipt)) => req
            .result(&receipt)
            .map_err(|err| with_tx_hash_fitting(req, err, hash)),
        Ok(Err(err)) => Err(with_tx_hash_fitting(req, err, hash)),
        Err(_) => Err(with_tx_hash_fitting(
            req,
            RpcError::new(
                SYNC_TIMEOUT,
                format!(
                    "The transaction was added to the transaction pool but wasn't processed in {}ms.",
                    started.elapsed().as_millis()
                ),
            ),
            hash,
        )),
    }
}

struct LogLimitsCheck {
    count: usize,
    bytes: usize,
    max_logs: usize,
    max_bytes: usize,
}

impl LogLimitsCheck {
    const fn new(max_logs: usize, max_bytes: usize) -> Self {
        Self {
            count: 0,
            bytes: MIN_ARRAY_ENVELOPE,
            max_logs,
            max_bytes,
        }
    }

    fn record(&mut self, log: &alloy_primitives::Log) -> RpcResult<usize> {
        let est = log_json_bytes(log);
        self.count = self.count.saturating_add(1);
        if self.count > self.max_logs {
            return Err(RpcError::limit(format!(
                "query returns more than {} logs",
                self.max_logs
            )));
        }
        self.bytes = self.bytes.saturating_add(est);
        if self.bytes > self.max_bytes {
            return Err(RpcError::limit(format!(
                "query returns more than {} bytes of logs; narrow the block range or the filter",
                self.max_bytes
            )));
        }
        Ok(est)
    }
}

struct LogStream {
    out: Elements,
    limits: LogLimitsCheck,
}

impl LogStream {
    fn new(req: &Request, max_logs: usize, max_bytes: usize) -> RpcResult<Self> {
        Ok(Self {
            out: req.elements()?,
            limits: LogLimitsCheck::new(max_logs, max_bytes),
        })
    }

    fn lend_log_budget(&mut self) -> LogBudget {
        self.out.lend_log_budget()
    }

    fn extend_reserved(&mut self, logs: Vec<Log>, budget: &LogBudget) -> RpcResult<()> {
        self.out.reclaim_log_budget(budget);
        for log in logs {
            let est = self.limits.record(&log.inner)?;
            let granted = budget.take_reserved(est);
            self.out.push_with_granted(&log, granted)?;
        }
        Ok(())
    }

    fn append(&mut self, filter: &Filter, receipts: Vec<MinedReceipt>) -> RpcResult<()> {
        for log in receipts.into_iter().flat_map(convert::receipt_logs) {
            if filter.matches(&log.inner) {
                self.limits.record(&log.inner)?;
                self.out.push(&log)?;
            }
        }
        Ok(())
    }

    fn finish(self) -> RpcResult<Payload> {
        self.out.finish()
    }
}

async fn get_logs<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    filter: &Filter,
) -> RpcResult<Payload> {
    node.check_filter(filter)?;
    let snapshot = node.snapshot(req).await?;
    match filter.block_option {
        FilterBlockOption::AtBlockHash(hash) => {
            let unknown = || RpcError::server("unknown block");
            let snapshot = snapshot.ok_or_else(unknown)?;
            let at = snapshot.find_block(hash).await?.ok_or_else(unknown)?;
            let receipts = snapshot.receipts(at).await?.ok_or_else(unknown)?;
            let mut stream = LogStream::new(
                req,
                node.config.max_log_results,
                node.config.max_response_bytes,
            )?;
            stream.append(filter, receipts)?;
            stream.finish()
        }
        FilterBlockOption::Range {
            from_block,
            to_block,
        } => {
            let Some(snapshot) = snapshot else {
                return req.result(&Vec::<Log>::new());
            };
            let head = snapshot.head().number;
            let from = from_block.map_or(head, |tag| height(&snapshot, tag));
            let to = to_block.map_or(head, |tag| height(&snapshot, tag));
            if from > to {
                return Err(RpcError::invalid_params("invalid block range params"));
            }
            if from > head {
                return req.result(&Vec::<Log>::new());
            }
            let end = to.min(head);
            if node.config.max_log_blocks > 0
                && end.saturating_sub(from).saturating_add(1) > node.config.max_log_blocks
            {
                return Err(RpcError::limit(format!(
                    "query exceeds max block range {}",
                    node.config.max_log_blocks
                )));
            }
            collect_logs_payload(node, req, &snapshot, filter, from, end)
                .await
                .map_err(Into::into)
        }
    }
}

/// Answers with the logs of published blocks `from..=to`. If memory has all of these blocks, filters
/// their receipts, and otherwise asks the log index.
async fn collect_logs_payload<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    snapshot: &Snapshot,
    filter: &Filter,
    from: u64,
    to: u64,
) -> Result<Payload, LogCollectError> {
    let mut stream = LogStream::new(
        req,
        node.config.max_log_results,
        node.config.max_response_bytes,
    )
    .map_err(LogCollectError::Other)?;
    if let Some(blocks) = snapshot.recent_blocks(from, to) {
        for block in blocks {
            // Decoding many blocks in a row would hold up other requests.
            tokio::task::yield_now().await;
            let receipts = block.receipts().map_err(ReadError::from);
            let receipts = receipts.map_err(|err| LogCollectError::Other(err.into()))?;
            stream.append(filter, receipts).map_err(overflow)?;
        }
        return stream.finish().map_err(LogCollectError::Other);
    }
    let log_budget = stream.lend_log_budget();
    let logs = logs::get_logs(snapshot, filter, from, to, Some(&log_budget))
        .await
        .map_err(|err| match err {
            ReadError::TooManyResults { .. }
            | ReadError::TooManyBytes { .. }
            | ReadError::ResponseLimit { .. }
            | ReadError::QueryTooBroad { .. } => LogCollectError::Overflow(err.into()),
            other => LogCollectError::Other(other.into()),
        })?;
    stream
        .extend_reserved(logs, &log_budget)
        .map_err(overflow)?;
    stream.finish().map_err(LogCollectError::Other)
}

const fn overflow(err: RpcError) -> LogCollectError {
    if err.code == LIMIT_EXCEEDED {
        LogCollectError::Overflow(err)
    } else {
        LogCollectError::Other(err)
    }
}

enum LogCollectError {
    Overflow(RpcError),
    Other(RpcError),
}

impl From<LogCollectError> for RpcError {
    fn from(err: LogCollectError) -> Self {
        match err {
            LogCollectError::Overflow(e) | LogCollectError::Other(e) => e,
        }
    }
}

async fn filter_changes<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    id: U256,
) -> RpcResult<Payload> {
    let lock = node.filters.poll_lock(id)?;
    let _guard = lock.lock().await;
    let snapshot = node.snapshot(req).await?;
    match node.filters.poll(id)? {
        Poll::Pending(hashes) => {
            let changes: FilterChanges = FilterChanges::Hashes(hashes);
            req.result(&changes)
        }
        Poll::Blocks { next } => match snapshot {
            Some(snapshot) => new_blocks(node, req, id, next, &snapshot).await,
            None => {
                let changes: FilterChanges = FilterChanges::Hashes(Vec::new());
                req.result(&changes)
            }
        },
        Poll::Logs { filter, next } => match snapshot {
            Some(snapshot) => new_logs(node, req, id, &filter, next, &snapshot).await,
            None => {
                let changes: FilterChanges = FilterChanges::Logs(Vec::new());
                req.result(&changes)
            }
        },
    }
}

async fn new_blocks<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    id: U256,
    next: u64,
    snapshot: &Snapshot,
) -> RpcResult<Payload> {
    let head = snapshot.head().number;
    if next > head {
        let changes: FilterChanges = FilterChanges::Hashes(Vec::new());
        return req.result(&changes);
    }
    // Each serialized 32-byte hash is `"0x<64 hex>",` (69 bytes), plus JSON-RPC envelope overhead.
    const HASH_JSON_BYTES: usize = 69;
    const ENVELOPE_OVERHEAD: usize = 96;
    let budget = req.remaining();
    let max_span = if node.config.max_log_blocks == 0 {
        10_000
    } else {
        node.config.max_log_blocks
    };
    let end = head.min(next.saturating_add(max_span.saturating_sub(1)));
    let mut hashes = Vec::new();
    let mut estimated = ENVELOPE_OVERHEAD;
    let mut reported = next;
    for number in next..=end {
        if !hashes.is_empty() && estimated.saturating_add(HASH_JSON_BYTES) > budget {
            break;
        }
        breathe(number).await;
        let Some(hash) = snapshot.block_hash(number).await? else {
            break;
        };
        hashes.push(hash);
        estimated = estimated.saturating_add(HASH_JSON_BYTES);
        reported = number.saturating_add(1);
    }
    let changes: FilterChanges = FilterChanges::Hashes(hashes);
    let payload = req.result(&changes)?;
    node.filters.advance(id, reported);
    Ok(payload)
}

fn single_block_overflow(block: u64) -> RpcError {
    RpcError::limit(format!(
        "block {block} alone matches more logs than one response may carry; the filter has moved past it, query it with eth_getLogs and a narrower filter"
    ))
}

async fn new_logs<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    id: U256,
    filter: &Filter,
    next: u64,
    snapshot: &Snapshot,
) -> RpcResult<Payload> {
    let head = snapshot.head().number;
    let to = filter.block_option.get_to_block();
    let to = to.map_or(head, |tag| height(snapshot, *tag).min(head));
    if next > to {
        let changes: FilterChanges = FilterChanges::Logs(Vec::new());
        return req.result(&changes);
    }
    let full_cap = node.config.max_response_bytes;
    let max_span = if node.config.max_log_blocks == 0 {
        10_000
    } else {
        node.config.max_log_blocks
    };
    let mut span = max_span.max(1);
    loop {
        let end = to.min(next.saturating_add(span.saturating_sub(1)));
        match collect_logs_payload(node, req, snapshot, filter, next, end).await {
            Ok(payload) => {
                node.filters.advance(id, end.saturating_add(1));
                return Ok(payload);
            }
            Err(LogCollectError::Overflow(_)) if end > next => {
                span = end.saturating_sub(next).saturating_add(1) / 2;
            }
            Err(LogCollectError::Overflow(err)) if end == next => {
                let max_bytes = full_cap.saturating_sub(MIN_ARRAY_ENVELOPE);
                let max_logs = node.config.max_log_results;
                let too_large =
                    logs::logs_exceed_limits(snapshot, filter, next, next, max_logs, max_bytes);
                if too_large.await? {
                    let overflow = single_block_overflow(next);
                    req.reserve_for_error(&overflow)?;
                    node.filters.advance(id, end.saturating_add(1));
                    return Err(overflow);
                }
                return Err(err);
            }
            Err(err) => return Err(err.into()),
        }
    }
}

pub(crate) async fn call_context<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    block_id: BlockId,
    overrides: Option<&BlockOverrides>,
) -> RpcResult<SimContext<crate::HistoricalDatabase, R>> {
    let (block, state) = node.at(req, block_id).await?;
    let mut cached_block_hash = None;
    let (env, default_height, default_time) =
        if matches!(block_id, BlockId::Number(BlockNumberOrTag::Pending)) {
            let env = node.rules.pending_block_env(&block.header);
            cached_block_hash = Some((block.number(), block.hash));
            let height = u64::try_from(env.number).unwrap_or(block.number().saturating_add(1));
            let time = u64::try_from(env.timestamp).unwrap_or(block.header.timestamp);
            (env, height, time)
        } else {
            (
                node.rules.block_env(&block.header),
                block.number(),
                block.header.timestamp,
            )
        };
    let spec_number = if let Some(number) = overrides.and_then(|o| o.number) {
        u64::try_from(number)
            .map_err(|_| RpcError::invalid_params("block number override exceeds u64"))?
    } else {
        default_height
    };
    let spec_time = overrides.and_then(|o| o.time).unwrap_or(default_time);
    let spec = node.rules.spec_at(spec_number, spec_time)?;
    Ok(SimContext {
        state,
        rules: Arc::clone(&node.rules),
        spec,
        env,
        mode: SimMode::Call,
        cached_block_hash,
    })
}

pub(crate) async fn simulate_call<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    request: TransactionRequest,
    block: BlockId,
    state: Option<StateOverride>,
    overrides: Option<Box<BlockOverrides>>,
    run: impl FnOnce(&Request, &mut Runner<R>, CallTx) -> RpcResult<Payload> + Send + 'static,
) -> RpcResult<Payload> {
    let context = call_context(node, req, block, overrides.as_deref()).await?;
    let gas_cap = node
        .config
        .gas_cap
        .min(node.rules.tx_gas_limit_cap(context.spec));
    node.simulate(req, context, move |req, mut runner| {
        if let Some(state) = &state {
            runner.apply_state_overrides(state)?;
        }
        if let Some(overrides) = &overrides {
            runner.apply_block_overrides(overrides)?;
        }
        let call = CallTx::new(request, runner.chain_id(), gas_cap, runner.db_mut()?)?
            .with_spec(runner.spec());
        run(req, &mut runner, call)
    })
    .await
}

async fn create_access_list<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    params: Value,
) -> RpcResult<Payload> {
    let (request, block, state): (TransactionRequest, Option<BlockId>, Option<StateOverride>) =
        parse(params, 3)?;
    let run = |req: &Request, runner: &mut Runner<R>, mut call: CallTx| {
        let (access_list, outcome) = compute_access_list(runner, &mut call)?;
        let error = match &outcome {
            Outcome::Success { .. } => None,
            Outcome::Revert { output, .. } => Some(req.revert_message(output)?),
            Outcome::Halt { reason, .. } => Some(reason.clone()),
        };
        req.result(&AccessListResult {
            access_list,
            gas_used: U256::from(outcome.gas_used()),
            error,
        })
    };
    simulate_call(
        node,
        req,
        request,
        block.unwrap_or_else(BlockId::pending),
        state,
        None,
        run,
    )
    .await
}

#[allow(clippy::cast_precision_loss)]
const fn gas_f64(gas: u64) -> f64 {
    gas as f64
}

fn ratio(used: u64, limit: u64) -> f64 {
    if limit == 0 {
        0.0
    } else {
        gas_f64(used) / gas_f64(limit)
    }
}

fn block_rewards(exec: &Exec, percentiles: &[f64]) -> Vec<u128> {
    let mut txs: Vec<(u128, u64)> = exec.txs.iter().map(|tx| (tx.tip, tx.gas_used)).collect();
    txs.sort_unstable_by_key(|(tip, _)| *tip);
    let mut rest = txs.iter();
    let Some((mut tip, mut cumulative)) = rest.next().copied() else {
        return vec![0; percentiles.len()];
    };
    let total = gas_f64(exec.gas_used);
    percentiles
        .iter()
        .map(|percentile| {
            let threshold = total * percentile / 100.0;
            while gas_f64(cumulative) < threshold {
                let Some((next_tip, gas)) = rest.next() else {
                    break;
                };
                cumulative = cumulative.saturating_add(*gas);
                tip = *next_tip;
            }
            tip
        })
        .collect()
}

fn by_sender<T>(
    txs: Vec<Recovered<TxEnvelope>>,
    entry: impl Fn(Recovered<TxEnvelope>) -> T,
) -> BTreeMap<Address, BTreeMap<String, T>> {
    let mut out: BTreeMap<Address, BTreeMap<String, T>> = BTreeMap::new();
    for tx in txs {
        let (sender, nonce) = (tx.signer(), tx.nonce().to_string());
        out.entry(sender).or_default().insert(nonce, entry(tx));
    }
    out
}
