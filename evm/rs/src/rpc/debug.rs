//! `debug_*` (raw encodings and Geth tracers) and `trace_*` (Parity traces) RPC handlers.

use crate::{
    blocks::{BlockRef, MinedReceipt},
    execution::{
        call,
        sim::{CallTx, Runner},
        tracer::{self, TOO_LARGE},
        ExecutionRules,
    },
    reader::Snapshot,
    rpc::{
        convert,
        error::{RpcError, RpcResult},
        eth::{of_block, raw_transaction_by_hash, simulate_call},
        height,
        metrics::Limit,
        params::{one, parse},
        Admission, Elements, Inner, Payload, Request, RpcExtensions,
    },
    types::BlockRecord,
};
use alloy_eips::{eip2718::Encodable2718 as _, BlockId, BlockNumberOrTag};
use alloy_primitives::{Bytes, B256};
use alloy_rpc_types_eth::TransactionRequest;
use alloy_rpc_types_trace::{
    filter::{TraceFilter, TraceFilterBlockOption, TraceFilterMatcher},
    geth::{GethDebugTracingCallOptions, GethDebugTracingOptions, TraceResult},
    parity::LocalizedTransactionTrace,
};
use serde_json::Value;
use std::{future::Future, sync::Arc};

const RESPONSE_EXCEEDS: &str = "response exceeds";

fn is_response_overflow(err: &RpcError) -> bool {
    err.message.contains(RESPONSE_EXCEEDS)
}

fn with_tracer_timeout(req: &Request, timeout: Option<&str>) -> RpcResult<Request> {
    let mut req = req.clone();
    req.deadline = tracer::deadline(req.deadline, timeout)?;
    Ok(req)
}

fn untraceable(error: String) -> RpcError {
    if error == TOO_LARGE {
        RpcError::refused(Limit::ResponseBytes, error)
    } else {
        RpcError::server(error)
    }
}

fn push_entry(entries: &mut Elements, entry: TraceResult) -> RpcResult<()> {
    let Err(err) = entries.push(&entry) else {
        return Ok(());
    };
    let TraceResult::Success { tx_hash, .. } = entry else {
        return Err(err);
    };
    if !is_response_overflow(&err) {
        return Err(err);
    }
    entries
        .push(&TraceResult::Error {
            error: TOO_LARGE.into(),
            tx_hash,
        })
        .map_err(|_| err)
}

struct ParitySink {
    out: Elements,
    matcher: Option<TraceFilterMatcher>,
    skip: usize,
    take: usize,
}

impl ParitySink {
    fn new(request: &Request) -> RpcResult<Self> {
        Ok(Self {
            out: request.elements()?,
            matcher: None,
            skip: 0,
            take: usize::MAX,
        })
    }

    fn offer(&mut self, trace: &LocalizedTransactionTrace) -> RpcResult<()> {
        if self
            .matcher
            .as_ref()
            .is_some_and(|matcher| !matcher.matches(&trace.trace))
        {
            return Ok(());
        }
        if self.skip > 0 {
            self.skip = self.skip.saturating_sub(1);
            return Ok(());
        }
        if self.take == 0 {
            return Ok(());
        }
        self.out.push(trace)?;
        self.take = self.take.saturating_sub(1);
        Ok(())
    }
}

pub(crate) async fn call<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    method: &str,
    params: Value,
) -> RpcResult<Payload> {
    match method {
        "debug_getRawHeader" => {
            let read = async |snapshot: Snapshot, at| snapshot.header(at).await;
            of_block(node, req, one::<BlockId>(params)?, read, |header| {
                Ok(Bytes::from(alloy_rlp::encode(&header.header)))
            })
            .await
        }
        "debug_getRawBlock" => {
            let read = async |snapshot: Snapshot, at| snapshot.body(at).await;
            of_block(node, req, one::<BlockId>(params)?, read, |body| {
                Ok(Bytes::from(alloy_rlp::encode(convert::consensus_block(
                    body,
                )?)))
            })
            .await
        }
        "debug_getRawReceipts" => {
            let read = async |snapshot: Snapshot, at| snapshot.receipts(at).await;
            of_block(node, req, one::<BlockId>(params)?, read, |receipts| {
                let raw = |mined: MinedReceipt| mined.receipt.into_envelope().encoded_2718();
                Ok(receipts
                    .into_iter()
                    .map(|mined| Bytes::from(raw(mined)))
                    .collect::<Vec<_>>())
            })
            .await
        }
        "debug_getRawTransaction" => raw_transaction_by_hash(node, req, one(params)?).await,
        "debug_traceTransaction" => {
            let (hash, options): (B256, Option<GethDebugTracingOptions>) = parse(params, 2)?;
            let not_found = || RpcError::server(format!("transaction {hash} not found"));
            let snapshot = node.snapshot(req).await?.ok_or_else(not_found)?;
            let load = async {
                let (block, index) = snapshot.block_of(hash).await?.ok_or_else(not_found)?;
                Ok((block, Some(index)))
            };
            trace_block_geth(node, req, &snapshot, load, options.unwrap_or_default()).await
        }
        "debug_traceBlockByNumber" => {
            let (tag, options): (BlockNumberOrTag, Option<GethDebugTracingOptions>) =
                parse(params, 2)?;
            let snapshot = node.snapshot(req).await?;
            let snapshot = snapshot.ok_or_else(|| RpcError::server("block not found"))?;
            let number = height(&snapshot, tag);
            let load = async {
                let block = snapshot.block(number.into()).await?;
                let block =
                    block.ok_or_else(|| RpcError::server(format!("block #{number} not found")))?;
                Ok((block, None))
            };
            trace_block_geth(node, req, &snapshot, load, options.unwrap_or_default()).await
        }
        "debug_traceBlockByHash" => {
            let (hash, options): (B256, Option<GethDebugTracingOptions>) = parse(params, 2)?;
            let not_found = || RpcError::server(format!("block {hash} not found"));
            let snapshot = node.snapshot(req).await?.ok_or_else(not_found)?;
            let at = snapshot.find_block(hash).await?.ok_or_else(not_found)?;
            let load = async { Ok((snapshot.block(at).await?.ok_or_else(not_found)?, None)) };
            trace_block_geth(node, req, &snapshot, load, options.unwrap_or_default()).await
        }
        "debug_traceCall" => trace_call(node, req, params).await,
        "trace_block" => {
            let id = one(params)?;
            let Some(snapshot) = node.snapshot(req).await? else {
                return req.result(&Value::Null);
            };
            let admission = node.admit(req).await?;
            let block = match node.locate(&snapshot, id).await? {
                Some(at) => snapshot.block(at).await?,
                None => None,
            };
            let Some(block) = block else {
                return req.result(&Value::Null);
            };
            let sink = ParitySink::new(req)?;
            trace_block_parity(node, req, admission, &snapshot, Arc::new(block), None, sink)
                .await?
                .out
                .finish()
        }
        "trace_transaction" => {
            let hash = one(params)?;
            let Some(snapshot) = node.snapshot(req).await? else {
                return req.result(&Value::Null);
            };
            let admission = node.admit(req).await?;
            let Some((block, index)) = snapshot.block_of(hash).await? else {
                return req.result(&Value::Null);
            };
            let sink = ParitySink::new(req)?;
            trace_block_parity(
                node,
                req,
                admission,
                &snapshot,
                Arc::new(block),
                Some(index),
                sink,
            )
            .await?
            .out
            .finish()
        }
        "trace_filter" => trace_filter(node, req, &one(params)?).await,
        _ => Err(RpcError::method_not_found(method)),
    }
}

/// Runs `job` on the state before `block`, which is published at `snapshot` and not the genesis block.
/// It may replay the first `txs` transactions.
async fn replay<R: ExecutionRules, X: RpcExtensions, T: Send + 'static>(
    node: &Inner<R, X>,
    req: &Request,
    admission: Admission,
    snapshot: &Snapshot,
    (block, txs): (Arc<BlockRecord>, usize),
    job: impl FnOnce(&Request, &BlockRecord, Runner<R>) -> RpcResult<T> + Send + 'static,
) -> RpcResult<T> {
    let prepare = Box::pin(async {
        let context = call::replay(snapshot, &node.rules, &block, txs).await?;
        Ok((context, Arc::clone(&block)))
    });
    node.simulate(req, admission, prepare, |req, (context, block), seat| {
        job(req, &block, Runner::new(context, seat))
    })
    .await
}

async fn trace_block_geth<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    snapshot: &Snapshot,
    load: impl Future<Output = RpcResult<(BlockRecord, Option<usize>)>>,
    options: GethDebugTracingOptions,
) -> RpcResult<Payload> {
    let req = with_tracer_timeout(req, options.timeout.as_deref())?;
    let req = &req;
    tracer::check(&options)?;
    let admission = node.admit(req).await?;
    let (block, only) = req.within_deadline(load).await?;
    if block.number() == 0 {
        return match only {
            Some(_) => Err(RpcError::internal("a transaction in the genesis block")),
            None => req.result::<[TraceResult]>(&[]),
        };
    }
    let txs = only.map_or(usize::MAX, |target| target.saturating_add(1));
    replay(
        node,
        req,
        admission,
        snapshot,
        (Arc::new(block), txs),
        move |req, block, mut runner| {
            let Some(target) = only else {
                tracer::run_before(&mut runner, block, 0)?;
                let mut entries = req.elements()?;
                for index in 0..block.transactions.len() {
                    let left = req.remaining();
                    let entry = tracer::trace_mined(&mut runner, &options, left, block, index)?;
                    push_entry(&mut entries, entry)?;
                }
                return entries.finish();
            };
            tracer::run_before(&mut runner, block, target)?;
            let left = req.remaining();
            match tracer::trace_mined(&mut runner, &options, left, block, target)? {
                TraceResult::Success { result, .. } => req.result(&result),
                TraceResult::Error { error, .. } => Err(untraceable(error)),
            }
        },
    )
    .await
}

async fn trace_block_parity<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    admission: Admission,
    snapshot: &Snapshot,
    block: Arc<BlockRecord>,
    only: Option<usize>,
    mut sink: ParitySink,
) -> RpcResult<ParitySink> {
    if block.number() == 0 {
        return Ok(sink);
    }
    let end = only.map_or(block.transactions.len(), |target| {
        target.saturating_add(1).min(block.transactions.len())
    });
    replay(
        node,
        req,
        admission,
        snapshot,
        (block, end),
        move |_, block, mut runner| {
            let first = only.unwrap_or_default();
            tracer::run_before(&mut runner, block, first)?;
            for index in first..end {
                if sink.take == 0 {
                    break;
                }
                let traces = tracer::trace_parity(&mut runner, sink.out.remaining(), block, index);
                let written = traces
                    .map_err(RpcError::from)
                    .and_then(|traces| traces.iter().try_for_each(|trace| sink.offer(trace)));
                if let Err(err) = written {
                    return Err(if err.message == TOO_LARGE || is_response_overflow(&err) {
                        RpcError::refused(Limit::ResponseBytes, TOO_LARGE)
                    } else {
                        err
                    });
                }
            }
            Ok(sink)
        },
    )
    .await
}

async fn trace_filter<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    filter: &TraceFilter,
) -> RpcResult<Payload> {
    let Some(snapshot) = node.snapshot(req).await? else {
        return req.result::<[LocalizedTransactionTrace]>(&[]);
    };
    let head = snapshot.head().number;
    let mut named = None;
    let (from, to) = match filter
        .block_option()
        .map_err(|err| RpcError::invalid_params(err.to_string()))?
    {
        TraceFilterBlockOption::AtBlockHash(hash) => {
            let at = snapshot.find_block(hash).await?;
            let at = at.ok_or_else(|| RpcError::server("unknown block"))?;
            named = Some(at);
            (at.number(), at.number())
        }
        TraceFilterBlockOption::Range {
            from_block,
            to_block,
        } => {
            let from = from_block.unwrap_or(head);
            let to = to_block.unwrap_or(head);
            if from > to {
                return Err(RpcError::invalid_params("invalid block range params"));
            }
            if !snapshot.has(from)? {
                return req.result::<[LocalizedTransactionTrace]>(&[]);
            }
            (from, to.min(head))
        }
    };
    if from > to {
        return Err(RpcError::invalid_params("invalid block range params"));
    }
    if to.saturating_sub(from) >= node.config.max_trace_blocks {
        return Err(RpcError::refused(
            Limit::TraceBlocks,
            format!(
                "trace_filter is limited to {} blocks",
                node.config.max_trace_blocks
            ),
        ));
    }
    let mut sink = ParitySink::new(req)?;
    sink.matcher = Some(filter.matcher());
    sink.skip = usize::try_from(filter.after.unwrap_or_default()).unwrap_or(usize::MAX);
    sink.take = filter.count.map_or(usize::MAX, |count| {
        usize::try_from(count).unwrap_or(usize::MAX)
    });
    for number in from..=to {
        if sink.take == 0 {
            break;
        }
        let at: BlockRef = named.unwrap_or_else(|| number.into());
        let admission = node.admit(req).await?;
        let block = snapshot.block(at).await?.ok_or_else(|| {
            RpcError::server(if named.is_some() {
                "unknown block".to_owned()
            } else {
                format!("block {number} is not available; the range cannot be traced")
            })
        })?;
        if block.transactions.is_empty() {
            continue;
        }
        sink = trace_block_parity(node, req, admission, &snapshot, Arc::new(block), None, sink)
            .await
            .map_err(|err| {
                if err.message == TOO_LARGE {
                    return RpcError::refused(
                        Limit::ResponseBytes,
                        "trace_filter result exceeds the response size limit; page with after and count, or narrow the range",
                    );
                }
                err
            })?;
    }
    sink.out.finish()
}

async fn trace_call<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    params: Value,
) -> RpcResult<Payload> {
    let (request, block, options): (
        TransactionRequest,
        Option<BlockId>,
        Option<GethDebugTracingCallOptions>,
    ) = parse(params, 3)?;
    let options = options.unwrap_or_default();
    if options.tx_index.is_some() {
        return Err(RpcError::invalid_params("txIndex is not supported"));
    }
    let tracing = options.tracing_options;
    let req = with_tracer_timeout(req, tracing.timeout.as_deref())?;
    let req = &req;
    tracer::check(&tracing)?;
    let run = move |req: &Request, runner: &mut Runner<R>, call: CallTx| {
        let traced = tracer::trace_call(runner, &tracing, req.remaining(), &call)?;
        req.result(&traced.map_err(untraceable)?)
    };
    let (state, overrides) = (
        options.state_overrides,
        options.block_overrides.map(Box::new),
    );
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
