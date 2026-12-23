//! `debug_*` (raw encodings and Geth tracers) and `trace_*` (Parity traces) RPC handlers.

use crate::{
    blocks::{BlockRef, MinedReceipt},
    execution::{
        call,
        sim::{decode_mined_tx, verify_replay_receipt, CallTx, Runner},
        ExecutionError, ExecutionRules,
    },
    reader::Snapshot,
    rpc::{
        convert,
        error::{RpcError, RpcResult},
        eth::{find_transaction, of_block, simulate_call},
        height,
        metrics::Limit,
        params::{one, parse},
        Elements, Inner, Payload, Request, RpcExtensions,
    },
    types::BlockRecord,
};
use alloy_consensus::transaction::Recovered;
use alloy_eips::{eip2718::Encodable2718 as _, BlockId, BlockNumberOrTag};
use alloy_primitives::{keccak256, Bytes, B256};
use alloy_rpc_types_eth::{TransactionInfo, TransactionRequest};
use alloy_rpc_types_trace::{
    filter::{TraceFilter, TraceFilterBlockOption, TraceFilterMatcher},
    geth::{GethDebugTracingCallOptions, GethDebugTracingOptions, GethTrace, TraceResult},
    parity::LocalizedTransactionTrace,
};
use evm2::ethereum::TxEnvelope;
use evm2_inspectors::tracing::{
    DebugInspector, DebugInspectorError, TraceLimitBehavior, TraceLimits, TracingInspector,
    TracingInspectorConfig, TransactionContext,
};
use serde_json::Value;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

const TOO_LARGE: &str = "trace exceeds the response size limit";
const RECORD_LIMIT: &str = "trace recorded byte limit exceeded";
const RESPONSE_EXCEEDS: &str = "response exceeds";

type MinedTx = (B256, Recovered<TxEnvelope>);

fn is_response_overflow(err: &RpcError) -> bool {
    err.message.contains(RESPONSE_EXCEEDS)
}

fn overflow_label(err: &RpcError) -> String {
    if is_response_overflow(err) {
        TOO_LARGE.to_owned()
    } else {
        err.message.clone()
    }
}

fn decode_at(block: &BlockRecord, index: usize) -> RpcResult<MinedTx> {
    let raw = block
        .transactions
        .get(index)
        .ok_or_else(|| RpcError::internal("transaction index out of bounds"))?;
    let sender = *block
        .senders
        .get(index)
        .ok_or_else(|| RpcError::internal("missing transaction sender"))?;
    let tx = decode_mined_tx(raw, sender).map_err(RpcError::from)?;
    Ok((keccak256(raw), tx))
}

fn tx_info(block: &BlockRecord, index: usize, hash: B256) -> TransactionInfo {
    TransactionInfo {
        hash: Some(hash),
        index: u64::try_from(index).ok(),
        block_hash: Some(block.hash),
        block_number: Some(block.number()),
        base_fee: Some(block.header.base_fee_per_gas.unwrap_or_default()),
        block_timestamp: Some(block.header.timestamp),
    }
}

fn limits(bytes: usize) -> TraceLimits {
    TraceLimits::default()
        .set_max_recorded_bytes(Some(bytes))
        .set_behavior(TraceLimitBehavior::Halt)
}

/// Parses a Geth/Go duration string (e.g. `"5s"`, `"250ms"`, `"1m30s"`) into a [`Duration`].
fn parse_tracer_timeout(raw: &str) -> RpcResult<Duration> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(RpcError::invalid_params("invalid tracer timeout"));
    }
    let bytes = s.as_bytes();
    let mut pos = 0usize;
    let mut total_ns = 0u128;
    while pos < bytes.len() {
        let num_start = pos;
        while pos < bytes.len() && (bytes[pos].is_ascii_digit() || bytes[pos] == b'.') {
            pos += 1;
        }
        if pos == num_start {
            return Err(RpcError::invalid_params(format!(
                "invalid tracer timeout '{raw}'"
            )));
        }
        let val: f64 = s[num_start..pos]
            .parse()
            .map_err(|_| RpcError::invalid_params(format!("invalid tracer timeout '{raw}'")))?;
        if !val.is_finite() || val < 0.0 {
            return Err(RpcError::invalid_params(format!(
                "invalid tracer timeout '{raw}'"
            )));
        }
        let unit_start = pos;
        while pos < bytes.len() && !bytes[pos].is_ascii_digit() && bytes[pos] != b'.' {
            pos += 1;
        }
        let multiplier: f64 = match &s[unit_start..pos] {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60_000_000_000.0,
            "h" => 3_600_000_000_000.0,
            _ => {
                return Err(RpcError::invalid_params(format!(
                    "invalid tracer timeout unit in '{raw}'"
                )));
            }
        };
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let ns = (val * multiplier) as u128;
        total_ns = total_ns.saturating_add(ns);
    }
    if total_ns == 0 {
        return Err(RpcError::invalid_params(
            "tracer timeout must be greater than 0",
        ));
    }
    let secs = u64::try_from(total_ns / 1_000_000_000).unwrap_or(u64::MAX);
    let nanos = u32::try_from(total_ns % 1_000_000_000).unwrap_or(0);
    Ok(Duration::new(secs, nanos))
}

fn with_tracer_timeout(req: &Request, timeout: Option<&str>) -> RpcResult<Request> {
    let Some(raw) = timeout else {
        return Ok(req.clone());
    };
    let parsed = parse_tracer_timeout(raw)?;
    let mut clamped = req.clone();
    if let Some(deadline) = Instant::now().checked_add(parsed) {
        clamped.deadline = clamped.deadline.min(deadline);
    }
    Ok(clamped)
}

fn tracer(options: GethDebugTracingOptions) -> RpcResult<DebugInspector> {
    DebugInspector::new(options).map_err(|err| RpcError::invalid_params(err.to_string()))
}

/// Bounds the default struct logger's JSON/storage growth to `budget` bytes so one trace cannot
/// allocate unbounded storage-map clones before serialization.
fn bounded_tracer(
    mut options: GethDebugTracingOptions,
    budget: usize,
) -> RpcResult<DebugInspector> {
    if options.tracer.is_none() {
        let cap = u64::try_from(budget).unwrap_or(u64::MAX);
        options.config.limit = Some(options.config.limit.map_or(cap, |user| user.min(cap)));
    }
    Ok(tracer(options)?.with_limits(limits(budget)))
}

fn no_result(err: &DebugInspectorError) -> String {
    if let DebugInspectorError::Database(err) = err {
        tracing::warn!(?err, "a tracer could not read state");
        return "tracing failed".to_owned();
    }
    err.to_string()
}

fn untraceable(error: String) -> RpcError {
    if error == TOO_LARGE {
        RpcError::refused(Limit::ResponseBytes, error)
    } else {
        RpcError::server(error)
    }
}

fn hit_record_limit(err: &ExecutionError) -> bool {
    err.to_string().contains(RECORD_LIMIT)
}

fn run_untraced<R: ExecutionRules>(
    runner: &mut Runner<R>,
    block: &BlockRecord,
    index: usize,
    tx: &Recovered<TxEnvelope>,
    err: &ExecutionError,
) -> RpcResult<String> {
    runner.apply_verified(block, index, tx)?;
    if hit_record_limit(err) {
        return Ok(TOO_LARGE.into());
    }
    tracing::warn!(error = %err, "a tracer failed a transaction that runs without it");
    Ok("tracing failed".into())
}

fn geth_trace<R: ExecutionRules>(
    runner: &mut Runner<R>,
    req: &Request,
    options: &GethDebugTracingOptions,
    block: &BlockRecord,
    index: usize,
    (hash, tx): &MinedTx,
) -> RpcResult<Result<GethTrace, String>> {
    let mut inspector = bounded_tracer(options.clone(), req.remaining())?;
    let result = match runner.run(tx, Some(&mut inspector)) {
        Ok(result) => result,
        Err(err) => return run_untraced(runner, block, index, tx, &err).map(Err),
    };
    verify_replay_receipt(
        block,
        index,
        result.result.is_success(),
        result.result.tx_gas_used(),
    )?;
    let context = TransactionContext::default()
        .with_block_hash(block.hash)
        .with_tx_index(index)
        .with_tx_hash(*hash);
    let env = runner.env;
    let trace =
        inspector.get_result::<R::Types>(Some(context), tx, &env, &result, runner.db_mut()?);
    runner.commit(&result)?;
    Ok(trace.map_err(|err| no_result(&err)))
}

fn push_entry(
    entries: &mut Elements,
    traced: Result<GethTrace, String>,
    hash: B256,
) -> RpcResult<()> {
    let tx_hash = Some(hash);
    let entry = match traced {
        Ok(result) => TraceResult::Success { result, tx_hash },
        Err(error) => return entries.push(&TraceResult::Error { error, tx_hash }),
    };
    let Err(err) = entries.push(&entry) else {
        return Ok(());
    };
    if !is_response_overflow(&err) {
        return Err(err);
    }
    drop(entry);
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
        "debug_getRawTransaction" => {
            let found = find_transaction(node, req, one(params)?).await?;
            req.result(&found.map(|(_, _, tx)| tx.raw))
        }
        "debug_traceTransaction" => {
            let (hash, options): (B256, Option<GethDebugTracingOptions>) = parse(params, 2)?;
            let not_found = || RpcError::server(format!("transaction {hash} not found"));
            let snapshot = node.snapshot(req).await?.ok_or_else(not_found)?;
            let found = snapshot.block_of(hash).await?;
            let (block, index) = found.ok_or_else(not_found)?;
            let options = options.unwrap_or_default();
            trace_block_geth(node, req, &snapshot, Arc::new(block), options, Some(index)).await
        }
        "debug_traceBlockByNumber" => {
            let (tag, options): (BlockNumberOrTag, Option<GethDebugTracingOptions>) =
                parse(params, 2)?;
            let snapshot = node.snapshot(req).await?;
            let snapshot = snapshot.ok_or_else(|| RpcError::server("block not found"))?;
            let number = height(&snapshot, tag);
            let block = snapshot.block(number.into()).await?;
            let block =
                block.ok_or_else(|| RpcError::server(format!("block #{number} not found")))?;
            let options = options.unwrap_or_default();
            trace_block_geth(node, req, &snapshot, Arc::new(block), options, None).await
        }
        "debug_traceBlockByHash" => {
            let (hash, options): (B256, Option<GethDebugTracingOptions>) = parse(params, 2)?;
            let not_found = || RpcError::server(format!("block {hash} not found"));
            let snapshot = node.snapshot(req).await?.ok_or_else(not_found)?;
            let at = snapshot.find_block(hash).await?.ok_or_else(not_found)?;
            let block = snapshot.block(at).await?.ok_or_else(not_found)?;
            let options = options.unwrap_or_default();
            trace_block_geth(node, req, &snapshot, Arc::new(block), options, None).await
        }
        "debug_traceCall" => trace_call(node, req, params).await,
        "trace_block" => {
            let id = one(params)?;
            let Some(snapshot) = node.snapshot(req).await? else {
                return req.result(&Value::Null);
            };
            let block = match node.locate(&snapshot, id).await? {
                Some(at) => snapshot.block(at).await?,
                None => None,
            };
            let Some(block) = block else {
                return req.result(&Value::Null);
            };
            let sink = ParitySink::new(req)?;
            trace_block_parity(node, req, &snapshot, Arc::new(block), None, sink)
                .await?
                .out
                .finish()
        }
        "trace_transaction" => {
            let hash = one(params)?;
            let Some(snapshot) = node.snapshot(req).await? else {
                return req.result(&Value::Null);
            };
            let Some((block, index)) = snapshot.block_of(hash).await? else {
                return req.result(&Value::Null);
            };
            let sink = ParitySink::new(req)?;
            trace_block_parity(node, req, &snapshot, Arc::new(block), Some(index), sink)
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
    snapshot: &Snapshot,
    (block, txs): (Arc<BlockRecord>, usize),
    job: impl FnOnce(&Request, &BlockRecord, Runner<R>) -> RpcResult<T> + Send + 'static,
) -> RpcResult<T> {
    let prepare = Box::pin(async {
        let context = call::replay(snapshot, &node.rules, &block, txs).await?;
        Ok((context, Arc::clone(&block)))
    });
    node.simulate(req, prepare, |req, (context, block), seat| {
        job(req, &block, Runner::new(context, seat))
    })
    .await
}

async fn trace_block_geth<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
    snapshot: &Snapshot,
    block: Arc<BlockRecord>,
    options: GethDebugTracingOptions,
    only: Option<usize>,
) -> RpcResult<Payload> {
    let req = with_tracer_timeout(req, options.timeout.as_deref())?;
    let req = &req;
    tracer(options.clone())?;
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
        snapshot,
        (block, txs),
        move |req, block, mut runner| {
            runner.system_calls(&block.header)?;
            let Some(target) = only else {
                let mut entries = req.elements()?;
                for index in 0..block.transactions.len() {
                    let mined = decode_at(block, index)?;
                    let traced = geth_trace(&mut runner, req, &options, block, index, &mined)?;
                    push_entry(&mut entries, traced, mined.0)?;
                }
                return entries.finish();
            };
            if target >= block.transactions.len() {
                return Err(RpcError::internal("transaction was not traced"));
            }
            for index in 0..target {
                let (_, tx) = decode_at(block, index)?;
                runner.apply_verified(block, index, &tx)?;
            }
            let mined = decode_at(block, target)?;
            match geth_trace(&mut runner, req, &options, block, target, &mined)? {
                Ok(trace) => req.result(&trace),
                Err(error) => Err(untraceable(error)),
            }
        },
    )
    .await
}

async fn trace_block_parity<R: ExecutionRules, X: RpcExtensions>(
    node: &Inner<R, X>,
    req: &Request,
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
        snapshot,
        (block, end),
        move |_, block, mut runner| {
            runner.system_calls(&block.header)?;
            for index in 0..end {
                if sink.take == 0 {
                    break;
                }
                let mined = decode_at(block, index)?;
                let (hash, tx) = &mined;
                if only.is_some_and(|target| target != index) {
                    runner.apply_verified(block, index, tx)?;
                    continue;
                }
                let mut inspector = TracingInspector::new(TracingInspectorConfig::default_parity())
                    .with_limits(limits(sink.out.remaining()));
                let mark = sink.out.mark();
                let written = match runner.run(tx, Some(&mut inspector)) {
                    Ok(result) => {
                        verify_replay_receipt(
                            block,
                            index,
                            result.result.is_success(),
                            result.result.tx_gas_used(),
                        )?;
                        runner.commit(&result)?;
                        let traces = inspector
                            .into_parity_builder()
                            .with_transaction_gas_used(result.result.tx_gas_used())
                            .into_localized_transaction_traces(tx_info(block, index, *hash));
                        traces
                            .iter()
                            .try_for_each(|trace| sink.offer(trace))
                            .map_err(|err| (overflow_label(&err), err))
                    }
                    Err(err) => {
                        if hit_record_limit(&err) {
                            Err((TOO_LARGE.to_owned(), RpcError::limit(TOO_LARGE)))
                        } else {
                            let rpc_err = RpcError::from(err);
                            Err((rpc_err.message.clone(), rpc_err))
                        }
                    }
                };
                if let Err((error, err)) = written {
                    sink.out.rollback(mark);
                    return Err(if error == TOO_LARGE || is_response_overflow(&err) {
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
        sink = trace_block_parity(node, req, &snapshot, Arc::new(block), None, sink)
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
    tracer(tracing.clone())?;
    let run = move |req: &Request, runner: &mut Runner<R>, call: CallTx| {
        let tx = call.build(call.gas())?;
        let mut inspector = bounded_tracer(tracing.clone(), req.remaining())?;
        let ran = runner.run(&tx, Some(&mut inspector));
        let result = ran.map_err(|err| {
            if hit_record_limit(&err) {
                RpcError::refused(Limit::ResponseBytes, TOO_LARGE)
            } else {
                RpcError::from(err)
            }
        })?;
        let env = runner.env;
        let trace = inspector
            .get_result::<R::Types>(None, &tx, &env, &result, runner.db_mut()?)
            .map_err(|err| untraceable(no_result(&err)))?;
        req.result(&trace)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_tracer_timeout_handles_go_duration_formats() {
        assert_eq!(parse_tracer_timeout("5s").unwrap(), Duration::from_secs(5));
        assert_eq!(
            parse_tracer_timeout("250ms").unwrap(),
            Duration::from_millis(250)
        );
        assert_eq!(
            parse_tracer_timeout("1m30s").unwrap(),
            Duration::from_secs(90)
        );
        assert_eq!(
            parse_tracer_timeout("500us").unwrap(),
            Duration::from_micros(500)
        );
        assert!(parse_tracer_timeout("").is_err());
        assert!(parse_tracer_timeout("0s").is_err());
        assert!(parse_tracer_timeout("5days").is_err());
    }
}
