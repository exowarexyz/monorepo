//! What tracing in the RPC server and in [`Executor`](super::trace::Executor) has in common: how much a
//! tracer may record, when it has to end, and how one transaction or call is traced.

use crate::{
    execution::{
        sim::{verify_replay_receipt, CallTx, Runner},
        ExecutionError, ExecutionRules,
    },
    types::BlockRecord,
};
use alloy_consensus::transaction::Recovered;
use alloy_primitives::{keccak256, B256};
use alloy_rpc_types_eth::TransactionInfo;
use alloy_rpc_types_trace::{
    geth::{GethDebugTracingOptions, GethTrace, TraceResult},
    parity::LocalizedTransactionTrace,
};
use evm2::TxResultWithState;
use evm2_inspectors::tracing::{
    DebugInspector, DebugInspectorError, MuxError, TraceLimitBehavior, TraceLimits,
    TracingInspector, TracingInspectorConfig, TransactionContext,
};
use std::time::{Duration, Instant};

/// Why there is no trace of a transaction or call that would take too many bytes.
pub(crate) const TOO_LARGE: &str = "trace exceeds the response size limit";
/// The tracers with a name, besides the mux tracer, which can have all of them.
const TRACERS: [&str; 5] = [
    "4byteTracer",
    "callTracer",
    "flatCallTracer",
    "noopTracer",
    "prestateTracer",
];
/// The error with which a tracer stops the EVM.
const RECORD_LIMIT: &str = "trace recorded byte limit exceeded";

/// A trace, or why there is none.
type Traced = Result<GethTrace, String>;

fn limits(bytes: usize) -> TraceLimits {
    TraceLimits::default()
        .set_max_recorded_bytes(Some(bytes))
        .set_behavior(TraceLimitBehavior::Halt)
}

fn hit_record_limit(err: &ExecutionError) -> bool {
    err.to_string().contains(RECORD_LIMIT)
}

fn invalid(message: impl Into<String>) -> ExecutionError {
    ExecutionError::InvalidParams(message.into())
}

/// Parses a Geth/Go duration string (e.g. `"5s"`, `"250ms"`, `"1m30s"`) into a [`Duration`].
fn parse_timeout(raw: &str) -> Result<Duration, ExecutionError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(invalid("invalid tracer timeout"));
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
            return Err(invalid(format!("invalid tracer timeout '{raw}'")));
        }
        let val: f64 = s[num_start..pos]
            .parse()
            .map_err(|_| invalid(format!("invalid tracer timeout '{raw}'")))?;
        if !val.is_finite() || val < 0.0 {
            return Err(invalid(format!("invalid tracer timeout '{raw}'")));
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
                return Err(invalid(format!("invalid tracer timeout unit in '{raw}'")));
            }
        };
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let ns = (val * multiplier) as u128;
        total_ns = total_ns.saturating_add(ns);
    }
    if total_ns == 0 {
        return Err(invalid("tracer timeout must be greater than 0"));
    }
    let secs = u64::try_from(total_ns / 1_000_000_000).unwrap_or(u64::MAX);
    let nanos = u32::try_from(total_ns % 1_000_000_000).unwrap_or(0);
    Ok(Duration::new(secs, nanos))
}

/// When a trace has to end: at `deadline`, or earlier if its `timeout` option says so.
pub(crate) fn deadline(
    deadline: Instant,
    timeout: Option<&str>,
) -> Result<Instant, ExecutionError> {
    let Some(timeout) = timeout else {
        return Ok(deadline);
    };
    let ends = Instant::now().checked_add(parse_timeout(timeout)?);
    Ok(ends.map_or(deadline, |ends| ends.min(deadline)))
}

/// Fails if there is no tracer for `options`.
///
/// Each tracer in a mux tracer has the whole limit. So a mux tracer in another one would multiply the
/// limit, and the struct logger, which has no name, would have none.
pub(crate) fn check(options: &GethDebugTracingOptions) -> Result<(), ExecutionError> {
    let named = |name: &str| TRACERS.contains(&name);
    let supported = match options.tracer.as_ref().map(|tracer| tracer.as_str()) {
        None | Some("") => true,
        Some("muxTracer") => {
            let tracers = options.tracer_config.0.as_object();
            tracers.is_none_or(|tracers| tracers.keys().all(|name| named(name)))
        }
        Some(name) => named(name),
    };
    if !supported {
        return Err(invalid("unsupported tracer"));
    }
    tracer(options, 0).map(drop)
}

/// The tracer for `options`, which stops the EVM once it has recorded `bytes`.
fn tracer(
    options: &GethDebugTracingOptions,
    bytes: usize,
) -> Result<DebugInspector, ExecutionError> {
    let mut options = options.clone();
    // For each SLOAD and SSTORE, the struct logger returns all slots that the contract has used so
    // far. These copies are made at the end, and only this limit bounds them. Zero is no limit.
    let most = u64::try_from(bytes).unwrap_or(u64::MAX);
    let asked = options.config.limit.filter(|limit| *limit != 0);
    options.config.limit = Some(asked.map_or(most, |limit| limit.min(most)));
    let tracer = DebugInspector::new(options).map_err(|err| invalid(err.to_string()))?;
    Ok(tracer.with_limits(limits(bytes)))
}

/// Whether `trace` lacks steps that `tracer` has recorded, although the `limit` in the options did not
/// ask for that.
fn is_cut(tracer: &DebugInspector, trace: &GethTrace, limit: Option<u64>) -> bool {
    let (DebugInspector::Default(tracer, config), GethTrace::Default(trace)) = (tracer, trace)
    else {
        return false;
    };
    let steps = tracer.traces().nodes().iter();
    let steps: usize = steps.map(|node| node.trace.steps.len()).sum();
    config.limit != limit && trace.struct_logs.len() < steps
}

/// What `tracer` has recorded of `tx`, whose `result` is not committed yet.
fn finish<R: ExecutionRules>(
    runner: &mut Runner<R>,
    tracer: &mut DebugInspector,
    options: &GethDebugTracingOptions,
    context: Option<TransactionContext>,
    tx: &Recovered<<R::Types as evm2::EvmTypesHost>::Tx>,
    result: &TxResultWithState<R::Types>,
) -> Result<Traced, ExecutionError> {
    let env = runner.env;
    Ok(
        match tracer.get_result::<R::Types>(context, tx, &env, result, runner.db_mut()?) {
            Ok(trace) if is_cut(tracer, &trace, options.config.limit) => Err(TOO_LARGE.to_owned()),
            Ok(trace) => Ok(trace),
            Err(
                DebugInspectorError::Database(err)
                | DebugInspectorError::MuxInspector(MuxError::Database(err)),
            ) => {
                tracing::warn!(?err, "a tracer could not read state");
                Err("tracing failed".to_owned())
            }
            Err(err) => Err(err.to_string()),
        },
    )
}

/// Traces `call`, and records at most `bytes`.
pub(crate) fn trace_call<R: ExecutionRules>(
    runner: &mut Runner<R>,
    options: &GethDebugTracingOptions,
    bytes: usize,
    call: &CallTx,
) -> Result<Traced, ExecutionError> {
    let tx = call.build(call.gas())?;
    let typed = Recovered::new_unchecked(tx.inner().clone().into(), tx.signer());
    let mut tracer = tracer(options, bytes)?;
    match runner.run_typed(&typed, Some(&mut tracer)) {
        Ok(result) => finish(runner, &mut tracer, options, None, &typed, &result),
        Err(err) if hit_record_limit(&err) => Ok(Err(TOO_LARGE.to_owned())),
        Err(err) => Err(err),
    }
}

type DecodedMinedTx<R> = (
    B256,
    Recovered<<<R as ExecutionRules>::Types as evm2::EvmTypesHost>::Tx>,
);

/// Transaction `index` of `block`, decoded via `rules`, and its hash.
fn mined<R: ExecutionRules>(
    rules: &R,
    block: &BlockRecord,
    index: usize,
) -> Result<DecodedMinedTx<R>, ExecutionError> {
    let missing = || ExecutionError::Internal(format!("no transaction {index} in the block"));
    let raw = block.transactions.get(index).ok_or_else(missing)?;
    let sender = *block.senders.get(index).ok_or_else(missing)?;
    Ok((keccak256(raw), rules.decode_mined_tx(raw, sender)?))
}

/// Applies what comes before transaction `index` of `block`: its system calls, and all earlier
/// transactions, each of which must match its receipt.
pub(crate) fn run_before<R: ExecutionRules>(
    runner: &mut Runner<R>,
    block: &BlockRecord,
    index: usize,
) -> Result<(), ExecutionError> {
    runner.system_calls(&block.header)?;
    for index in 0..index {
        let (_, tx) = mined(runner.rules(), block, index)?;
        runner.apply_verified_typed(block, index, &tx)?;
    }
    Ok(())
}

/// Traces transaction `index` of `block`, records at most `bytes`, and applies the transaction, which
/// must match its receipt.
///
/// If only the tracer fails, the transaction is applied without it, and the result says what is wrong.
/// So the transactions after it can still be traced.
pub(crate) fn trace_mined<R: ExecutionRules>(
    runner: &mut Runner<R>,
    options: &GethDebugTracingOptions,
    bytes: usize,
    block: &BlockRecord,
    index: usize,
) -> Result<TraceResult, ExecutionError> {
    let (hash, tx) = mined(runner.rules(), block, index)?;
    let mut tracer = tracer(options, bytes)?;
    let first_log = block.first_log_index(index);
    tracer.set_next_log_index(usize::try_from(first_log).unwrap_or(usize::MAX));
    let traced = match runner.run_typed(&tx, Some(&mut tracer)) {
        Ok(result) => {
            verify(block, index, &result)?;
            let context = TransactionContext::default()
                .with_block_hash(block.hash)
                .with_tx_index(index)
                .with_tx_hash(hash);
            let traced = finish(runner, &mut tracer, options, Some(context), &tx, &result)?;
            runner.commit(&result)?;
            traced
        }
        Err(err) => {
            runner.apply_verified_typed(block, index, &tx)?;
            if hit_record_limit(&err) {
                Err(TOO_LARGE.to_owned())
            } else {
                tracing::warn!(error = %err, "a tracer failed a transaction that runs without it");
                Err("tracing failed".to_owned())
            }
        }
    };
    let tx_hash = Some(hash);
    Ok(match traced {
        Ok(result) => TraceResult::Success { result, tx_hash },
        Err(error) => TraceResult::Error { error, tx_hash },
    })
}

/// The Parity traces of transaction `index` of `block`, which is applied and must match its receipt.
/// Fails with [`TOO_LARGE`] if there are more than `bytes` to record.
///
/// The gas of the first trace is that of its frame, like in the others. It leaves out what the
/// transaction pays before the frame starts, and refunds.
pub(crate) fn trace_parity<R: ExecutionRules>(
    runner: &mut Runner<R>,
    bytes: usize,
    block: &BlockRecord,
    index: usize,
) -> Result<Vec<LocalizedTransactionTrace>, ExecutionError> {
    let (hash, tx) = mined(runner.rules(), block, index)?;
    let config = TracingInspectorConfig::default_parity();
    let mut tracer = TracingInspector::new(config).with_limits(limits(bytes));
    let result = runner.run_typed(&tx, Some(&mut tracer)).map_err(|err| {
        if hit_record_limit(&err) {
            ExecutionError::Execution(TOO_LARGE.to_owned())
        } else {
            err
        }
    })?;
    verify(block, index, &result)?;
    runner.commit(&result)?;
    let info = TransactionInfo {
        hash: Some(hash),
        index: u64::try_from(index).ok(),
        block_hash: Some(block.hash),
        block_number: Some(block.number()),
        base_fee: Some(block.header.base_fee_per_gas.unwrap_or_default()),
        block_timestamp: Some(block.header.timestamp),
    };
    let traces = tracer.into_parity_builder();
    Ok(traces.into_localized_transaction_traces(info))
}

fn verify<T: evm2::EvmTypesHost>(
    block: &BlockRecord,
    index: usize,
    result: &TxResultWithState<T>,
) -> Result<(), ExecutionError> {
    let result = &result.result;
    verify_replay_receipt(block, index, result.is_success(), result.tx_gas_used())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_timeout_handles_go_duration_formats() {
        for (raw, expected) in [
            ("5s", Duration::from_secs(5)),
            ("250ms", Duration::from_millis(250)),
            ("1m30s", Duration::from_secs(90)),
            ("500us", Duration::from_micros(500)),
        ] {
            assert_eq!(parse_timeout(raw).unwrap(), expected);
        }
        for raw in ["", "0s", "5days"] {
            assert!(parse_timeout(raw).is_err(), "{raw}");
        }
    }

    /// A timeout can only bring the deadline forward.
    #[test]
    fn a_timeout_does_not_extend_the_deadline() {
        let by = Instant::now() + Duration::from_secs(60);
        assert_eq!(deadline(by, None).unwrap(), by);
        assert_eq!(deadline(by, Some("5m")).unwrap(), by);
        assert!(deadline(by, Some("1s")).unwrap() < by);
        assert!(deadline(by, Some("soon")).is_err());
    }

    /// Whatever the options say, the struct logger returns no more than it may record.
    #[test]
    fn the_struct_logger_always_has_a_limit() {
        for (options, expected) in [
            (json!({}), 1_000),
            (json!({"limit": 0}), 1_000),
            (json!({"limit": 1}), 1),
            (json!({"limit": 1_000}), 1_000),
            (json!({"limit": u64::MAX}), 1_000),
            (json!({"tracer": ""}), 1_000),
            (json!({"tracer": "", "limit": 0}), 1_000),
        ] {
            let parsed = serde_json::from_value(options.clone()).unwrap();
            check(&parsed).unwrap();
            let DebugInspector::Default(_, config) = tracer(&parsed, 1_000).unwrap() else {
                panic!("{options} is another tracer");
            };
            assert_eq!(config.limit, Some(expected), "{options}");
        }
    }

    #[test]
    fn only_tracers_with_a_limit_are_supported() {
        let mux = |tracers| json!({"tracer": "muxTracer", "tracerConfig": tracers});
        for (options, supported) in [
            (json!({"tracer": "callTracer"}), true),
            (json!({"tracer": "erc7562Tracer"}), false),
            (json!({"tracer": "keccak256PreimageTracer"}), false),
            (json!({"tracer": "{result: () => 1}"}), false),
            (mux(json!({"callTracer": {}, "4byteTracer": null})), true),
            (mux(json!({"callTracer": {}, "": null})), false),
            (mux(json!({"erc7562Tracer": {}})), false),
            (mux(json!({"muxTracer": {"callTracer": {}}})), false),
        ] {
            let parsed = serde_json::from_value(options.clone()).unwrap();
            assert_eq!(check(&parsed).is_ok(), supported, "{options}");
        }
    }
}
