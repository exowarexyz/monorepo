//! High-level Rust execution and tracing API (`eth_call`, `eth_estimateGas`,
//! `eth_createAccessList`, Geth tracers, and Parity traces) backed directly by [`Reader`].

use crate::{
    execution::{
        sim::{
            compute_access_list, decode_mined_tx, estimate_gas, verify_replay_receipt, CallTx,
            Outcome, Runner, SimContext, SimMode,
        },
        simpool::{Cancel, SimPool},
        ExecutionError, ExecutionRules,
    },
    reader::{ReadError, Reader},
    types::BlockRecord,
};
use alloy_primitives::{keccak256, B256};
use alloy_rpc_types_eth::{
    state::StateOverride, AccessListResult, BlockOverrides, TransactionInfo, TransactionRequest,
};
use alloy_rpc_types_trace::{
    geth::{GethDebugTracingCallOptions, GethDebugTracingOptions, GethTrace, TraceResult},
    parity::LocalizedTransactionTrace,
};
use evm2_inspectors::tracing::{
    DebugInspector, TraceLimitBehavior, TraceLimits, TracingInspector, TracingInspectorConfig,
    TransactionContext,
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::runtime::Handle;

const DEFAULT_MAX_TRACE_BYTES: usize = 25 * 1024 * 1024;

fn trace_limits(bytes: usize) -> TraceLimits {
    TraceLimits::default()
        .set_max_recorded_bytes(Some(bytes))
        .set_behavior(TraceLimitBehavior::Halt)
}

fn bounded_geth_inspector(
    mut options: GethDebugTracingOptions,
    max_bytes: usize,
) -> Result<DebugInspector, ExecutionError> {
    if options.tracer.is_none() {
        let cap = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        options.config.limit = Some(options.config.limit.map_or(cap, |user| user.min(cap)));
    }
    DebugInspector::new(options)
        .map(|inspector| inspector.with_limits(trace_limits(max_bytes)))
        .map_err(|err| ExecutionError::InvalidParams(err.to_string()))
}

/// High-level Rust execution engine over a [`Reader`] and chain [`ExecutionRules`].
///
/// Runs `eth_call`, `eth_estimateGas`, `eth_createAccessList`, and Geth/Parity block replay
/// tracers on a dedicated [`SimPool`].
#[derive(Clone, Debug)]
pub struct Executor<R: ExecutionRules> {
    reader: Reader,
    rules: Arc<R>,
    pool: SimPool,
    gas_cap: u64,
    max_trace_bytes: usize,
    timeout: Duration,
}

impl<R: ExecutionRules> Executor<R> {
    /// Creates an executor over `reader` and `rules`.
    ///
    /// # Panics
    ///
    /// Panics if `reader.chain().chain_id != rules.chain_id()`.
    pub fn new(reader: Reader, rules: R) -> Self {
        assert_eq!(
            reader.chain().chain_id,
            rules.chain_id(),
            "Reader chain_id ({}) does not match ExecutionRules chain_id ({})",
            reader.chain().chain_id,
            rules.chain_id()
        );
        let cores = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
        let threads = (cores / 2).clamp(2, 32);
        Self {
            reader,
            rules: Arc::new(rules),
            pool: SimPool::new(threads, threads),
            gas_cap: 50_000_000,
            max_trace_bytes: DEFAULT_MAX_TRACE_BYTES,
            timeout: Duration::from_secs(30),
        }
    }

    /// Overrides the gas cap for simulated calls (`eth_call` / `eth_estimateGas`).
    #[must_use]
    pub const fn with_gas_cap(mut self, gas_cap: u64) -> Self {
        self.gas_cap = gas_cap;
        self
    }

    /// Overrides the maximum recorded bytes per Geth or Parity trace.
    #[must_use]
    pub const fn with_max_trace_bytes(mut self, max_trace_bytes: usize) -> Self {
        self.max_trace_bytes = max_trace_bytes;
        self
    }

    /// Overrides the simulation timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Overrides the simulation thread pool.
    #[must_use]
    pub fn with_pool(mut self, pool: SimPool) -> Self {
        self.pool = pool;
        self
    }

    /// Underlying [`Reader`].
    pub const fn reader(&self) -> &Reader {
        &self.reader
    }

    /// Chain [`ExecutionRules`].
    pub fn rules(&self) -> &R {
        &self.rules
    }

    async fn run_sim<T, F>(
        &self,
        context: SimContext<crate::HistoricalDatabase, R>,
        f: F,
    ) -> Result<T, ExecutionError>
    where
        F: FnOnce(Runner<R>) -> Result<T, ExecutionError> + Send + 'static,
        T: Send + 'static,
    {
        let now = Instant::now();
        let deadline = now
            .checked_add(self.timeout)
            .or_else(|| now.checked_add(Duration::from_secs(86_400)))
            .unwrap_or(now);
        let cancel = Cancel::new(deadline);
        let guard = cancel.on_drop();
        let handle = Handle::current();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.pool.submit(Box::new(move || {
            if cancel.is_cancelled() {
                return;
            }
            let _ = tx.send(f(Runner::new(context, handle, cancel)));
        }))?;
        let res = rx
            .await
            .map_err(|_| ExecutionError::Internal("simulation ended without a result".into()))?;
        guard.disarm();
        res
    }

    async fn call_context(
        &self,
        block_number: u64,
        block_overrides: Option<&BlockOverrides>,
    ) -> Result<(SimContext<crate::HistoricalDatabase, R>, u64), ExecutionError> {
        let snapshot = self.reader.snapshot_with(block_number).await?;
        let block = snapshot.header(block_number.into()).await?;
        let block = block.ok_or_else(|| ReadError::NotAvailable {
            block: block_number,
            published: Some(snapshot.head().number),
        })?;
        let state = snapshot.at(block_number)?;
        let env = self.rules.block_env(&block.header);
        let spec_number = block_overrides
            .and_then(|o| o.number)
            .map(|n| {
                u64::try_from(n).map_err(|_| {
                    ExecutionError::InvalidParams("block number override exceeds u64".into())
                })
            })
            .transpose()?
            .unwrap_or(block.number());
        let spec_time = block_overrides
            .and_then(|o| o.time)
            .unwrap_or(block.header.timestamp);
        let spec = self.rules.spec_at(spec_number, spec_time)?;
        let gas_cap = self.gas_cap.min(self.rules.tx_gas_limit_cap(spec));
        Ok((
            SimContext {
                state,
                rules: Arc::clone(&self.rules),
                spec,
                env,
                mode: SimMode::Call,
                cached_block_hash: None,
            },
            gas_cap,
        ))
    }

    /// Simulates `request` at published `block_number` (`eth_call`).
    pub async fn call(
        &self,
        request: TransactionRequest,
        block_number: u64,
        state_overrides: Option<StateOverride>,
        block_overrides: Option<BlockOverrides>,
    ) -> Result<Outcome, ExecutionError> {
        let (context, gas_cap) = self
            .call_context(block_number, block_overrides.as_ref())
            .await?;
        self.run_sim(context, move |mut runner| {
            if let Some(overrides) = &state_overrides {
                runner.apply_state_overrides(overrides)?;
            }
            if let Some(overrides) = &block_overrides {
                runner.apply_block_overrides(overrides)?;
            }
            let call = CallTx::new(request, runner.chain_id(), gas_cap, runner.db_mut()?)?
                .with_spec(runner.spec());
            runner.call(&call.build(call.gas())?)
        })
        .await
    }

    /// Estimates gas for `request` at published `block_number` (`eth_estimateGas`).
    pub async fn estimate_gas(
        &self,
        request: TransactionRequest,
        block_number: u64,
        state_overrides: Option<StateOverride>,
        block_overrides: Option<BlockOverrides>,
    ) -> Result<u64, ExecutionError> {
        let (context, gas_cap) = self
            .call_context(block_number, block_overrides.as_ref())
            .await?;
        self.run_sim(context, move |mut runner| {
            if let Some(overrides) = &state_overrides {
                runner.apply_state_overrides(overrides)?;
            }
            if let Some(overrides) = &block_overrides {
                runner.apply_block_overrides(overrides)?;
            }
            let call = CallTx::new(request, runner.chain_id(), gas_cap, runner.db_mut()?)?
                .with_spec(runner.spec());
            estimate_gas(&mut runner, &call)
        })
        .await
    }

    /// Generates an EIP-2930 access list for `request` at published `block_number`.
    pub async fn create_access_list(
        &self,
        request: TransactionRequest,
        block_number: u64,
        state_overrides: Option<StateOverride>,
    ) -> Result<AccessListResult, ExecutionError> {
        let (context, gas_cap) = self.call_context(block_number, None).await?;
        self.run_sim(context, move |mut runner| {
            if let Some(overrides) = &state_overrides {
                runner.apply_state_overrides(overrides)?;
            }
            let mut call = CallTx::new(request, runner.chain_id(), gas_cap, runner.db_mut()?)?
                .with_spec(runner.spec());
            let (access_list, outcome) = compute_access_list(&mut runner, &mut call)?;
            let error = match &outcome {
                Outcome::Success { .. } => None,
                Outcome::Revert { output, .. } => {
                    let msg = if output.is_empty() {
                        "execution reverted".to_owned()
                    } else {
                        match alloy_sol_types::decode_revert_reason(output) {
                            Some(reason) => {
                                let reason = reason.strip_prefix("revert: ").unwrap_or(&reason);
                                if reason.is_empty() {
                                    "execution reverted".to_owned()
                                } else {
                                    format!("execution reverted: {reason}")
                                }
                            }
                            None => "execution reverted".to_owned(),
                        }
                    };
                    Some(msg)
                }
                Outcome::Halt { reason, .. } => Some(reason.clone()),
            };
            Ok(AccessListResult {
                access_list,
                gas_used: alloy_primitives::U256::from(outcome.gas_used()),
                error,
            })
        })
        .await
    }

    /// Traces a simulated call (`debug_traceCall`).
    pub async fn trace_call(
        &self,
        request: TransactionRequest,
        block_number: u64,
        options: GethDebugTracingCallOptions,
    ) -> Result<GethTrace, ExecutionError> {
        if options.tx_index.is_some() {
            return Err(ExecutionError::InvalidParams(
                "txIndex is not supported".into(),
            ));
        }
        let tracing = options.tracing_options;
        DebugInspector::new(tracing.clone())
            .map_err(|err| ExecutionError::InvalidParams(err.to_string()))?;
        let (context, gas_cap) = self
            .call_context(block_number, options.block_overrides.as_ref())
            .await?;
        let state_overrides = options.state_overrides;
        let block_overrides = options.block_overrides;
        let max_trace_bytes = self.max_trace_bytes;
        self.run_sim(context, move |mut runner| {
            if let Some(overrides) = &state_overrides {
                runner.apply_state_overrides(overrides)?;
            }
            if let Some(overrides) = &block_overrides {
                runner.apply_block_overrides(overrides)?;
            }
            let call = CallTx::new(request, runner.chain_id(), gas_cap, runner.db_mut()?)?
                .with_spec(runner.spec());
            let tx = call.build(call.gas())?;
            let mut inspector = bounded_geth_inspector(tracing, max_trace_bytes)?;
            let result = runner.run(&tx, Some(&mut inspector))?;
            let env = runner.env;
            inspector
                .get_result::<R::Types>(None, &tx, &env, &result, runner.db_mut()?)
                .map_err(|err| ExecutionError::Execution(err.to_string()))
        })
        .await
    }

    /// Traces transaction `tx_hash` with a Geth tracer by replaying its block over the parent's
    /// post-state (`debug_traceTransaction`).
    pub async fn trace_transaction(
        &self,
        tx_hash: B256,
        options: GethDebugTracingOptions,
    ) -> Result<GethTrace, ExecutionError> {
        DebugInspector::new(options.clone())
            .map_err(|err| ExecutionError::InvalidParams(err.to_string()))?;
        let not_found = || ExecutionError::Execution(format!("transaction {tx_hash} not found"));
        let snapshot = self.reader.snapshot().await?.ok_or_else(not_found)?;
        let found = snapshot.block_of(tx_hash).await?;
        let (block, index) = found.ok_or_else(not_found)?;
        let parent = block
            .number()
            .checked_sub(1)
            .ok_or_else(|| ExecutionError::Internal("transaction in genesis block".into()))?;
        let state = snapshot.at(parent)?;
        let spec = self.rules.spec_at(block.number(), block.header.timestamp)?;
        let context = SimContext {
            state,
            rules: Arc::clone(&self.rules),
            spec,
            env: self.rules.block_env(&block.header),
            mode: SimMode::Block,
            cached_block_hash: None,
        };
        let max_trace_bytes = self.max_trace_bytes;
        self.run_sim(context, move |mut runner| {
            runner.system_calls(&block.header)?;
            for prior in 0..index {
                let raw = block
                    .transactions
                    .get(prior)
                    .ok_or_else(|| ExecutionError::Internal("tx index out of bounds".into()))?;
                let sender = *block
                    .senders
                    .get(prior)
                    .ok_or_else(|| ExecutionError::Internal("missing sender".into()))?;
                let tx = decode_mined_tx(raw, sender)?;
                runner.apply_verified(&block, prior, &tx)?;
            }
            let raw = block
                .transactions
                .get(index)
                .ok_or_else(|| ExecutionError::Internal("tx index out of bounds".into()))?;
            let sender = *block
                .senders
                .get(index)
                .ok_or_else(|| ExecutionError::Internal("missing sender".into()))?;
            let tx = decode_mined_tx(raw, sender)?;
            let mut inspector = bounded_geth_inspector(options, max_trace_bytes)?;
            let result = runner.run(&tx, Some(&mut inspector))?;
            verify_replay_receipt(
                &block,
                index,
                result.result.is_success(),
                result.result.tx_gas_used(),
            )?;
            let ctx = TransactionContext::default()
                .with_block_hash(block.hash)
                .with_tx_index(index)
                .with_tx_hash(keccak256(raw));
            let env = runner.env;
            let trace = inspector
                .get_result::<R::Types>(Some(ctx), &tx, &env, &result, runner.db_mut()?)
                .map_err(|err| ExecutionError::Execution(err.to_string()))?;
            runner.commit(&result)?;
            Ok(trace)
        })
        .await
    }

    /// Traces every transaction in `block` with a Geth tracer (`debug_traceBlock*`).
    pub async fn trace_block_geth(
        &self,
        block: BlockRecord,
        options: GethDebugTracingOptions,
    ) -> Result<Vec<TraceResult>, ExecutionError> {
        DebugInspector::new(options.clone())
            .map_err(|err| ExecutionError::InvalidParams(err.to_string()))?;
        let Some(parent) = block.number().checked_sub(1) else {
            return Ok(Vec::new());
        };
        let state = self.reader.at(parent).await?;
        let spec = self.rules.spec_at(block.number(), block.header.timestamp)?;
        let context = SimContext {
            state,
            rules: Arc::clone(&self.rules),
            spec,
            env: self.rules.block_env(&block.header),
            mode: SimMode::Block,
            cached_block_hash: None,
        };
        let max_trace_bytes = self.max_trace_bytes;
        self.run_sim(context, move |mut runner| {
            runner.system_calls(&block.header)?;
            let mut results = Vec::with_capacity(block.transactions.len());
            for index in 0..block.transactions.len() {
                let raw = block
                    .transactions
                    .get(index)
                    .ok_or_else(|| ExecutionError::Internal("tx index out of bounds".into()))?;
                let sender = *block
                    .senders
                    .get(index)
                    .ok_or_else(|| ExecutionError::Internal("missing sender".into()))?;
                let tx_hash = keccak256(raw);
                let tx = decode_mined_tx(raw, sender)?;
                let mut inspector = bounded_geth_inspector(options.clone(), max_trace_bytes)?;
                let res = runner.run(&tx, Some(&mut inspector))?;
                verify_replay_receipt(
                    &block,
                    index,
                    res.result.is_success(),
                    res.result.tx_gas_used(),
                )?;
                let ctx = TransactionContext::default()
                    .with_block_hash(block.hash)
                    .with_tx_index(index)
                    .with_tx_hash(tx_hash);
                let env = runner.env;
                let entry = match inspector.get_result::<R::Types>(
                    Some(ctx),
                    &tx,
                    &env,
                    &res,
                    runner.db_mut()?,
                ) {
                    Ok(result) => TraceResult::Success {
                        result,
                        tx_hash: Some(tx_hash),
                    },
                    Err(err) => TraceResult::Error {
                        error: err.to_string(),
                        tx_hash: Some(tx_hash),
                    },
                };
                runner.commit(&res)?;
                results.push(entry);
            }
            Ok(results)
        })
        .await
    }

    /// Produces Parity traces for every transaction in `block` (`trace_block`).
    pub async fn trace_block_parity(
        &self,
        block: BlockRecord,
    ) -> Result<Vec<LocalizedTransactionTrace>, ExecutionError> {
        let Some(parent) = block.number().checked_sub(1) else {
            return Ok(Vec::new());
        };
        let state = self.reader.at(parent).await?;
        let spec = self.rules.spec_at(block.number(), block.header.timestamp)?;
        let context = SimContext {
            state,
            rules: Arc::clone(&self.rules),
            spec,
            env: self.rules.block_env(&block.header),
            mode: SimMode::Block,
            cached_block_hash: None,
        };
        let max_trace_bytes = self.max_trace_bytes;
        self.run_sim(context, move |mut runner| {
            runner.system_calls(&block.header)?;
            let mut out = Vec::new();
            for index in 0..block.transactions.len() {
                let raw = block
                    .transactions
                    .get(index)
                    .ok_or_else(|| ExecutionError::Internal("tx index out of bounds".into()))?;
                let sender = *block
                    .senders
                    .get(index)
                    .ok_or_else(|| ExecutionError::Internal("missing sender".into()))?;
                let tx_hash = keccak256(raw);
                let tx = decode_mined_tx(raw, sender)?;
                let mut inspector = TracingInspector::new(TracingInspectorConfig::default_parity())
                    .with_limits(trace_limits(max_trace_bytes));
                let res = runner.run(&tx, Some(&mut inspector))?;
                verify_replay_receipt(
                    &block,
                    index,
                    res.result.is_success(),
                    res.result.tx_gas_used(),
                )?;
                runner.commit(&res)?;
                let info = TransactionInfo {
                    hash: Some(tx_hash),
                    index: u64::try_from(index).ok(),
                    block_hash: Some(block.hash),
                    block_number: Some(block.number()),
                    base_fee: Some(block.header.base_fee_per_gas.unwrap_or_default()),
                    block_timestamp: Some(block.header.timestamp),
                };
                out.extend(
                    inspector
                        .into_parity_builder()
                        .with_transaction_gas_used(res.result.tx_gas_used())
                        .into_localized_transaction_traces(info),
                );
            }
            Ok(out)
        })
        .await
    }
}
