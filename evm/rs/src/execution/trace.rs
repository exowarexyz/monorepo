//! High-level Rust execution and tracing API (`eth_call`, `eth_estimateGas`,
//! `eth_createAccessList`, Geth tracers, and Parity traces) backed directly by [`Reader`].

use crate::{
    execution::{
        call::{self, Call},
        sim::{
            compute_access_list, decode_mined_tx, estimate_gas, verify_replay_receipt, CallTx,
            Outcome, Runner,
        },
        simpool::{default_cpus, default_threads, SimPool},
        ExecutionError, ExecutionRules,
    },
    reader::{ReadError, Reader, Snapshot},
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
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};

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
        let cpus = default_cpus();
        Self {
            reader,
            rules: Arc::new(rules),
            pool: SimPool::new(cpus, default_threads(cpus), cpus),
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

    /// When a simulation that starts now has to end. That covers what it reads before it runs.
    fn deadline(&self) -> Instant {
        let now = Instant::now();
        now.checked_add(self.timeout)
            .or_else(|| now.checked_add(Duration::from_secs(86_400)))
            .unwrap_or(now)
    }

    /// Waits for what a simulation reads before it runs, until `deadline`.
    async fn first<T>(
        deadline: Instant,
        read: impl Future<Output = Result<T, ExecutionError>>,
    ) -> Result<T, ExecutionError> {
        let read = tokio::time::timeout_at(deadline.into(), read).await;
        read.map_err(|_| ExecutionError::TimedOut)?
    }

    /// Runs `run` with a call on the state after `block`.
    async fn simulate<T: Send + 'static>(
        &self,
        request: TransactionRequest,
        block: u64,
        state_overrides: Option<StateOverride>,
        block_overrides: Option<BlockOverrides>,
        run: impl FnOnce(&mut Runner<R>, CallTx) -> Result<T, ExecutionError> + Send + 'static,
    ) -> Result<T, ExecutionError> {
        let snapshot = self.reader.snapshot_with(block).await?;
        let call = Call {
            request,
            state_overrides,
            block_overrides: block_overrides.map(Box::new),
            pending: false,
            gas_cap: self.gas_cap,
        };
        let deadline = self.deadline();
        let ready = Box::pin(call.prepare(&snapshot, block.into(), &self.rules));
        let ready = Self::first(deadline, ready).await?;
        let ready = ready.ok_or_else(|| ReadError::NotAvailable {
            block,
            published: Some(snapshot.head().number),
        })?;
        let job = move |seat| ready.run(seat, run);
        self.pool.run(None, deadline, job).await
    }

    /// Runs `job` on the state before `block`. It may replay the first `txs` transactions.
    async fn replay<T: Send + 'static>(
        &self,
        snapshot: &Snapshot,
        (block, txs): (BlockRecord, usize),
        job: impl FnOnce(BlockRecord, Runner<R>) -> Result<T, ExecutionError> + Send + 'static,
    ) -> Result<T, ExecutionError> {
        let deadline = self.deadline();
        let context = Box::pin(call::replay(snapshot, &self.rules, &block, txs));
        let context = Self::first(deadline, context).await?;
        let job = move |seat| job(block, Runner::new(context, seat));
        self.pool.run(None, deadline, job).await
    }

    /// Simulates `request` at published `block_number` (`eth_call`).
    pub async fn call(
        &self,
        request: TransactionRequest,
        block_number: u64,
        state_overrides: Option<StateOverride>,
        block_overrides: Option<BlockOverrides>,
    ) -> Result<Outcome, ExecutionError> {
        let run = |runner: &mut Runner<R>, call: CallTx| runner.call(&call.build(call.gas())?);
        self.simulate(request, block_number, state_overrides, block_overrides, run)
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
        let run = |runner: &mut Runner<R>, call: CallTx| estimate_gas(runner, &call);
        self.simulate(request, block_number, state_overrides, block_overrides, run)
            .await
    }

    /// Generates an EIP-2930 access list for `request` at published `block_number`.
    pub async fn create_access_list(
        &self,
        request: TransactionRequest,
        block_number: u64,
        state_overrides: Option<StateOverride>,
    ) -> Result<AccessListResult, ExecutionError> {
        let run = |runner: &mut Runner<R>, mut call: CallTx| {
            let (access_list, outcome) = compute_access_list(runner, &mut call)?;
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
        };
        self.simulate(request, block_number, state_overrides, None, run)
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
        let max_trace_bytes = self.max_trace_bytes;
        let run = move |runner: &mut Runner<R>, call: CallTx| {
            let tx = call.build(call.gas())?;
            let mut inspector = bounded_geth_inspector(tracing, max_trace_bytes)?;
            let result = runner.run(&tx, Some(&mut inspector))?;
            let env = runner.env;
            inspector
                .get_result::<R::Types>(None, &tx, &env, &result, runner.db_mut()?)
                .map_err(|err| ExecutionError::Execution(err.to_string()))
        };
        let (state, block) = (options.state_overrides, options.block_overrides);
        self.simulate(request, block_number, state, block, run)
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
        let max_trace_bytes = self.max_trace_bytes;
        self.replay(&snapshot, (block, index + 1), move |block, mut runner| {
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
        let snapshot = self.reader.snapshot_with(parent).await?;
        let max_trace_bytes = self.max_trace_bytes;
        self.replay(&snapshot, (block, usize::MAX), move |block, mut runner| {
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
        let snapshot = self.reader.snapshot_with(parent).await?;
        let max_trace_bytes = self.max_trace_bytes;
        self.replay(&snapshot, (block, usize::MAX), move |block, mut runner| {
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
