//! High-level Rust execution and tracing API (`eth_call`, `eth_estimateGas`,
//! `eth_createAccessList`, Geth tracers, and Parity traces) backed directly by [`Reader`].

use crate::{
    execution::{
        call::{self, Call},
        sim::{compute_access_list, estimate_gas, CallTx, Outcome, Runner},
        simpool::{default_cpus, default_threads, SimPool},
        tracer, ExecutionError, ExecutionRules,
    },
    reader::{ReadError, Reader, Snapshot},
    types::BlockRecord,
};
use alloy_primitives::B256;
use alloy_rpc_types_eth::{
    state::StateOverride, AccessListResult, BlockOverrides, TransactionRequest,
};
use alloy_rpc_types_trace::{
    geth::{GethDebugTracingCallOptions, GethDebugTracingOptions, GethTrace, TraceResult},
    parity::LocalizedTransactionTrace,
};
use std::{
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};

const DEFAULT_MAX_TRACE_BYTES: usize = 25 * 1024 * 1024;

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

    /// Overrides the maximum recorded bytes per Geth trace, or of the Parity traces of one transaction.
    /// A trace that needs more fails.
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

    /// When a simulation that starts now has to end, which may be earlier if a tracer has a `timeout`.
    /// That covers what it reads before it runs.
    fn deadline(&self, timeout: Option<&str>) -> Result<Instant, ExecutionError> {
        let now = Instant::now();
        let deadline = now
            .checked_add(self.timeout)
            .or_else(|| now.checked_add(Duration::from_secs(86_400)))
            .unwrap_or(now);
        tracer::deadline(deadline, timeout)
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
        timeout: Option<&str>,
        run: impl Fn(&mut Runner<R>, CallTx) -> Result<T, ExecutionError> + Send + Sync + 'static,
    ) -> Result<T, ExecutionError> {
        let snapshot = self.reader.snapshot_with(block).await?;
        let call = Call {
            request,
            state_overrides,
            block_overrides: block_overrides.map(Box::new),
            pending: false,
            gas_cap: self.gas_cap,
        };
        let deadline = self.deadline(timeout)?;
        let ready = Box::pin(call.prepare(&snapshot, block.into(), &self.rules));
        let ready = Self::first(deadline, ready).await?;
        let ready = ready.ok_or_else(|| ReadError::NotAvailable {
            block,
            published: Some(snapshot.head().number),
        })?;
        ready.run(&self.pool, None, deadline, run).await
    }

    /// Runs `job` on the state before `block`. It may replay the first `txs` transactions. `timeout` is
    /// that of its tracer.
    async fn replay<T: Send + 'static>(
        &self,
        snapshot: &Snapshot,
        (block, txs): (BlockRecord, usize),
        timeout: Option<&str>,
        job: impl FnOnce(BlockRecord, Runner<R>) -> Result<T, ExecutionError> + Send + 'static,
    ) -> Result<T, ExecutionError> {
        let deadline = self.deadline(timeout)?;
        let context = Box::pin(call::replay(snapshot, &self.rules, &block, txs));
        let context = Self::first(deadline, context).await?;
        let job = move |seat| job(block, Runner::new(context, seat));
        self.pool.run(None, None, deadline, job).await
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
        let (state, block) = (state_overrides, block_overrides);
        self.simulate(request, block_number, state, block, None, run)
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
        let (state, block) = (state_overrides, block_overrides);
        self.simulate(request, block_number, state, block, None, run)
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
        self.simulate(request, block_number, state_overrides, None, None, run)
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
        let (state, block) = (options.state_overrides, options.block_overrides);
        let options = options.tracing_options;
        tracer::check(&options)?;
        let (timeout, bytes) = (options.timeout.clone(), self.max_trace_bytes);
        let run = move |runner: &mut Runner<R>, call: CallTx| {
            tracer::trace_call(runner, &options, bytes, &call)?.map_err(ExecutionError::Execution)
        };
        self.simulate(request, block_number, state, block, timeout.as_deref(), run)
            .await
    }

    /// Traces transaction `tx_hash` with a Geth tracer by replaying its block over the parent's
    /// post-state (`debug_traceTransaction`).
    pub async fn trace_transaction(
        &self,
        tx_hash: B256,
        options: GethDebugTracingOptions,
    ) -> Result<GethTrace, ExecutionError> {
        tracer::check(&options)?;
        let not_found = || ExecutionError::Execution(format!("transaction {tx_hash} not found"));
        let snapshot = self.reader.snapshot().await?.ok_or_else(not_found)?;
        let found = snapshot.block_of(tx_hash).await?;
        let (block, index) = found.ok_or_else(not_found)?;
        let (timeout, bytes) = (options.timeout.clone(), self.max_trace_bytes);
        let job = move |block: BlockRecord, mut runner: Runner<R>| {
            tracer::run_before(&mut runner, &block, index)?;
            match tracer::trace_mined(&mut runner, &options, bytes, &block, index)? {
                TraceResult::Success { result, .. } => Ok(result),
                TraceResult::Error { error, .. } => Err(ExecutionError::Execution(error)),
            }
        };
        self.replay(&snapshot, (block, index + 1), timeout.as_deref(), job)
            .await
    }

    /// Traces every transaction in `block` with a Geth tracer (`debug_traceBlock*`).
    ///
    /// If only the tracer fails a transaction, for example because its trace is too large, the result has
    /// an error for that one, and the traces of the others.
    pub async fn trace_block_geth(
        &self,
        block: BlockRecord,
        options: GethDebugTracingOptions,
    ) -> Result<Vec<TraceResult>, ExecutionError> {
        tracer::check(&options)?;
        let Some(parent) = block.number().checked_sub(1) else {
            return Ok(Vec::new());
        };
        let snapshot = self.reader.snapshot_for(parent).await?;
        let (timeout, bytes) = (options.timeout.clone(), self.max_trace_bytes);
        let job = move |block: BlockRecord, mut runner: Runner<R>| {
            tracer::run_before(&mut runner, &block, 0)?;
            (0..block.transactions.len())
                .map(|index| tracer::trace_mined(&mut runner, &options, bytes, &block, index))
                .collect()
        };
        self.replay(&snapshot, (block, usize::MAX), timeout.as_deref(), job)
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
        let snapshot = self.reader.snapshot_for(parent).await?;
        let bytes = self.max_trace_bytes;
        let job = move |block: BlockRecord, mut runner: Runner<R>| {
            tracer::run_before(&mut runner, &block, 0)?;
            let mut traces = Vec::new();
            for index in 0..block.transactions.len() {
                traces.extend(tracer::trace_parity(&mut runner, bytes, &block, index)?);
            }
            Ok(traces)
        };
        self.replay(&snapshot, (block, usize::MAX), None, job).await
    }
}
