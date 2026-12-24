//! EVM execution, gas estimation, access-list generation, and block-replay tracing over
//! [`Reader`](crate::Reader).
//!
//! Chains customize execution through [`ExecutionRules`], supplying their fork schedule,
//! `evm2` type family, transaction hooks, custom precompiles, system calls, and base-fee rule.
//! [`StandardEvmRules`] provides standard Ethereum execution out of the box.

pub mod sim;
pub mod simpool;
pub mod trace;

use crate::{reader::ReadError, types::BlockRecord};
use alloy_consensus::{Header, Transaction as _, TxEnvelope as ConsensusTxEnvelope};
use alloy_eips::{eip2935::HISTORY_STORAGE_ADDRESS, eip4788::BEACON_ROOTS_ADDRESS};
use alloy_primitives::{Bytes, U256};
use evm2::{
    env::BlockEnv,
    ethereum::{ethereum_tx_registry, TxEnvelope},
    evm::{DynDatabase, SystemTx},
    version::GasId,
    BaseEvmTypes, Evm, EvmFeatures, EvmTypes, ExecutionConfig, Precompiles, SpecId, Version,
};

/// Features disabled in call/simulation mode (`eth_call`, `eth_estimateGas`,
/// `eth_createAccessList`, `debug_traceCall`). Disabling `BLOCK_GAS_LIMIT_CHECK` keeps the
/// block's `GASLIMIT` opcode accurate while allowing calls to use the configured gas cap;
/// disabling `BALANCE_TOP_UP` prevents `evm2` from fabricating sender balance when
/// `BALANCE_CHECK` is disabled (matching Geth `eth_call` semantics).
pub const CALL_DISABLED_FEATURES: &[EvmFeatures] = &[
    EvmFeatures::FEE_CHARGE,
    EvmFeatures::NONCE_CHECK,
    EvmFeatures::BALANCE_CHECK,
    EvmFeatures::BALANCE_TOP_UP,
    EvmFeatures::EIP3607,
    EvmFeatures::BLOCK_GAS_LIMIT_CHECK,
    EvmFeatures::BASE_FEE_CHECK,
];

/// Errors produced by EVM execution, simulation, or replay configuration.
#[derive(Debug, thiserror::Error)]
pub enum ExecutionError {
    /// Failed to resolve a fork/spec for the requested block.
    #[error("{0}")]
    UnsupportedSpec(String),
    /// Failed to decode a transaction or request.
    #[error("invalid transaction: {0}")]
    InvalidTransaction(String),
    /// Invalid user parameters (e.g., conflicting state overrides).
    #[error("{0}")]
    InvalidParams(String),
    /// Transaction reverted during simulation.
    #[error("execution reverted")]
    Reverted(Bytes),
    /// Transaction halted or rejected by EVM validation.
    #[error("{0}")]
    Execution(String),
    /// Underlying history Store read failed.
    #[error("history read failed: {0}")]
    Read(#[from] ReadError),
    /// Simulation pool was busy or shut down.
    #[error("{0}")]
    Pool(#[from] simpool::PoolError),
    /// Request timed out or was cancelled.
    #[error("request timed out")]
    TimedOut,
    /// Unexpected internal error.
    #[error("internal execution error: {0}")]
    Internal(String),
}

/// Condition activating an Ethereum hardfork in a [`ForkSchedule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkActivation {
    /// Activates at or above this block number.
    Block(u64),
    /// Activates at or above this block timestamp (seconds since UNIX epoch).
    Timestamp(u64),
}

impl ForkActivation {
    /// Returns `true` when `number` and `timestamp` satisfy this activation threshold.
    pub const fn is_active(self, number: u64, timestamp: u64) -> bool {
        match self {
            Self::Block(at) => number >= at,
            Self::Timestamp(at) => timestamp >= at,
        }
    }
}

/// Ordered schedule mapping `(block_number, timestamp)` to an `evm2` [`SpecId`].
///
/// The last entry whose [`ForkActivation`] is active wins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkSchedule {
    default_spec: SpecId,
    transitions: Vec<(ForkActivation, SpecId)>,
}

impl ForkSchedule {
    /// A single fixed [`SpecId`] active from block 0.
    pub const fn fixed(spec: SpecId) -> Self {
        Self {
            default_spec: spec,
            transitions: Vec::new(),
        }
    }

    /// Fixed [`SpecId::OSAKA`] schedule (default for modern chains).
    pub const fn osaka() -> Self {
        Self::fixed(SpecId::OSAKA)
    }

    /// Fixed [`SpecId::PRAGUE`] schedule.
    pub const fn prague() -> Self {
        Self::fixed(SpecId::PRAGUE)
    }

    /// Fixed [`SpecId::CANCUN`] schedule.
    pub const fn cancun() -> Self {
        Self::fixed(SpecId::CANCUN)
    }

    /// Appends a fork transition. Transitions should be ordered chronologically.
    #[must_use]
    pub fn with_fork(mut self, activation: ForkActivation, spec: SpecId) -> Self {
        self.transitions.push((activation, spec));
        self
    }

    /// Resolves the active [`SpecId`] at `(number, timestamp)`.
    pub fn spec_at(&self, number: u64, timestamp: u64) -> SpecId {
        let mut active = self.default_spec;
        for &(activation, spec) in &self.transitions {
            if activation.is_active(number, timestamp) {
                active = spec;
            }
        }
        active
    }
}

impl Default for ForkSchedule {
    fn default() -> Self {
        Self::osaka()
    }
}

/// Parses a human-readable Ethereum hardfork name (case-insensitive) into an `evm2` [`SpecId`].
pub fn parse_spec_id(name: &str) -> Option<SpecId> {
    match name.trim().to_ascii_lowercase().as_str() {
        "frontier" => Some(SpecId::FRONTIER),
        "homestead" => Some(SpecId::HOMESTEAD),
        "tangerine" | "tangerine_whistle" => Some(SpecId::TANGERINE),
        "spurious" | "spurious_dragon" => Some(SpecId::SPURIOUS_DRAGON),
        "byzantium" => Some(SpecId::BYZANTIUM),
        "constantinople" | "petersburg" => Some(SpecId::PETERSBURG),
        "istanbul" => Some(SpecId::ISTANBUL),
        "berlin" => Some(SpecId::BERLIN),
        "london" => Some(SpecId::LONDON),
        "merge" | "paris" => Some(SpecId::MERGE),
        "shanghai" => Some(SpecId::SHANGHAI),
        "cancun" => Some(SpecId::CANCUN),
        "prague" | "pectra" => Some(SpecId::PRAGUE),
        "osaka" | "fusaka" => Some(SpecId::OSAKA),
        _ => None,
    }
}

/// Chain-specific EVM execution rules supplied to simulation, replay, and the JSON-RPC server.
///
/// Implement this trait to reproduce custom fee settlement, gas sponsorship, custom precompiles,
/// fork schedules, or custom system calls during `eth_call`, `eth_estimateGas`,
/// `eth_createAccessList`, and `debug_trace*` / `trace_*` block replay.
pub trait ExecutionRules: Send + Sync + 'static {
    /// `evm2` type family for this chain (`BaseEvmTypes` for standard Ethereum).
    type Types: EvmTypes<SpecId = SpecId, Tx = TxEnvelope, BlockEnvExt: Send> + 'static;

    /// EIP-155 chain ID.
    fn chain_id(&self) -> u64;

    /// Resolves the `evm2` [`SpecId`] for a block at `(number, timestamp)`.
    fn spec_at(&self, number: u64, timestamp: u64) -> Result<SpecId, ExecutionError>;

    /// Builds the `evm2` [`BlockEnv`] for `header`.
    fn block_env(&self, header: &Header) -> BlockEnv<Self::Types>;

    /// Builds the `evm2` [`BlockEnv`] for a `"pending"` call or gas estimate on top of `head`.
    fn pending_block_env(&self, head: &BlockRecord) -> BlockEnv<Self::Types> {
        let mut env = self.block_env(&head.header);
        env.number = U256::from(head.number().saturating_add(1));
        env.basefee = U256::from(self.next_base_fee(&head.header));
        env
    }

    /// Expected base fee of the block following `parent` (used by `eth_gasPrice`,
    /// `eth_feeHistory`, and `"pending"` simulations). Defaults to standard EIP-1559.
    fn next_base_fee(&self, parent: &Header) -> u64 {
        standard_next_base_fee(
            parent.base_fee_per_gas.unwrap_or_default(),
            parent.gas_used,
            parent.gas_limit,
            0,
        )
    }

    /// Maximum per-transaction gas limit enforced by the chain at `spec` (defaults to the
    /// protocol's EIP-7825 per-tx cap).
    fn tx_gas_limit_cap(&self, spec: SpecId) -> u64 {
        sim::tx_gas_limit_cap(spec)
    }

    /// Intrinsic base transaction gas stipend at `spec` (defaults to `GasId::TxBaseStipend`,
    /// 21,000 on standard Ethereum).
    fn tx_base_stipend(&self, spec: SpecId) -> u64 {
        Version::new(spec).gas_params.get(GasId::TxBaseStipend)
    }

    /// Effective gas price paid by `tx` inside `header` (used by RPC transaction/receipt
    /// formatting; defaults to the standard Ethereum EIP-1559 / legacy formula).
    fn effective_gas_price(&self, tx: &ConsensusTxEnvelope, header: &Header) -> u128 {
        tx.effective_gas_price(header.base_fee_per_gas)
    }

    /// Blob fee schedule parameters active at `spec` (defaults to Ethereum Cancun/Prague/Osaka).
    fn blob_params(&self, spec: SpecId) -> alloy_eips::eip7840::BlobParams {
        if spec.enables(SpecId::OSAKA) {
            alloy_eips::eip7840::BlobParams::osaka()
        } else if spec.enables(SpecId::PRAGUE) {
            alloy_eips::eip7840::BlobParams::prague()
        } else {
            alloy_eips::eip7840::BlobParams::cancun()
        }
    }

    /// Blob base fee for `header` (used by `eth_blobBaseFee`, `eth_feeHistory`, type-3 receipts,
    /// and `BlockEnv`).
    fn blob_base_fee(&self, header: &Header) -> u128 {
        let spec = self
            .spec_at(header.number, header.timestamp)
            .unwrap_or(SpecId::OSAKA);
        header.blob_fee(self.blob_params(spec)).unwrap_or(0)
    }

    /// Expected blob base fee of the block following `parent` (used by `eth_feeHistory`).
    fn next_blob_base_fee(&self, parent: &Header) -> u128 {
        let (Some(excess), Some(used)) = (parent.excess_blob_gas, parent.blob_gas_used) else {
            return 0;
        };
        let next_spec = self
            .spec_at(parent.number.saturating_add(1), parent.timestamp)
            .unwrap_or(SpecId::OSAKA);
        if !next_spec.enables(SpecId::CANCUN) {
            return 0;
        }
        let params = self.blob_params(next_spec);
        let next_excess = if next_spec.enables(SpecId::OSAKA) {
            params.next_block_excess_blob_gas_osaka(
                excess,
                used,
                parent.base_fee_per_gas.unwrap_or_default(),
            )
        } else {
            excess
                .saturating_add(used)
                .saturating_sub(params.target_blob_gas_per_block())
        };
        params.calc_blob_fee(next_excess)
    }

    /// Blob gas utilization ratio (`blob_gas_used / max_blob_gas_per_block`) for `header`.
    fn blob_gas_used_ratio(&self, header: &Header) -> f64 {
        let Some(used) = header.blob_gas_used else {
            return 0.0;
        };
        let spec = self
            .spec_at(header.number, header.timestamp)
            .unwrap_or(SpecId::OSAKA);
        let max = self.blob_params(spec).max_blob_gas_per_block();
        if max == 0 {
            0.0
        } else {
            (used as f64) / (max as f64)
        }
    }

    /// Constructs a fresh `evm2` [`Evm`] over `database`.
    ///
    /// When `call_mode` is `true`, fee charging, nonce/balance checks, and block gas-limit checks
    /// should be disabled (matching Geth's `eth_call` semantics). When `false`, full block
    /// execution rules (including custom fee and sponsorship hooks) apply for accurate replay.
    fn build_evm<'a>(
        &self,
        spec: SpecId,
        block: BlockEnv<Self::Types>,
        database: impl DynDatabase + 'a,
        call_mode: bool,
    ) -> Evm<'a, Self::Types>;

    /// Reconfigures a warm thread-local [`Evm`] for a new block or simulation.
    fn configure_evm(
        &self,
        evm: &mut Evm<'static, Self::Types>,
        spec: SpecId,
        block: BlockEnv<Self::Types>,
        call_mode: bool,
    );

    /// System calls executed at the start of a block before transaction `0`.
    ///
    /// Defaults to EIP-2935 (`HISTORY_STORAGE_ADDRESS` with `parent_hash`, Prague+) and EIP-4788
    /// (`BEACON_ROOTS_ADDRESS` with `parent_beacon_block_root`, Cancun+).
    fn system_calls(&self, header: &Header, spec: SpecId) -> Vec<SystemTx> {
        let mut calls = Vec::new();
        if spec.enables(SpecId::PRAGUE) {
            calls.push(SystemTx::new(
                HISTORY_STORAGE_ADDRESS,
                Bytes::copy_from_slice(header.parent_hash.as_slice()),
            ));
        }
        if spec.enables(SpecId::CANCUN) {
            if let Some(root) = header.parent_beacon_block_root {
                calls.push(SystemTx::new(
                    BEACON_ROOTS_ADDRESS,
                    Bytes::copy_from_slice(root.as_slice()),
                ));
            }
        }
        calls
    }
}

/// Standard Ethereum EIP-1559 next-block base fee calculation (elasticity 2, denominator 8).
pub fn standard_next_base_fee(
    parent_base_fee: u64,
    parent_gas_used: u64,
    parent_gas_limit: u64,
    min_base_fee: u64,
) -> u64 {
    let target = parent_gas_limit / 2;
    if target == 0 || parent_gas_used == target {
        return parent_base_fee.max(min_base_fee);
    }
    let base = u128::from(parent_base_fee);
    let target_u128 = u128::from(target);
    if parent_gas_used > target {
        let delta = u128::from(parent_gas_used.saturating_sub(target));
        let increase = base
            .saturating_mul(delta)
            .checked_div(target_u128)
            .unwrap_or(0)
            .checked_div(8)
            .unwrap_or(0)
            .max(1);
        u64::try_from(base.saturating_add(increase))
            .unwrap_or(u64::MAX)
            .max(min_base_fee)
    } else {
        let delta = u128::from(target.saturating_sub(parent_gas_used));
        let decrease = base
            .saturating_mul(delta)
            .checked_div(target_u128)
            .unwrap_or(0)
            .checked_div(8)
            .unwrap_or(0);
        u64::try_from(base.saturating_sub(decrease))
            .unwrap_or(0)
            .max(min_base_fee)
    }
}

/// Standard Ethereum [`ExecutionRules`] using `evm2`'s [`BaseEvmTypes`], standard precompiles,
/// standard EIP-1559 fee calculation, and a configurable [`ForkSchedule`].
#[derive(Clone, Debug)]
pub struct StandardEvmRules {
    chain_id: u64,
    forks: ForkSchedule,
    min_base_fee: u64,
}

impl StandardEvmRules {
    /// Creates standard Ethereum execution rules for `chain_id` with `forks`.
    pub const fn new(chain_id: u64, forks: ForkSchedule) -> Self {
        Self {
            chain_id,
            forks,
            min_base_fee: 0,
        }
    }

    /// Sets a minimum base fee floor returned by [`ExecutionRules::next_base_fee`].
    #[must_use]
    pub const fn with_min_base_fee(mut self, min_base_fee: u64) -> Self {
        self.min_base_fee = min_base_fee;
        self
    }

    fn execution_config(&self, spec: SpecId, call_mode: bool) -> ExecutionConfig<BaseEvmTypes> {
        let mut version = Version::new(spec);
        version.chain_id = self.chain_id;
        if call_mode {
            for &feature in CALL_DISABLED_FEATURES {
                version.features.set(feature, false);
            }
        }
        ExecutionConfig::for_spec_and_version(spec, version)
    }
}

impl ExecutionRules for StandardEvmRules {
    type Types = BaseEvmTypes;

    fn chain_id(&self) -> u64 {
        self.chain_id
    }

    fn spec_at(&self, number: u64, timestamp: u64) -> Result<SpecId, ExecutionError> {
        Ok(self.forks.spec_at(number, timestamp))
    }

    fn block_env(&self, header: &Header) -> BlockEnv<BaseEvmTypes> {
        let blob_basefee = self.blob_base_fee(header).max(1);
        BlockEnv::<BaseEvmTypes> {
            number: U256::from(header.number),
            beneficiary: header.beneficiary,
            timestamp: U256::from(header.timestamp),
            gas_limit: U256::from(header.gas_limit),
            basefee: U256::from(header.base_fee_per_gas.unwrap_or_default()),
            difficulty: header.difficulty,
            prevrandao: U256::from_be_bytes(header.mix_hash.0),
            blob_basefee: U256::from(blob_basefee),
            ..BlockEnv::<BaseEvmTypes>::default()
        }
    }

    fn next_base_fee(&self, parent: &Header) -> u64 {
        standard_next_base_fee(
            parent.base_fee_per_gas.unwrap_or_default(),
            parent.gas_used,
            parent.gas_limit,
            self.min_base_fee,
        )
    }

    fn build_evm<'a>(
        &self,
        spec: SpecId,
        block: BlockEnv<BaseEvmTypes>,
        database: impl DynDatabase + 'a,
        call_mode: bool,
    ) -> Evm<'a, BaseEvmTypes> {
        let config = self.execution_config(spec, call_mode);
        Evm::new_with_execution_config(
            config,
            spec,
            block,
            ethereum_tx_registry(spec),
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
        let config = self.execution_config(spec, call_mode);
        if evm.spec_id() == spec {
            evm.set_block_and_execution_config_within_spec(block, config);
        } else {
            evm.set_block_and_execution_config(
                block,
                config,
                spec,
                ethereum_tx_registry(spec),
                Precompiles::base(spec),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fork_schedule_resolves_block_and_timestamp_activations() {
        let schedule = ForkSchedule::fixed(SpecId::LONDON)
            .with_fork(ForkActivation::Block(10), SpecId::SHANGHAI)
            .with_fork(ForkActivation::Timestamp(1_700_000_100), SpecId::CANCUN)
            .with_fork(ForkActivation::Timestamp(1_700_000_200), SpecId::PRAGUE)
            .with_fork(ForkActivation::Timestamp(1_700_000_300), SpecId::OSAKA);

        assert_eq!(schedule.spec_at(0, 1_700_000_000), SpecId::LONDON);
        assert_eq!(schedule.spec_at(9, 1_700_000_099), SpecId::LONDON);
        assert_eq!(schedule.spec_at(10, 1_700_000_099), SpecId::SHANGHAI);
        assert_eq!(schedule.spec_at(10, 1_700_000_100), SpecId::CANCUN);
        assert_eq!(schedule.spec_at(10, 1_700_000_250), SpecId::PRAGUE);
        assert_eq!(schedule.spec_at(10, 1_700_000_300), SpecId::OSAKA);
    }

    #[test]
    fn eip1559_next_base_fee_respects_elasticity_and_floor() {
        // Exact target gas keeps base fee unchanged.
        assert_eq!(
            standard_next_base_fee(1_000_000_000, 15_000_000, 30_000_000, 0),
            1_000_000_000
        );
        // Full block increases base fee by 12.5%.
        assert_eq!(
            standard_next_base_fee(1_000_000_000, 30_000_000, 30_000_000, 0),
            1_125_000_000
        );
        // Empty block decreases base fee by 12.5%, clamped at min_base_fee.
        assert_eq!(
            standard_next_base_fee(1_000_000_000, 0, 30_000_000, 0),
            875_000_000
        );
        assert_eq!(
            standard_next_base_fee(1_000_000_000, 0, 30_000_000, 950_000_000),
            950_000_000
        );
    }

    #[test]
    fn parse_spec_id_accepts_case_insensitive_names() {
        assert_eq!(parse_spec_id("osaka"), Some(SpecId::OSAKA));
        assert_eq!(parse_spec_id("PRAGUE"), Some(SpecId::PRAGUE));
        assert_eq!(parse_spec_id("Constantinople"), Some(SpecId::PETERSBURG));
        assert_eq!(parse_spec_id("unknown-fork"), None);
    }
}
