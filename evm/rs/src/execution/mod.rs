//! EVM execution, gas estimation, access-list generation, and block-replay tracing over
//! [`Reader`](crate::Reader).
//!
//! Chains customize execution through [`ExecutionRules`], supplying their fork schedule,
//! `evm2` type family, transaction hooks, custom precompiles, system calls, and base-fee rule.
//! [`StandardEvmRules`] provides standard Ethereum execution out of the box.

pub(crate) mod call;
pub mod sim;
pub mod simpool;
pub mod trace;
pub(crate) mod tracer;

use crate::{reader::ReadError, schema::Malformed, types::HeaderRecord};
use alloy_consensus::{
    transaction::Recovered, Header, Transaction, TxEnvelope as ConsensusTxEnvelope,
};
use alloy_eips::{
    eip1559::INITIAL_BASE_FEE, eip2718::Decodable2718 as _, eip2930::AccessList,
    eip2935::HISTORY_STORAGE_ADDRESS, eip4788::BEACON_ROOTS_ADDRESS, eip7840::BlobParams,
};
use alloy_primitives::{Address, Bytes, U256};
use evm2::{
    env::BlockEnv,
    ethereum::{ethereum_tx_registry, TxEnvelope},
    evm::{DynDatabase, SystemTx},
    version::GasId,
    BaseEvmTypes, Evm, EvmFeatures, EvmTypes, ExecutionConfig, Precompiles, SpecId, Version,
};
use std::borrow::Cow;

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
///
/// A call that names no gas price, or zero, runs with a `basefee` of zero, and one that offers nothing
/// for its blobs with a `blob_basefee` of zero, like in Geth. The rules get such a block through
/// [`Self::configure_evm`], in the same way as one with overrides, and only in call mode. Whether a
/// call pays depends on the most that it offers, not on how the chain sets its price. If the chain
/// shows its contracts another base fee than the one that calls pay, keep that in the
/// `BlockEnvExt`, which is not changed.
///
/// A simulated call may run more than once before it is answered, and early runs may see zero, empty
/// code, or no account instead of what the chain has. So everything here must depend on nothing but
/// its arguments. The handlers, precompiles, and inspectors that it gives the EVM must depend on
/// nothing but their arguments and the state they read, and must leave nothing behind once the EVM
/// has discarded a transaction.
pub trait ExecutionRules: Send + Sync + 'static {
    /// `evm2` type family for this chain (`BaseEvmTypes` for standard Ethereum).
    ///
    /// Custom chains (e.g. `commonware-evm` with `0x7a` PQ/AA envelopes) may supply any
    /// `EvmTypes` whose `Tx` implements `alloy_consensus::Transaction` and `From<TxEnvelope>`.
    type Types: EvmTypes<SpecId = SpecId, Tx: Transaction + From<TxEnvelope>, BlockEnvExt: Send + Sync>
        + 'static;

    /// EIP-155 chain ID.
    fn chain_id(&self) -> u64;

    /// Decodes a raw mined EIP-2718 transaction and pairs it with its stored `sender` for block
    /// replay and tracing. Defaults to standard Ethereum `0x00..=0x04` envelopes.
    fn decode_mined_tx(
        &self,
        raw: &Bytes,
        sender: Address,
    ) -> Result<Recovered<<Self::Types as evm2::EvmTypesHost>::Tx>, ExecutionError> {
        let eth = sim::decode_mined_tx(raw, sender)?;
        let (tx, signer) = eth.into_parts();
        Ok(Recovered::new_unchecked(tx.into(), signer))
    }

    /// Extracts `(to, access_list)` prefetch hints from a raw mined transaction before replay.
    /// Defaults to standard Ethereum EIP-2718 decoding.
    fn tx_prefetch_hints(&self, raw: &[u8]) -> (Option<Address>, Option<AccessList>) {
        let mut slice = raw;
        let Ok(tx) = ConsensusTxEnvelope::decode_2718(&mut slice) else {
            return (None, None);
        };
        (tx.to(), tx.access_list().cloned())
    }

    /// Optional JSON formatter for custom EIP-2718 transactions (such as `0x7a` PQ/AA) served by
    /// `eth_getTransactionByHash`, `eth_getTransactionByBlock*`, and `eth_getBlockBy*`.
    ///
    /// Returning `None` falls back to standard Ethereum `TxEnvelope` JSON formatting.
    fn format_custom_tx_json(
        &self,
        _record: &HeaderRecord,
        _index: u32,
        _sender: Address,
        _raw: &[u8],
    ) -> Option<Result<serde_json::Value, Malformed>> {
        None
    }

    /// Resolves the `evm2` [`SpecId`] for a block at `(number, timestamp)`.
    fn spec_at(&self, number: u64, timestamp: u64) -> Result<SpecId, ExecutionError>;

    /// Builds the `evm2` [`BlockEnv`] for `header`.
    fn block_env(&self, header: &Header) -> BlockEnv<Self::Types>;

    /// Builds the `evm2` [`BlockEnv`] for a `"pending"` call or gas estimate on top of `head`.
    fn pending_block_env(&self, head: &Header) -> BlockEnv<Self::Types> {
        let mut env = self.block_env(head);
        env.number = U256::from(head.number.saturating_add(1));
        env.basefee = U256::from(self.next_base_fee(head));
        env.blob_basefee = U256::from(self.next_blob_base_fee(head).max(1));
        env
    }

    /// Expected base fee of the block following `parent` (used by `eth_gasPrice`,
    /// `eth_feeHistory`, and `"pending"` simulations). Defaults to standard EIP-1559, which starts at
    /// 1 gwei in the first London block. Zero before that.
    fn next_base_fee(&self, parent: &Header) -> u64 {
        eip1559_next_base_fee(self, parent, 0)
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

    /// Effective gas price paid by `tx` inside `header` (stored with receipts and fees by
    /// [`PreparedBlock`](crate::PreparedBlock), and used by RPC transaction formatting; defaults to
    /// the standard Ethereum EIP-1559 / legacy formula).
    fn effective_gas_price(&self, tx: &ConsensusTxEnvelope, header: &Header) -> u128 {
        tx.effective_gas_price(header.base_fee_per_gas)
    }

    /// Blob fee schedule parameters of a block at `spec` and `timestamp`.
    ///
    /// Defaults to those that Cancun, Prague, and Osaka set. A chain that changes them between
    /// hard forks must override this, or its blob prices are wrong and its blocks do not replay.
    /// Rules that wrap the rules of such a chain must pass this on to them.
    fn blob_params(&self, spec: SpecId, _timestamp: u64) -> BlobParams {
        spec_blob_params(spec)
    }

    /// Blob base fee for `header` (stored for `eth_feeHistory` and blob receipts by
    /// [`PreparedBlock`](crate::PreparedBlock), and used by `eth_blobBaseFee` and `BlockEnv`).
    fn blob_base_fee(&self, header: &Header) -> u128 {
        let spec = self
            .spec_at(header.number, header.timestamp)
            .unwrap_or(SpecId::OSAKA);
        header
            .blob_fee(self.blob_params(spec, header.timestamp))
            .unwrap_or(0)
    }

    /// Expected blob base fee of the block following `parent` (used by `eth_feeHistory` and `"pending"`
    /// simulations).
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
        let params = self.blob_params(next_spec, parent.timestamp);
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

    /// Most blob gas the block of `header` can use (stored for `eth_feeHistory` by
    /// [`PreparedBlock`](crate::PreparedBlock)).
    fn blob_gas_limit(&self, header: &Header) -> u64 {
        let spec = self
            .spec_at(header.number, header.timestamp)
            .unwrap_or(SpecId::OSAKA);
        self.blob_params(spec, header.timestamp)
            .max_blob_gas_per_block()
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

/// Base fee of the block after `parent`, at least `min`. Zero if that block is before London.
fn eip1559_next_base_fee<R: ExecutionRules + ?Sized>(rules: &R, parent: &Header, min: u64) -> u64 {
    let has_base_fee = |number| {
        let spec = rules.spec_at(number, parent.timestamp);
        spec.unwrap_or(SpecId::OSAKA).enables(SpecId::LONDON)
    };
    if !has_base_fee(parent.number.saturating_add(1)) {
        return 0;
    }
    if !has_base_fee(parent.number) {
        return INITIAL_BASE_FEE.max(min);
    }
    standard_next_base_fee(
        parent.base_fee_per_gas.unwrap_or_default(),
        parent.gas_used,
        parent.gas_limit,
        min,
    )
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

/// Blob parameters that the last hard fork up to `spec` set.
const fn spec_blob_params(spec: SpecId) -> BlobParams {
    if spec.enables(SpecId::OSAKA) {
        BlobParams::osaka()
    } else if spec.enables(SpecId::PRAGUE) {
        BlobParams::prague()
    } else {
        BlobParams::cancun()
    }
}

/// Forks of the chain with `chain_id` that change only its blob parameters (EIP-7892), as
/// `(timestamp, parameters)`. Empty for a chain that is not known here.
///
/// The timestamps are those of Geth's `params/chainspecs`.
const fn known_blob_forks(chain_id: u64) -> &'static [(u64, BlobParams)] {
    const MAINNET: &[(u64, BlobParams)] = &[
        (1_765_290_071, BlobParams::bpo1()),
        (1_767_747_671, BlobParams::bpo2()),
    ];
    const SEPOLIA: &[(u64, BlobParams)] = &[
        (1_761_017_184, BlobParams::bpo1()),
        (1_761_607_008, BlobParams::bpo2()),
    ];
    const HOODI: &[(u64, BlobParams)] = &[
        (1_762_365_720, BlobParams::bpo1()),
        (1_762_955_544, BlobParams::bpo2()),
    ];
    match chain_id {
        1 => MAINNET,
        11_155_111 => SEPOLIA,
        560_048 => HOODI,
        _ => &[],
    }
}

/// Standard Ethereum [`ExecutionRules`] using `evm2`'s [`BaseEvmTypes`], standard precompiles,
/// standard EIP-1559 fee calculation, and a configurable [`ForkSchedule`].
#[derive(Clone, Debug)]
pub struct StandardEvmRules {
    chain_id: u64,
    forks: ForkSchedule,
    /// Changes of the blob parameters between hard forks, in the order of their timestamps.
    blob_forks: Cow<'static, [(u64, BlobParams)]>,
    min_base_fee: u64,
}

impl StandardEvmRules {
    /// Creates standard Ethereum execution rules for `chain_id` with `forks`.
    ///
    /// Knows the forks of mainnet, Sepolia, and Hoodi that change only blob parameters. Any other
    /// chain with such forks needs [`Self::with_blob_forks`].
    pub const fn new(chain_id: u64, forks: ForkSchedule) -> Self {
        Self {
            chain_id,
            forks,
            blob_forks: Cow::Borrowed(known_blob_forks(chain_id)),
            min_base_fee: 0,
        }
    }

    /// Sets the forks that change only blob parameters (EIP-7892), as `(timestamp, parameters)`, in
    /// any order. Replaces those that are known for the chain.
    ///
    /// Osaka brought these forks. A block of an earlier hard fork is in none of them, so a chain that
    /// has not reached Osaka keeps its parameters, whatever its ID and its clock.
    #[must_use]
    pub fn with_blob_forks(mut self, forks: impl IntoIterator<Item = (u64, BlobParams)>) -> Self {
        let mut forks: Vec<_> = forks.into_iter().collect();
        forks.sort_by_key(|(timestamp, _)| *timestamp);
        self.blob_forks = forks.into();
        self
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

    fn blob_params(&self, spec: SpecId, timestamp: u64) -> BlobParams {
        let started = self
            .blob_forks
            .iter()
            .rev()
            .find(|(at, _)| *at <= timestamp);
        match started {
            Some((_, params)) if spec.enables(SpecId::OSAKA) => *params,
            _ => spec_blob_params(spec),
        }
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
        eip1559_next_base_fee(self, parent, self.min_base_fee)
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

    /// Blocks of mainnet around each fork that changed the blob parameters, with the prices and the
    /// share of the blob limit that its nodes report.
    #[test]
    fn blob_prices_follow_the_forks_of_mainnet() {
        let rules = StandardEvmRules::new(1, ForkSchedule::osaka());
        // Timestamp, excess and used blob gas, base fee, then its price, the next one, and blobs.
        let blocks: [([u64; 4], u128, u128, f64); 5] = [
            (
                [1_765_290_059, 82_747_184, 917_504, 237_807_771],
                15_005_645,
                15_403_588,
                7.0 / 9.0,
            ),
            (
                [1_765_290_071, 83_053_018, 655_360, 227_355_166],
                20_973,
                21_529,
                5.0 / 15.0,
            ),
            (
                [1_767_747_647, 121_809_838, 917_504, 32_969_686],
                2_179_614,
                2_079_307,
                7.0 / 15.0,
            ),
            (
                [1_767_747_671, 121_416_622, 1_048_576, 32_870_555],
                32_568,
                33_557,
                8.0 / 21.0,
            ),
            (
                [1_798_222_139, 176_660_415, 786_432, 68_856_691],
                3_682_083,
                3_765_623,
                6.0 / 21.0,
            ),
        ];
        for ([timestamp, excess, used, base_fee], price, next, ratio) in blocks {
            let header = Header {
                timestamp,
                excess_blob_gas: Some(excess),
                blob_gas_used: Some(used),
                base_fee_per_gas: Some(base_fee),
                ..Header::default()
            };
            assert_eq!(rules.blob_base_fee(&header), price, "{timestamp}");
            assert_eq!(rules.next_blob_base_fee(&header), next, "{timestamp}");
            assert_eq!(rules.block_env(&header).blob_basefee, U256::from(price));
            let used = used as f64 / rules.blob_gas_limit(&header) as f64;
            assert!((used - ratio).abs() < 1e-12);
        }
    }

    #[test]
    fn blob_forks_can_be_set() {
        let params = |rules: &StandardEvmRules, at| rules.blob_params(SpecId::OSAKA, at);
        let (first, second) = (BlobParams::bpo1(), BlobParams::bpo2());

        let other = StandardEvmRules::new(31_337, ForkSchedule::osaka());
        assert_eq!(params(&other, u64::MAX), BlobParams::osaka());
        let other = other.with_blob_forks([(200, second), (100, first)]);
        assert_eq!(params(&other, 99), BlobParams::osaka());
        assert_eq!(params(&other, 100), first);
        assert_eq!(params(&other, 200), second);

        let none = StandardEvmRules::new(1, ForkSchedule::osaka()).with_blob_forks([]);
        assert_eq!(params(&none, u64::MAX), BlobParams::osaka());
    }

    /// A chain that has not reached Osaka keeps the parameters of its hard fork, also under the chain
    /// ID of one whose forks are known, and after their times.
    #[test]
    fn blob_forks_start_with_osaka() {
        for (spec, params) in [
            (SpecId::CANCUN, BlobParams::cancun()),
            (SpecId::PRAGUE, BlobParams::prague()),
            (SpecId::OSAKA, BlobParams::bpo2()),
        ] {
            let rules = StandardEvmRules::new(1, ForkSchedule::fixed(spec));
            assert_eq!(rules.blob_params(spec, u64::MAX), params);
        }
    }

    #[test]
    fn the_base_fee_starts_with_london() {
        let forks = ForkSchedule::fixed(SpecId::BERLIN)
            .with_fork(ForkActivation::Block(10), SpecId::LONDON);
        let rules = StandardEvmRules::new(1, forks);
        let after = |rules: &StandardEvmRules, number, base_fee_per_gas| {
            rules.next_base_fee(&Header {
                number,
                gas_limit: 30_000_000,
                gas_used: 30_000_000,
                base_fee_per_gas,
                ..Header::default()
            })
        };
        // Block 10 is the first of London. The gas used before it does not matter.
        assert_eq!(after(&rules, 8, None), 0);
        assert_eq!(after(&rules, 9, None), 1_000_000_000);
        assert_eq!(after(&rules, 10, Some(1_000_000_000)), 1_125_000_000);

        let floor = |min| rules.clone().with_min_base_fee(min);
        assert_eq!(after(&floor(5), 8, None), 0);
        assert_eq!(after(&floor(5), 9, None), 1_000_000_000);
        assert_eq!(after(&floor(2_000_000_000), 9, None), 2_000_000_000);

        // A chain that starts after London has no first block of it, whatever its headers say.
        let osaka = StandardEvmRules::new(1, ForkSchedule::osaka());
        assert_eq!(after(&osaka, 0, None), 1);
        assert_eq!(after(&osaka, 0, Some(800)), 900);
    }

    /// A pending block has the prices that come after the head. On mainnet, those of the block after
    /// this head.
    #[test]
    fn a_pending_block_has_the_next_prices() {
        let head = Header {
            number: 20,
            timestamp: 1_798_222_139,
            excess_blob_gas: Some(176_660_415),
            blob_gas_used: Some(786_432),
            base_fee_per_gas: Some(68_856_691),
            gas_limit: 30_000_000,
            gas_used: 15_000_000,
            ..Header::default()
        };
        let env = StandardEvmRules::new(1, ForkSchedule::osaka()).pending_block_env(&head);
        assert_eq!(env.number, U256::from(21));
        assert_eq!(env.basefee, U256::from(68_856_691));
        assert_eq!(env.blob_basefee, U256::from(3_765_623));

        // Without a price for blobs, it is the lowest one, as in every other block.
        let berlin = StandardEvmRules::new(1, ForkSchedule::fixed(SpecId::BERLIN));
        assert_eq!(berlin.pending_block_env(&head).blob_basefee, U256::ONE);
    }

    #[test]
    fn parse_spec_id_accepts_case_insensitive_names() {
        assert_eq!(parse_spec_id("osaka"), Some(SpecId::OSAKA));
        assert_eq!(parse_spec_id("PRAGUE"), Some(SpecId::PRAGUE));
        assert_eq!(parse_spec_id("Constantinople"), Some(SpecId::PETERSBURG));
        assert_eq!(parse_spec_id("unknown-fork"), None);
    }
}
