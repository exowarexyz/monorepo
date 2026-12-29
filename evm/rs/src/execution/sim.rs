//! EVM simulation primitives: `CallTx`, state/block overrides, warm thread-local `Runner`,
//! `eth_estimateGas` binary search, and `eth_createAccessList` fixed-point iteration.

use crate::{
    execution::{
        call::CallState,
        simpool::{Blocking, Cancel, Seat},
        ExecutionError, ExecutionRules,
    },
    reader::ReadError,
    types::BlockRecord,
};
use alloy_consensus::{
    transaction::Recovered, TxEip1559, TxEip2930, TxEip4844, TxEip4844Variant, TxEip7702,
    TxEnvelope as SignedEnvelope, TxLegacy, TxReceipt as _,
};
use alloy_eips::{eip2718::Decodable2718 as _, eip2930::AccessList};
use alloy_primitives::{keccak256, Address, Bytes, TxKind, B256, KECCAK256_EMPTY, U256};
use alloy_rpc_types_eth::{state::StateOverride, BlockOverrides, TransactionRequest};
use evm2::{
    bytecode::Bytecode,
    env::BlockEnv,
    ethereum::{LazyTxEip7702, TxEnvelope},
    evm::{r#async::AsyncDatabase, AccountInfo, CacheDB, Db, DynDatabase, EmptyDB},
    interpreter::InstrStop,
    registry::HandlerError,
    Evm, Inspector, SpecId, TxResult, TxResultWithState, Version,
};
use evm2_inspectors::access_list::AccessListInspector;
use std::{
    any::{Any, TypeId},
    cell::RefCell,
    collections::HashMap,
    sync::Arc,
};

/// Geth's `params.CallStipend`, added to the optimistic first gas-estimate probe.
const CALL_STIPEND: u64 = 2_300;

/// Most runs to find an access list. What the list of one run costs and saves can change what the next
/// one reads.
const ACCESS_LIST_RUNS: usize = 16;

thread_local! {
    /// Per-thread reusable `Evm` cache keyed by `(R, R::Types)`, keeping interpreter pools,
    /// precompile tables, and registries warm across requests without leaking custom rules
    /// across distinct `ExecutionRules` implementations sharing `BaseEvmTypes`.
    static SIM_EVMS: RefCell<HashMap<(TypeId, TypeId), Box<dyn Any>>> = RefCell::new(HashMap::new());
}

/// Per-transaction gas limit cap for `spec` (`Version::tx_gas_caps`).
pub const fn tx_gas_limit_cap(spec: SpecId) -> u64 {
    Version::new(spec).tx_gas_caps().0
}

/// Whether a simulation runs in call mode or full block-replay mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimMode {
    /// `eth_call` / `eth_estimateGas` / `eth_createAccessList` / `debug_traceCall`.
    Call,
    /// Mined block replay (`debug_traceTransaction`, `debug_traceBlock*`, `trace_*`).
    Block,
}

fn set<T>(slot: &mut T, value: Option<T>) {
    if let Some(value) = value {
        *slot = value;
    }
}

/// Applies `eth_call` block overrides to `env` and `db`.
pub fn apply_block_overrides<T, D>(
    env: &mut BlockEnv<T>,
    db: &mut CacheDB<D>,
    overrides: &BlockOverrides,
) where
    T: evm2::EvmTypesHost,
    D: DynDatabase,
{
    set(&mut env.number, overrides.number);
    set(&mut env.difficulty, overrides.difficulty);
    set(&mut env.timestamp, overrides.time.map(U256::from));
    set(&mut env.gas_limit, overrides.gas_limit.map(U256::from));
    set(&mut env.beneficiary, overrides.coinbase);
    set(
        &mut env.prevrandao,
        overrides.random.map(|random| U256::from_be_bytes(random.0)),
    );
    set(&mut env.basefee, overrides.base_fee);
    set(&mut env.blob_basefee, overrides.blob_base_fee);
    for (number, hash) in overrides.block_hash.iter().flatten() {
        db.insert_block_hash(&U256::from(*number), hash);
    }
}

/// Applies `eth_call` state overrides into the overlay [`CacheDB`].
pub fn apply_state_overrides<D: DynDatabase>(
    db: &mut CacheDB<D>,
    overrides: &StateOverride,
) -> Result<(), ExecutionError> {
    for (address, account) in overrides {
        if account.move_precompile_to.is_some() {
            return Err(ExecutionError::InvalidParams(
                "movePrecompileToAddress is not supported".into(),
            ));
        }
        if account.state.is_some() && account.state_diff.is_some() {
            return Err(ExecutionError::InvalidParams(format!(
                "account {address} has both 'state' and 'stateDiff'"
            )));
        }
        let mut info = db
            .get_account(address)
            .map_err(|err| ExecutionError::Internal(err.to_string()))?
            .unwrap_or_default();
        set(&mut info.balance, account.balance);
        set(&mut info.nonce, account.nonce);
        if let Some(code) = &account.code {
            info.code_hash = if code.is_empty() {
                KECCAK256_EMPTY
            } else {
                keccak256(code)
            };
            info.code = Some(Bytecode::from_stored(code.clone()));
        } else if !info.is_empty_code_hash() {
            let code = db
                .get_code_by_hash(&info.code_hash)
                .map_err(|err| ExecutionError::Internal(err.to_string()))?;
            info.code = Some(code);
        }
        db.insert_account_info(address, info);
        if let Some(state) = &account.state {
            let storage = db.cache.storage.entry(*address).or_default();
            storage.wipe();
            for (slot, value) in state {
                storage
                    .slots
                    .insert(U256::from_be_bytes(slot.0), U256::from_be_bytes(value.0));
            }
        }
        for (slot, value) in account.state_diff.iter().flatten() {
            db.insert_account_storage(
                address,
                &U256::from_be_bytes(slot.0),
                &U256::from_be_bytes(value.0),
            );
        }
    }
    Ok(())
}

/// Prepared `eth_call` / `eth_estimateGas` / `eth_createAccessList` transaction template.
#[derive(Clone, Debug)]
pub struct CallTx {
    request: TransactionRequest,
    chain_id: u64,
    nonce: u64,
    gas_cap: u64,
    spec: SpecId,
}

impl CallTx {
    /// Builds a [`CallTx`], populating `nonce` from `db` if omitted (needed for `CREATE` address).
    pub fn new<D: DynDatabase>(
        request: TransactionRequest,
        chain_id: u64,
        gas_cap: u64,
        db: &mut D,
    ) -> Result<Self, ExecutionError> {
        if request.gas_price.is_some()
            && (request.max_fee_per_gas.is_some() || request.max_priority_fee_per_gas.is_some())
        {
            return Err(ExecutionError::InvalidParams(
                "cannot specify both gasPrice and maxFeePerGas/maxPriorityFeePerGas".into(),
            ));
        }
        // Without maxFeePerGas, it is zero.
        if request.max_priority_fee_per_gas > Some(request.max_fee_per_gas.unwrap_or_default()) {
            return Err(ExecutionError::InvalidParams(
                "maxPriorityFeePerGas cannot exceed maxFeePerGas".into(),
            ));
        }
        let nonce = match request.nonce {
            Some(nonce) => nonce,
            None => db
                .get_account(&request.from.unwrap_or_default())
                .map_err(|err| ExecutionError::Internal(err.to_string()))?
                .map_or(0, |info: AccountInfo| info.nonce),
        };
        Ok(Self {
            request,
            chain_id,
            nonce,
            gas_cap,
            spec: SpecId::OSAKA,
        })
    }

    /// Pins the target [`SpecId`] used when choosing the default transaction envelope type
    /// (for example, legacy on pre-London forks vs. EIP-1559 on London+).
    #[must_use]
    pub const fn with_spec(mut self, spec: SpecId) -> Self {
        self.spec = spec;
        self
    }

    /// Sender address (`Address::ZERO` if omitted).
    pub fn from(&self) -> Address {
        self.request.from.unwrap_or_default()
    }

    /// Requested gas limit clamped to the node's gas cap.
    pub fn gas(&self) -> u64 {
        self.request
            .gas
            .map_or(self.gas_cap, |gas| gas.min(self.gas_cap))
    }

    /// Whether the call pays nothing for gas, whatever the base fee is.
    fn is_free(&self) -> bool {
        let request = &self.request;
        let cap = request.gas_price.or(request.max_fee_per_gas);
        cap.unwrap_or_default() == 0
    }

    /// Whether the call has blobs and pays nothing for them.
    fn has_free_blobs(&self) -> bool {
        let request = &self.request;
        let blobs = request.blob_versioned_hashes.as_ref();
        blobs.is_some_and(|blobs| !blobs.is_empty())
            && request.max_fee_per_blob_gas.unwrap_or_default() == 0
    }

    fn transfer_target(&self) -> Option<Address> {
        let request = &self.request;
        let empty = request.input.input().is_none_or(|input| input.is_empty());
        let no_auth = request
            .authorization_list
            .as_ref()
            .is_none_or(Vec::is_empty);
        match request.to {
            Some(TxKind::Call(to)) if empty && no_auth => Some(to),
            _ => None,
        }
    }

    /// Whether an access list was supplied or populated.
    pub const fn has_access_list(&self) -> bool {
        self.request.access_list.is_some()
    }

    /// Replaces the transaction's access list.
    pub fn set_access_list(&mut self, access_list: AccessList) {
        self.request.access_list = Some(access_list);
    }

    /// Current access list (empty if unset).
    pub fn access_list(&self) -> AccessList {
        self.request.access_list.clone().unwrap_or_default()
    }

    /// Materializes a [`Recovered<TxEnvelope>`] with gas limit `gas` for the configured [`SpecId`].
    pub fn build(&self, gas: u64) -> Result<Recovered<TxEnvelope>, ExecutionError> {
        self.build_for_spec(gas, self.spec)
    }

    /// Materializes a [`Recovered<TxEnvelope>`] with gas limit `gas` for `spec`.
    pub fn build_for_spec(
        &self,
        gas: u64,
        spec: SpecId,
    ) -> Result<Recovered<TxEnvelope>, ExecutionError> {
        let request = &self.request;
        if let Some(ty) = request.transaction_type {
            if alloy_consensus::TxType::try_from(ty).is_err() {
                return Err(ExecutionError::InvalidParams(format!(
                    "unsupported custom transaction type 0x{ty:02x} for eth_call simulation"
                )));
            }
        }
        let to = request.to.unwrap_or(TxKind::Create);
        let value = request.value.unwrap_or_default();
        let input = request.input.input().cloned().unwrap_or_default();
        let access_list = request.access_list.clone().unwrap_or_default();
        let max_fee = request.max_fee_per_gas.unwrap_or_default();
        let max_priority = request
            .max_priority_fee_per_gas
            .unwrap_or_default()
            .min(max_fee);
        let (chain_id, nonce) = (self.chain_id, self.nonce);
        let has_auth = request
            .authorization_list
            .as_ref()
            .is_some_and(|list| !list.is_empty());
        let blob_hashes = request
            .blob_versioned_hashes
            .as_ref()
            .filter(|list| !list.is_empty());
        let has_blob_fields = blob_hashes.is_some() || request.max_fee_per_blob_gas.is_some();
        if has_auth && has_blob_fields {
            return Err(ExecutionError::InvalidParams(
                "cannot combine EIP-7702 authorizationList with EIP-4844 blob fields".into(),
            ));
        }
        let envelope = if let Some(authorization_list) = request
            .authorization_list
            .as_ref()
            .filter(|list| !list.is_empty())
        {
            if request.gas_price.is_some() {
                return Err(ExecutionError::InvalidParams(
                    "cannot specify gasPrice on an EIP-7702 transaction".into(),
                ));
            }
            let TxKind::Call(to) = to else {
                return Err(ExecutionError::InvalidParams(
                    "an EIP-7702 transaction cannot create a contract".into(),
                ));
            };
            TxEnvelope::Eip7702(LazyTxEip7702::from_signed_authorizations(TxEip7702 {
                chain_id,
                nonce,
                gas_limit: gas,
                max_fee_per_gas: max_fee,
                max_priority_fee_per_gas: max_priority,
                to,
                value,
                access_list,
                authorization_list: authorization_list.clone(),
                input,
            }))
        } else if has_blob_fields {
            let Some(blob_versioned_hashes) = blob_hashes else {
                return Err(ExecutionError::InvalidParams(
                    "maxFeePerBlobGas requires at least one blobVersionedHash".into(),
                ));
            };
            if request.gas_price.is_some() {
                return Err(ExecutionError::InvalidParams(
                    "cannot specify gasPrice on an EIP-4844 transaction".into(),
                ));
            }
            let TxKind::Call(to) = to else {
                return Err(ExecutionError::InvalidParams(
                    "an EIP-4844 transaction cannot create a contract".into(),
                ));
            };
            TxEnvelope::Eip4844(TxEip4844Variant::TxEip4844(TxEip4844 {
                chain_id,
                nonce,
                gas_limit: gas,
                max_fee_per_gas: max_fee,
                max_priority_fee_per_gas: max_priority,
                to,
                value,
                access_list,
                blob_versioned_hashes: blob_versioned_hashes.clone(),
                max_fee_per_blob_gas: request.max_fee_per_blob_gas.unwrap_or_default(),
                input,
            }))
        } else if (request.gas_price.is_some() && request.max_fee_per_gas.is_none())
            || (!spec.enables(SpecId::LONDON)
                && request.max_fee_per_gas.is_none()
                && request.max_priority_fee_per_gas.is_none())
        {
            let gas_price = request.gas_price.unwrap_or_default();
            if request.access_list.is_some() && spec.enables(SpecId::BERLIN) {
                TxEnvelope::Eip2930(TxEip2930 {
                    chain_id,
                    nonce,
                    gas_price,
                    gas_limit: gas,
                    to,
                    value,
                    access_list,
                    input,
                })
            } else {
                TxEnvelope::Legacy(TxLegacy {
                    chain_id: Some(chain_id),
                    nonce,
                    gas_price,
                    gas_limit: gas,
                    to,
                    value,
                    input,
                })
            }
        } else {
            TxEnvelope::Eip1559(TxEip1559 {
                chain_id,
                nonce,
                gas_limit: gas,
                max_fee_per_gas: max_fee,
                max_priority_fee_per_gas: max_priority,
                to,
                value,
                access_list,
                input,
            })
        };
        Ok(Recovered::new_unchecked(envelope, self.from()))
    }
}

/// Outcome of a single simulated EVM call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Call succeeded.
    Success {
        /// Return bytes.
        output: Bytes,
        /// Final gas used after refunds.
        gas_used: u64,
        /// Total gas spent before refunds.
        gas_spent: u64,
    },
    /// Call reverted (`REVERT`).
    Revert {
        /// Revert payload.
        output: Bytes,
        /// Gas used before reverting.
        gas_used: u64,
    },
    /// Call halted abnormally (OOG, invalid opcode, etc.).
    Halt {
        /// Geth-compatible halt message.
        reason: String,
        /// Gas consumed.
        gas_used: u64,
    },
}

impl Outcome {
    /// Converts an `evm2` [`TxResult`] into [`Outcome`].
    pub fn from_result<T: evm2::EvmTypesHost>(result: &TxResult<T>) -> Self {
        let gas_used = result.tx_gas_used();
        if result.is_success() {
            Self::Success {
                output: result.output.clone(),
                gas_used,
                gas_spent: result.total_gas_spent,
            }
        } else if result.is_revert() {
            Self::Revert {
                output: result.output.clone(),
                gas_used,
            }
        } else {
            Self::Halt {
                reason: halt_reason(result.stop),
                gas_used,
            }
        }
    }

    /// Gas used by the call.
    pub const fn gas_used(&self) -> u64 {
        match self {
            Self::Success { gas_used, .. }
            | Self::Revert { gas_used, .. }
            | Self::Halt { gas_used, .. } => *gas_used,
        }
    }
}

const HALTS: &[(InstrStop, &str)] = &[
    (InstrStop::OpcodeNotFound, "invalid opcode"),
    (InstrStop::InvalidFEOpcode, "invalid opcode"),
    (InstrStop::InvalidJump, "invalid jump destination"),
    (InstrStop::StackUnderflow, "stack underflow"),
    (InstrStop::StackOverflow, "stack limit reached 1024"),
    (InstrStop::CallTooDeep, "max call depth exceeded"),
    (InstrStop::OutOfFunds, "insufficient balance for transfer"),
    (InstrStop::StateChangeDuringStaticCall, "write protection"),
    (InstrStop::CallNotAllowedInsideStatic, "write protection"),
    (InstrStop::CreateCollision, "contract address collision"),
    (InstrStop::CreateContractSizeLimit, "max code size exceeded"),
    (
        InstrStop::CreateInitCodeSizeLimit,
        "max initcode size exceeded",
    ),
    (
        InstrStop::CreateContractStartingWithEF,
        "invalid code: must not begin with 0xef",
    ),
    (InstrStop::PrecompileError, "precompile failed"),
];

/// Geth-compatible description for an `evm2` halt stop reason.
pub fn halt_reason(stop: InstrStop) -> String {
    if stop.is_out_of_gas() {
        return "out of gas".into();
    }
    let known = HALTS.iter().find(|(halt, _)| *halt == stop);
    known.map_or_else(
        || format!("execution halted: {stop:?}"),
        |(_, reason)| (*reason).to_owned(),
    )
}

pub(crate) fn map_handler_error(err: HandlerError) -> ExecutionError {
    match err {
        HandlerError::Database(detail) => match detail.downcast_ref() {
            // The EVM gives back the error of the read. This one is the fault of the request.
            Some(&ReadError::BeforeFirst { block, first }) => {
                ReadError::BeforeFirst { block, first }.into()
            }
            _ => ExecutionError::Internal(detail.to_string()),
        },
        HandlerError::Fatal(detail) => ExecutionError::Internal(detail.to_string()),
        other => ExecutionError::Execution(other.to_string()),
    }
}

/// Everything needed to initialize a [`Runner`] on a simulation thread.
pub struct SimContext<D, R: ExecutionRules> {
    /// Backing async state database.
    pub state: D,
    /// Chain execution rules.
    pub rules: Arc<R>,
    /// Active EVM spec.
    pub spec: SpecId,
    /// Block environment.
    pub env: BlockEnv<R::Types>,
    /// Call or block-replay mode.
    pub mode: SimMode,
    /// Optional `(block_number, block_hash)` seeded into the overlay cache before overrides.
    pub cached_block_hash: Option<(u64, B256)>,
}

/// Executes transactions over a leased thread-local `evm2` [`Evm`].
///
/// On drop, swaps the database back to [`EmptyDB`] and returns the warmed `Evm` to the worker
/// thread's cache, unless a panic unwinds.
pub struct Runner<R: ExecutionRules> {
    evm: Option<Evm<'static, R::Types>>,
    rules: Arc<R>,
    spec: SpecId,
    /// Active block environment.
    pub env: BlockEnv<R::Types>,
    mode: SimMode,
    cancel: Cancel,
    finished: bool,
    /// Where to ask whether a value was a placeholder, until a transaction ran without one.
    guesses: Option<CallState>,
}

impl<R: ExecutionRules> Runner<R> {
    /// Initializes a runner over `context` for the thread that has `seat`.
    pub fn new<D: AsyncDatabase + 'static>(context: SimContext<D, R>, seat: Seat) -> Self {
        let SimContext {
            state,
            rules,
            spec,
            env,
            mode,
            cached_block_hash,
        } = context;
        let cancel = seat.cancel().clone();
        let db = Db::new(Blocking::new(state, seat));
        let call_mode = mode == SimMode::Call;
        let cache_key = (TypeId::of::<R>(), TypeId::of::<R::Types>());
        let cached = SIM_EVMS.with(|map| {
            map.borrow_mut()
                .remove(&cache_key)
                .and_then(|boxed| boxed.downcast::<Evm<'static, R::Types>>().ok())
                .map(|boxed| *boxed)
        });
        let mut evm = match cached {
            Some(mut evm) => {
                rules.configure_evm(&mut evm, spec, env, call_mode);
                evm.set_database(db);
                evm
            }
            None => rules.build_evm(spec, env, db, call_mode),
        };
        if let Some((number, hash)) = cached_block_hash {
            evm.overlay_db_mut()
                .insert_block_hash(&U256::from(number), &hash);
        }
        Self {
            evm: Some(evm),
            rules,
            spec,
            env,
            mode,
            cancel,
            finished: false,
            guesses: None,
        }
    }

    /// Tells that `state`, which this runs on, gives placeholders. Then a transaction that got one,
    /// or that runs after one was given, fails instead of returning a result. After the first
    /// transaction that got none, `state` gives no more.
    pub(crate) fn with_guesses(mut self, state: CallState) -> Self {
        self.guesses = Some(state);
        self
    }

    /// Fails if a value was a placeholder.
    fn check_guesses(&self) -> Result<(), ExecutionError> {
        if self.guesses.as_ref().is_some_and(CallState::guessed) {
            let missing = "a value has to be read first".into();
            return Err(ExecutionError::Internal(missing));
        }
        Ok(())
    }

    /// EIP-155 chain ID.
    pub fn chain_id(&self) -> u64 {
        self.rules.chain_id()
    }

    /// Active chain [`ExecutionRules`].
    pub fn rules(&self) -> &R {
        &self.rules
    }

    /// Active EVM spec.
    pub const fn spec(&self) -> SpecId {
        self.spec
    }

    /// Cooperative cancellation token.
    pub const fn cancel(&self) -> &Cancel {
        &self.cancel
    }

    /// Whether a transaction returned or reverted, and none has failed since. One that halted, for
    /// example without gas, does not count.
    pub(crate) const fn finished(&self) -> bool {
        self.finished
    }

    /// Runs `execute`, which executes one transaction and tells whether it returned or reverted.
    fn execute<T>(
        &mut self,
        execute: impl FnOnce(&mut Evm<'static, R::Types>) -> Result<(T, bool), HandlerError>,
    ) -> Result<T, ExecutionError> {
        if self.cancel.is_cancelled() {
            self.finished = false;
            return Err(ExecutionError::TimedOut);
        }
        let executed = execute(self.evm_mut()?);
        self.check_guesses()?;
        if let Some(state) = self.guesses.take() {
            state.wait();
        }
        self.finished = match &executed {
            Ok((_, completed)) => self.finished || *completed,
            Err(_) => false,
        };
        executed
            .map(|(result, _)| result)
            .map_err(map_handler_error)
    }

    fn evm_mut(&mut self) -> Result<&mut Evm<'static, R::Types>, ExecutionError> {
        self.evm
            .as_mut()
            .ok_or_else(|| ExecutionError::Internal("simulation EVM already released".into()))
    }

    /// Mutable access to the overlay [`CacheDB`].
    pub fn db_mut(
        &mut self,
    ) -> Result<&mut CacheDB<Box<dyn DynDatabase + 'static>>, ExecutionError> {
        Ok(self.evm_mut()?.overlay_db_mut())
    }

    /// Applies `eth_call` block overrides and reconfigures the EVM.
    pub fn apply_block_overrides(
        &mut self,
        overrides: &BlockOverrides,
    ) -> Result<(), ExecutionError> {
        let mut env = self.env;
        apply_block_overrides::<R::Types, _>(&mut env, self.db_mut()?, overrides);
        self.set_env(env)
    }

    /// Sets the base fee to zero if `call` pays nothing for gas, and the one for blobs if it has blobs
    /// and pays nothing for them, like Geth. So a contract does not see a base fee that nobody pays.
    ///
    /// Overrides of the block come first, because this holds for a base fee of theirs too.
    pub(crate) fn waive_fees(&mut self, call: &CallTx) -> Result<(), ExecutionError> {
        let mut env = self.env;
        if call.is_free() {
            env.basefee = U256::ZERO;
        }
        if call.has_free_blobs() {
            env.blob_basefee = U256::ZERO;
        }
        self.set_env(env)
    }

    fn set_env(&mut self, env: BlockEnv<R::Types>) -> Result<(), ExecutionError> {
        let evm = self
            .evm
            .as_mut()
            .ok_or_else(|| ExecutionError::Internal("simulation EVM already released".into()))?;
        self.rules
            .configure_evm(evm, self.spec, env, self.mode == SimMode::Call);
        self.env = env;
        Ok(())
    }

    /// Applies `eth_call` state overrides to the overlay cache.
    pub fn apply_state_overrides(
        &mut self,
        overrides: &StateOverride,
    ) -> Result<(), ExecutionError> {
        apply_state_overrides(self.db_mut()?, overrides)
    }

    /// Executes a chain-typed `tx` (standard Ethereum or custom EIP-2718) and returns its result
    /// and pending state without committing to the overlay database.
    pub fn run_typed(
        &mut self,
        tx: &Recovered<<R::Types as evm2::EvmTypesHost>::Tx>,
        inspector: Option<&mut dyn Inspector<R::Types>>,
    ) -> Result<TxResultWithState<R::Types>, ExecutionError> {
        if inspector.is_some() && self.guesses.is_some() {
            let _ = self.call_typed(tx);
            self.check_guesses()?;
        }
        self.execute(|evm| {
            let executed = match inspector {
                Some(inspector) => evm.transact_with_inspector(tx, inspector),
                None => evm.transact(tx),
            }?
            .detach();
            let completed = completed::<R::Types>(&executed.result);
            Ok((executed, completed))
        })
    }

    /// Executes `tx` (optionally with an inspector) and returns its result + pending state without
    /// committing to the overlay database.
    ///
    /// The inspector sees at most one execution of `tx`, and no placeholder. A call may execute `tx`
    /// without it first, to find out what it has to read.
    pub fn run(
        &mut self,
        tx: &Recovered<TxEnvelope>,
        inspector: Option<&mut dyn Inspector<R::Types>>,
    ) -> Result<TxResultWithState<R::Types>, ExecutionError> {
        let converted = Recovered::new_unchecked(tx.inner().clone().into(), tx.signer());
        self.run_typed(&converted, inspector)
    }

    /// Calls a chain-typed `tx` without committing state changes.
    pub fn call_typed(
        &mut self,
        tx: &Recovered<<R::Types as evm2::EvmTypesHost>::Tx>,
    ) -> Result<Outcome, ExecutionError> {
        let result = self.execute(|evm| {
            let result = evm.call_tx(tx)?;
            let completed = completed::<R::Types>(&result);
            Ok((result, completed))
        })?;
        Ok(Outcome::from_result::<R::Types>(&result))
    }

    /// Calls `tx` without committing state changes (reads remain cached in the overlay).
    pub fn call(&mut self, tx: &Recovered<TxEnvelope>) -> Result<Outcome, ExecutionError> {
        let converted = Recovered::new_unchecked(tx.inner().clone().into(), tx.signer());
        self.call_typed(&converted)
    }

    /// Commits a transaction's pending state into the overlay cache for subsequent transactions.
    pub fn commit(&mut self, result: &TxResultWithState<R::Types>) -> Result<(), ExecutionError> {
        self.db_mut()?.commit_pending(&result.pending_state);
        Ok(())
    }

    /// Executes `tx` and commits its state changes into the overlay cache.
    pub fn apply(&mut self, tx: &Recovered<TxEnvelope>) -> Result<(), ExecutionError> {
        let result = self.run(tx, None)?;
        self.commit(&result)
    }

    /// Executes a chain-typed `tx`, verifies its status and gas used against
    /// `block.receipts[index]`, and commits its state changes into the overlay cache.
    pub fn apply_verified_typed(
        &mut self,
        block: &BlockRecord,
        index: usize,
        tx: &Recovered<<R::Types as evm2::EvmTypesHost>::Tx>,
    ) -> Result<(), ExecutionError> {
        let result = self.run_typed(tx, None)?;
        verify_replay_receipt(
            block,
            index,
            result.result.is_success(),
            result.result.tx_gas_used(),
        )?;
        self.commit(&result)
    }

    /// Executes `tx`, verifies its status and gas used against `block.receipts[index]`, and
    /// commits its state changes into the overlay cache.
    pub fn apply_verified(
        &mut self,
        block: &BlockRecord,
        index: usize,
        tx: &Recovered<TxEnvelope>,
    ) -> Result<(), ExecutionError> {
        let converted = Recovered::new_unchecked(tx.inner().clone().into(), tx.signer());
        self.apply_verified_typed(block, index, &converted)
    }

    /// Applies all pre-block system calls defined by [`ExecutionRules::system_calls`].
    pub fn system_calls(&mut self, header: &alloy_consensus::Header) -> Result<(), ExecutionError> {
        let parent_num = U256::from(header.number).saturating_sub(U256::from(1));
        self.db_mut()?
            .insert_block_hash(&parent_num, &header.parent_hash);
        let calls = self.rules.system_calls(header, self.spec);
        for call in calls {
            if self.cancel.is_cancelled() {
                return Err(ExecutionError::TimedOut);
            }
            let result = self
                .evm_mut()?
                .system_call(call)
                .map_err(map_handler_error)?
                .detach();
            self.commit(&result)?;
        }
        Ok(())
    }
}

/// Whether a transaction returned or reverted, and did not halt.
const fn completed<T: evm2::EvmTypesHost>(result: &TxResult<T>) -> bool {
    result.is_success() || result.is_revert()
}

impl<R: ExecutionRules> Drop for Runner<R> {
    fn drop(&mut self) {
        // A panic may have left the EVM within a frame that is gone.
        if std::thread::panicking() {
            return;
        }
        if let Some(mut evm) = self.evm.take() {
            evm.set_database(EmptyDB::default());
            let cache_key = (TypeId::of::<R>(), TypeId::of::<R::Types>());
            let _ = SIM_EVMS.try_with(|map| {
                map.borrow_mut().insert(cache_key, Box::new(evm));
            });
        }
    }
}

fn enough<R: ExecutionRules>(
    runner: &mut Runner<R>,
    call: &CallTx,
    gas: u64,
) -> Result<bool, ExecutionError> {
    match runner.call(&call.build_for_spec(gas, runner.spec())?) {
        Ok(outcome) => Ok(matches!(outcome, Outcome::Success { .. })),
        Err(err) => {
            if runner.cancel().is_cancelled() {
                return Err(ExecutionError::TimedOut);
            }
            if matches!(err, ExecutionError::Execution(_)) {
                Ok(false)
            } else {
                Err(err)
            }
        }
    }
}

/// Verifies that a replayed transaction's status and gas used match the stored receipt at `index`.
pub fn verify_replay_receipt(
    block: &BlockRecord,
    index: usize,
    success: bool,
    gas_used: u64,
) -> Result<(), ExecutionError> {
    let receipt = block.receipts.get(index).ok_or_else(|| {
        ExecutionError::Internal(format!(
            "missing stored receipt for tx {index} in block {}",
            block.number()
        ))
    })?;
    let prev_cumulative = index
        .checked_sub(1)
        .and_then(|prev| block.receipts.get(prev))
        .map_or(0, alloy_consensus::TxReceipt::cumulative_gas_used);
    let expected_gas = receipt
        .cumulative_gas_used()
        .saturating_sub(prev_cumulative);
    let status_diverged = if let alloy_consensus::Eip658Value::Eip658(expected_status) =
        receipt.status_or_post_state()
    {
        success != expected_status
    } else {
        false
    };
    if status_diverged || gas_used != expected_gas {
        return Err(ExecutionError::Execution(format!(
            "replay diverged at tx {index} in block {}: expected status={:?} gas={expected_gas}, got status={success} gas={gas_used}",
            block.number(),
            receipt.status_or_post_state()
        )));
    }
    Ok(())
}

/// Geth-compatible `eth_estimateGas` binary search with an exact-usage probe first.
///
/// The estimate is at most the gas that the call names, or the gas limit of the block if it names none
/// or less than any transaction costs. The gas cap bounds both.
pub fn estimate_gas<R: ExecutionRules>(
    runner: &mut Runner<R>,
    call: &CallTx,
) -> Result<u64, ExecutionError> {
    let base_gas = runner.rules().tx_base_stipend(runner.spec());
    let block_limit = u64::try_from(runner.env.gas_limit).unwrap_or(u64::MAX);
    let named = call.request.gas.filter(|gas| *gas >= base_gas);
    let of_block = (block_limit > 0).then_some(block_limit);
    let mut hi = named.or(of_block).unwrap_or(u64::MAX).min(call.gas_cap);
    if hi >= base_gas {
        if let Some(to) = call.transfer_target() {
            let account = DynDatabase::get_account(runner.db_mut()?, &to)
                .map_err(|err| ExecutionError::Internal(err.to_string()))?;
            let codeless = account.is_none_or(|info| {
                info.code_hash == KECCAK256_EMPTY || info.code_hash == B256::ZERO
            });
            if codeless
                && matches!(
                    runner.call(&call.build_for_spec(base_gas, runner.spec())?),
                    Ok(Outcome::Success { .. })
                )
            {
                return Ok(base_gas);
            }
        }
    }
    let first = runner.call(&call.build_for_spec(hi, runner.spec())?)?;
    let (used, spent) = match first {
        Outcome::Success {
            gas_used,
            gas_spent,
            ..
        } => (gas_used, gas_spent),
        Outcome::Revert { output, .. } => return Err(ExecutionError::Reverted(output)),
        Outcome::Halt { reason, .. } if reason == "out of gas" => {
            return Err(ExecutionError::Execution(format!(
                "gas required exceeds allowance ({hi})"
            )));
        }
        Outcome::Halt { reason, .. } => return Err(ExecutionError::Execution(reason)),
    };
    let base = spent.max(used);
    let mut lo = used.saturating_sub(1).max(base_gas.saturating_sub(1));
    if base > lo && base < hi {
        if enough(runner, call, base)? {
            return Ok(base);
        }
        lo = base;
    }
    let optimistic = base
        .saturating_add(CALL_STIPEND)
        .saturating_mul(64)
        .checked_div(63)
        .unwrap_or(hi);
    if optimistic > lo && optimistic < hi {
        if enough(runner, call, optimistic)? {
            hi = optimistic;
        } else {
            lo = optimistic;
        }
    }
    while lo.saturating_add(1) < hi
        && hi.saturating_sub(lo).saturating_mul(1_000) >= hi.saturating_mul(15)
    {
        let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
        if enough(runner, call, mid)? {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    Ok(hi)
}

/// Computes an EIP-2930 access list and its resulting [`Outcome`] via Geth's fixed-point loop.
///
/// Fails if the list still changes after 16 runs, because no outcome is then that of a call with its
/// own list.
pub fn compute_access_list<R: ExecutionRules>(
    runner: &mut Runner<R>,
    call: &mut CallTx,
) -> Result<(AccessList, Outcome), ExecutionError> {
    let chain_id = runner.chain_id();
    let mut previous = None;
    for _ in 0..ACCESS_LIST_RUNS {
        let tx = call.build_for_spec(call.gas(), runner.spec())?;
        let mut inspector = AccessListInspector::new(call.access_list())
            .with_excluded_from_tx(tx.inner(), chain_id);
        let result = runner.run(&tx, Some(&mut inspector))?;
        let access_list = inspector.into_access_list();
        let settled = previous.as_ref() == Some(&access_list)
            || (access_list.is_empty() && !call.has_access_list());
        call.set_access_list(access_list.clone());
        if settled {
            let outcome = Outcome::from_result::<R::Types>(&result.result);
            return Ok((access_list, outcome));
        }
        previous = Some(access_list);
    }
    Err(ExecutionError::Execution(format!(
        "the access list still changes after {ACCESS_LIST_RUNS} runs"
    )))
}

/// Decodes a raw EIP-2718 mined transaction into `evm2`'s [`TxEnvelope`] using its stored
/// `sender`, skipping secp256k1 signature recovery.
pub fn decode_mined_tx(
    raw: &Bytes,
    sender: Address,
) -> Result<Recovered<TxEnvelope>, ExecutionError> {
    let signed = SignedEnvelope::decode_2718(&mut raw.as_ref())
        .map_err(|err| ExecutionError::InvalidTransaction(err.to_string()))?;
    let envelope = match signed {
        SignedEnvelope::Legacy(tx) => TxEnvelope::Legacy(tx.tx().clone()),
        SignedEnvelope::Eip2930(tx) => TxEnvelope::Eip2930(tx.tx().clone()),
        SignedEnvelope::Eip1559(tx) => TxEnvelope::Eip1559(tx.tx().clone()),
        SignedEnvelope::Eip7702(tx) => TxEnvelope::Eip7702(
            LazyTxEip7702::from_recovered_authorizations(tx.tx().clone()),
        ),
        SignedEnvelope::Eip4844(tx) => TxEnvelope::Eip4844(
            alloy_consensus::TxEip4844Variant::TxEip4844(tx.tx().tx().clone()),
        ),
    };
    Ok(Recovered::new_unchecked(envelope, sender))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::{simpool::DbError, ForkSchedule, StandardEvmRules};
    use alloy_consensus::{Eip658Value, Header, Receipt, ReceiptEnvelope, ReceiptWithBloom};
    use evm2::interpreter::Word;
    use std::{
        panic::{catch_unwind, AssertUnwindSafe},
        time::{Duration, Instant},
    };

    /// Accounts whose code reads slot 0, which cannot be read without a panic.
    struct Broken;

    impl AsyncDatabase for Broken {
        type Error = DbError;

        async fn get_account(&mut self, _: Address) -> Result<Option<AccountInfo>, DbError> {
            let code = Bytes::from_static(&[0x5f, 0x54]);
            Ok(Some(AccountInfo {
                code_hash: keccak256(&code),
                code: Some(Bytecode::from_stored(code)),
                ..AccountInfo::default()
            }))
        }

        async fn get_code_by_hash(&mut self, _: B256) -> Result<Bytecode, DbError> {
            Ok(Bytecode::default())
        }

        async fn get_storage(&mut self, _: Address, _: Word) -> Result<Word, DbError> {
            panic!("this slot cannot be read");
        }

        async fn get_block_hash(&mut self, _: Word) -> Result<B256, DbError> {
            Ok(B256::ZERO)
        }
    }

    /// A panic inside the EVM leaves it within a frame that is gone. The next runner of the thread
    /// gets another EVM, which rules can configure as they like.
    #[test]
    fn a_panic_does_not_leave_its_evm_behind() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let rules = Arc::new(StandardEvmRules::new(1, ForkSchedule::osaka()));
        let runner = || {
            let context = SimContext {
                state: Broken,
                rules: Arc::clone(&rules),
                spec: SpecId::OSAKA,
                env: rules.block_env(&Header::default()),
                mode: SimMode::Call,
                cached_block_hash: None,
            };
            let cancel = Cancel::new(Instant::now() + Duration::from_secs(60));
            Runner::new(context, Seat::new(runtime.handle().clone(), cancel))
        };
        let request = TransactionRequest {
            to: Some(TxKind::Call(Address::repeat_byte(0x11))),
            ..Default::default()
        };
        let panic = catch_unwind(AssertUnwindSafe(|| {
            let mut runner = runner();
            let tx = CallTx::new(request, 1, 100_000, runner.db_mut().unwrap()).unwrap();
            runner.call(&tx.build(tx.gas()).unwrap())
        }));
        let panic = panic.unwrap_err();
        let message = panic.downcast_ref::<&str>();
        assert_eq!(message, Some(&"this slot cannot be read"));
        // Only an EVM that is in no frame allows this.
        let mut runner = runner();
        runner.evm_mut().unwrap().set_initial_call_depth(0);
    }

    #[test]
    fn call_tx_chooses_legacy_pre_london_and_eip4844_with_blob_hashes() {
        let mut db = EmptyDB::default();
        let req = TransactionRequest {
            to: Some(TxKind::Call(Address::repeat_byte(0x11))),
            ..Default::default()
        };
        let call = CallTx::new(req, 1, 100_000, &mut db).unwrap();
        let berlin = call.build_for_spec(21_000, SpecId::BERLIN).unwrap();
        assert!(matches!(berlin.inner(), TxEnvelope::Legacy(_)));
        let london = call.build_for_spec(21_000, SpecId::LONDON).unwrap();
        assert!(matches!(london.inner(), TxEnvelope::Eip1559(_)));

        let blob_hash = B256::repeat_byte(0x01);
        let blob_req = TransactionRequest {
            to: Some(TxKind::Call(Address::repeat_byte(0x22))),
            blob_versioned_hashes: Some(vec![blob_hash]),
            max_fee_per_blob_gas: Some(10),
            ..Default::default()
        };
        let blob_call = CallTx::new(blob_req, 1, 100_000, &mut db).unwrap();
        let cancun = blob_call.build_for_spec(50_000, SpecId::CANCUN).unwrap();
        match cancun.inner() {
            TxEnvelope::Eip4844(TxEip4844Variant::TxEip4844(tx)) => {
                assert_eq!(tx.blob_versioned_hashes, vec![blob_hash]);
                assert_eq!(tx.max_fee_per_blob_gas, 10);
            }
            other => panic!("expected EIP-4844 tx, got {other:?}"),
        }

        let bad_blob = TransactionRequest {
            to: Some(TxKind::Call(Address::repeat_byte(0x22))),
            max_fee_per_blob_gas: Some(10),
            ..Default::default()
        };
        let bad_call = CallTx::new(bad_blob, 1, 100_000, &mut db).unwrap();
        assert!(bad_call.build_for_spec(50_000, SpecId::CANCUN).is_err());
    }

    #[test]
    fn verify_replay_accepts_pre_byzantium_state_root_receipt_on_failed_tx() {
        let receipt = ReceiptEnvelope::Legacy(ReceiptWithBloom::from(Receipt {
            status: Eip658Value::PostState(B256::repeat_byte(0xab)),
            cumulative_gas_used: 50_000,
            logs: Vec::new(),
        }));
        let block = BlockRecord::new(
            alloy_consensus::Header::default(),
            vec![Bytes::new()],
            vec![Address::ZERO],
            vec![receipt],
        );
        // Failed replay (success = false) with matching gas must succeed for pre-EIP-658 receipts.
        verify_replay_receipt(&block, 0, false, 50_000).unwrap();
        // Gas mismatch must still be caught.
        assert!(verify_replay_receipt(&block, 0, false, 49_999).is_err());
    }
}
