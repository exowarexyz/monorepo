//! Calls and replays on the state after a published block, and what they read first.
//!
//! The EVM asks for one value at a time, and each one that is not in memory costs a Store request.
//! So whatever is known to be needed is read together, before a call takes a thread:
//!
//! ```text
//! request 1    the block's header, if it is not in memory
//!              sender | target
//!              what the last call of this target and function read
//!              access list, until there are [`MAX_CALL_KEYS`] accounts and slots in all
//! request 2    the code of those that need it, if it is not cached
//! run          anything else, one request each
//! ```
//!
//! A replay first reads the senders, recipients, access lists, and code that its block names.
//!
//! This changes only when a value is read. The EVM still asks for every value it needs, in the same
//! order, and it alone decides which addresses and slots are warm. A value that it does not ask for
//! has no effect, and neither does one that cannot be decoded, or whose request fails. If the EVM
//! asks for a value of a request that failed, the run fails with that failure, as if it had made
//! the request itself. So the result, the gas, and the errors are those of a call that reads one
//! value at a time.
//!
//! What a call read is remembered for the next call of the same function, which may take another
//! path. A hostile call can leave a useless list behind. That costs the next call the rows of at most
//! [`MAX_HINTED_KEYS`] keys and their code, in these two requests, and then it leaves its own list.

use crate::{
    blocks::{BlockRef, Rows},
    execution::{
        sim::{CallTx, Runner, SimContext, SimMode},
        simpool::Seat,
        ExecutionError, ExecutionRules,
    },
    reader::{ReadError, Snapshot},
    state::{HistoricalDatabase, StateKey, Values},
    types::{BlockRecord, HeaderRecord},
};
use alloy_consensus::{Transaction as _, TxEnvelope};
use alloy_eips::{eip2718::Decodable2718 as _, eip2930::AccessList};
use alloy_primitives::{Address, Bytes, TxKind, B256, U256};
use alloy_rpc_types_eth::{state::StateOverride, BlockOverrides, TransactionRequest};
use evm2::{
    bytecode::Bytecode,
    evm::{r#async::AsyncDatabase, AccountInfo},
    interpreter::Word,
};
use foldhash::HashMap;
use lru::LruCache;
use parking_lot::Mutex;
use std::{
    collections::BTreeSet,
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

/// Most accounts and slots remembered for one function of a contract.
const MAX_HINTED_KEYS: usize = 64;
/// Most functions remembered. With full lists they take about 20 MiB.
const MAX_HINTS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(4_095);
/// Most accounts and slots read before a call. A longer access list costs its sender one request for
/// each further value that the call uses.
const MAX_CALL_KEYS: usize = 256;
/// Most contracts whose code is read before a call, about 1.5 MiB.
const MAX_CALL_CODES: usize = 64;
/// The same for a replay, whose block has paid gas for what it names.
const MAX_REPLAY_KEYS: usize = 16_384;
const MAX_REPLAY_CODES: usize = 1_024;

/// The contract a call goes to, and the first four bytes of its input.
type Function = (Address, [u8; 4]);

/// What a finished call read, besides its sender and its target.
#[derive(Debug, Default)]
struct Hint {
    /// In the order they were read.
    keys: Vec<StateKey>,
    /// Those of the accounts, or the target, whose code was read.
    code: Vec<Address>,
}

/// Where simulated calls and replays got their accounts, slots, and code from.
///
/// `single` values cost one request each. A high share of them means that calls often read what is
/// not known before they run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallReads {
    /// Calls and replays whose block was found, however they ended. One of
    /// [`MethodContext::simulate`](crate::MethodContext::simulate) counts as a replay.
    pub calls: u64,
    /// Store requests they made after their block was found, also for its header and block hashes.
    /// One that is made again after a failure counts once. Those that the handler of one request makes
    /// at once count each other's too.
    pub requests: u64,
    /// Values used that were in memory: read at the same head before, or cached code.
    pub held: u64,
    /// Values used that were read before the call ran.
    pub first: u64,
    /// Values used that were read one at a time.
    pub single: u64,
}

/// What the calls of one reader and its clones share.
#[derive(Debug)]
pub(crate) struct CallMemory {
    hints: Mutex<LruCache<Function, Arc<Hint>>>,
    calls: AtomicU64,
    requests: AtomicU64,
    held: AtomicU64,
    first: AtomicU64,
    single: AtomicU64,
}

impl Default for CallMemory {
    fn default() -> Self {
        Self {
            hints: Mutex::new(LruCache::new(MAX_HINTS)),
            calls: AtomicU64::new(0),
            requests: AtomicU64::new(0),
            held: AtomicU64::new(0),
            first: AtomicU64::new(0),
            single: AtomicU64::new(0),
        }
    }
}

impl CallMemory {
    pub(crate) fn reads(&self) -> CallReads {
        let read = |count: &AtomicU64| count.load(Ordering::Relaxed);
        CallReads {
            calls: read(&self.calls),
            requests: read(&self.requests),
            held: read(&self.held),
            first: read(&self.first),
            single: read(&self.single),
        }
    }

    fn add(&self, reads: &CallReads) {
        for (total, new) in [
            (&self.calls, reads.calls),
            (&self.requests, reads.requests),
            (&self.held, reads.held),
            (&self.first, reads.first),
            (&self.single, reads.single),
        ] {
            total.fetch_add(new, Ordering::Relaxed);
        }
    }

    fn hint(&self, function: &Function) -> Option<Arc<Hint>> {
        self.hints.lock().get(function).cloned()
    }

    fn learn(&self, function: Function, hint: Hint) {
        self.hints.lock().put(function, Arc::new(hint));
    }
}

/// What to read before a run.
#[derive(Debug, Default)]
struct Known {
    keys: BTreeSet<StateKey>,
    /// Accounts whose code is read too, the most likely ones first.
    code: Vec<Address>,
}

impl Known {
    fn account(&mut self, address: Address) {
        self.keys.insert(StateKey::Account(address));
    }

    fn contract(&mut self, address: Address) {
        self.account(address);
        self.code.push(address);
    }

    /// The keys that are not in memory yet.
    fn missing(&self, state: &HistoricalDatabase) -> Vec<StateKey> {
        let missing = self.keys.iter().filter(|key| !state.holds(key));
        missing.copied().collect()
    }

    /// Adds the accounts and slots of `list`, until there are `most` keys.
    fn access_list(&mut self, list: &AccessList, most: usize) {
        for item in &list.0 {
            if self.keys.len() >= most {
                return;
            }
            self.contract(item.address);
            for slot in &item.storage_keys {
                if self.keys.len() >= most {
                    return;
                }
                let slot = U256::from_be_bytes(slot.0);
                self.keys.insert(StateKey::Slot(item.address, slot));
            }
        }
    }
}

/// What a run has read so far.
#[derive(Debug, Default)]
struct Reads {
    counts: CallReads,
    hint: Hint,
    /// Code hashes of the accounts in `hint`, and of the sender and the target.
    hashes: Vec<(Address, B256)>,
}

/// Where a value came from.
#[derive(Clone, Copy, Debug)]
enum Source {
    Held,
    First,
    Single,
}

impl Reads {
    const fn count(&mut self, source: Source) {
        let count = match source {
            Source::Held => &mut self.counts.held,
            Source::First => &mut self.counts.first,
            Source::Single => &mut self.counts.single,
        };
        *count += 1;
    }

    fn key(&mut self, key: StateKey, source: Source) {
        self.count(source);
        if self.hint.keys.len() < MAX_HINTED_KEYS {
            self.hint.keys.push(key);
        }
    }

    fn account(&mut self, address: Address, account: Option<&AccountInfo>, source: Source) {
        self.key(StateKey::Account(address), source);
        let hash = account.map(|account| account.code_hash);
        if self.hashes.len() < MAX_HINTED_KEYS {
            self.hashes.extend(hash.map(|hash| (address, hash)));
        }
    }

    fn code(&mut self, code_hash: B256, source: Source) {
        self.count(source);
        let with_code = self.hashes.iter().filter(|(_, hash)| *hash == code_hash);
        self.hint
            .code
            .extend(with_code.map(|(address, _)| *address));
    }
}

/// What a request before the run was for, and what it failed with, if it did.
type Failed<K> = Option<(Vec<K>, Arc<ReadError>)>;

/// Fails like the request for `key` before the run, if that failed.
fn failed<K: PartialEq>(failed: &Failed<K>, key: &K) -> Result<(), Arc<ReadError>> {
    match failed {
        Some((keys, err)) if keys.contains(key) => Err(Arc::clone(err)),
        _ => Ok(()),
    }
}

/// The state that one call or replay runs on. It counts what the EVM asks for.
#[derive(Debug)]
pub(crate) struct CallState {
    state: HistoricalDatabase,
    /// Read before the run. Kept here too, because shared memory may be full.
    first: Values,
    codes: HashMap<B256, Bytes>,
    /// Requests before the run that failed. They are not made again.
    no_state: Failed<StateKey>,
    no_code: Failed<B256>,
    reads: Arc<Mutex<Reads>>,
    /// Requests of the snapshot before the first one for this run.
    requests: u64,
}

impl CallState {
    /// Keeps `rows`, which were read for `keys`, and reads the code of the accounts in `code` in one
    /// more request, for the first `most_codes` that are not cached.
    async fn new(
        state: HistoricalDatabase,
        requests: u64,
        (keys, rows): (Vec<StateKey>, Result<Vec<Rows>, ReadError>),
        code: &[Address],
        most_codes: usize,
    ) -> Self {
        let (first, no_state) = match rows {
            // The run may not need a malformed row. If it does, it reads the row again and fails.
            Ok(rows) => (state.keep(&keys, rows).0, None),
            // Nor may it need any row of a request that failed. If it does, it fails like the request.
            Err(err) => (Values::default(), Some((keys, Arc::new(err)))),
        };
        let mut hashes = Vec::new();
        for address in code {
            let account = first.account(*address);
            let account = account.or_else(|| state.held_account(*address)).flatten();
            let hash = account.map(|account| account.code_hash);
            let missing = hash.filter(|hash| state.held_code(*hash).is_none());
            if let Some(hash) = missing.filter(|hash| !hashes.contains(hash)) {
                hashes.push(hash);
                if hashes.len() == most_codes {
                    break;
                }
            }
        }
        let codes = if hashes.is_empty() {
            Ok(Vec::new())
        } else {
            state.load_codes(&hashes).await
        };
        let (codes, no_code) = match codes {
            Ok(codes) => (codes, None),
            Err(err) => (Vec::new(), Some((hashes, Arc::new(err)))),
        };
        // The same goes for code that is missing or wrong.
        let codes = codes
            .into_iter()
            .filter_map(|(hash, code)| Some((hash, code.ok()?)))
            .collect();
        Self {
            state,
            first,
            codes,
            no_state,
            no_code,
            reads: Arc::default(),
            requests,
        }
    }
}

impl Drop for CallState {
    fn drop(&mut self) {
        let snapshot = self.state.snapshot();
        let reads = CallReads {
            calls: 1,
            requests: snapshot.requests() - self.requests,
            ..self.reads.lock().counts
        };
        tracing::debug!(
            requests = reads.requests,
            held = reads.held,
            first = reads.first,
            single = reads.single,
            "state reads of a simulation"
        );
        snapshot.reader().calls().add(&reads);
    }
}

impl AsyncDatabase for CallState {
    type Error = Arc<ReadError>;

    async fn get_account(
        &mut self,
        address: Address,
    ) -> Result<Option<AccountInfo>, Arc<ReadError>> {
        let (account, source) = if let Some(account) = self.first.account(address) {
            (account, Source::First)
        } else if let Some(account) = self.state.held_account(address) {
            (account, Source::Held)
        } else {
            failed(&self.no_state, &StateKey::Account(address))?;
            (self.state.account(address).await?, Source::Single)
        };
        let mut reads = self.reads.lock();
        reads.account(address, account.as_ref(), source);
        Ok(account)
    }

    async fn get_code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, Arc<ReadError>> {
        let (code, source) = if let Some(code) = self.codes.get(&code_hash) {
            (code.clone(), Source::First)
        } else if let Some(code) = self.state.held_code(code_hash) {
            (code, Source::Held)
        } else {
            failed(&self.no_code, &code_hash)?;
            (self.state.code_by_hash(code_hash).await?, Source::Single)
        };
        self.reads.lock().code(code_hash, source);
        Ok(Bytecode::from_stored(code))
    }

    async fn get_storage(&mut self, address: Address, slot: Word) -> Result<Word, Arc<ReadError>> {
        let key = StateKey::Slot(address, slot);
        let (value, source) = if let Some(value) = self.first.slot(address, slot) {
            (value, Source::First)
        } else if let Some(value) = self.state.held_slot(address, slot) {
            (value, Source::Held)
        } else {
            failed(&self.no_state, &key)?;
            (self.state.storage(address, slot).await?, Source::Single)
        };
        self.reads.lock().key(key, source);
        Ok(value)
    }

    async fn get_block_hash(&mut self, number: Word) -> Result<B256, Arc<ReadError>> {
        Ok(self.state.get_block_hash(number).await?)
    }
}

/// A call to simulate on the state after a block.
#[derive(Clone, Debug)]
pub(crate) struct Call {
    pub(crate) request: TransactionRequest,
    pub(crate) state_overrides: Option<StateOverride>,
    pub(crate) block_overrides: Option<Box<BlockOverrides>>,
    /// Runs in the block after the one it is prepared for, which has to be the head.
    pub(crate) pending: bool,
    pub(crate) gas_cap: u64,
}

/// A [`Call`] with everything it needs to run on a simulation thread.
pub(crate) struct ReadyCall<R: ExecutionRules> {
    call: Call,
    context: SimContext<CallState, R>,
    /// What to remember its reads for.
    function: Option<Function>,
}

impl Call {
    const fn target(&self) -> Option<Address> {
        match self.request.to {
            Some(TxKind::Call(to)) => Some(to),
            Some(TxKind::Create) | None => None,
        }
    }

    /// Input shorter than four bytes is filled up with zeros. Two functions that then look alike share
    /// a hint.
    fn function(&self) -> Option<Function> {
        let mut selector = [0; 4];
        let input = self.request.input.input();
        for (byte, input) in selector.iter_mut().zip(input.into_iter().flatten()) {
            *byte = *input;
        }
        Some((self.target()?, selector))
    }

    /// Reads the header of block `at`, and what is known to be needed of the state after it. `None` if
    /// the block is not published at `snapshot`.
    pub(crate) async fn prepare<R: ExecutionRules>(
        self,
        snapshot: &Snapshot,
        at: BlockRef,
        rules: &Arc<R>,
    ) -> Result<Option<ReadyCall<R>>, ExecutionError> {
        let function = self.function();
        let hint = function.and_then(|function| snapshot.reader().calls().hint(&function));
        let mut known = Known::default();
        known.account(self.request.from.unwrap_or_default());
        if let Some(target) = self.target() {
            known.contract(target);
        }
        if let Some(hint) = &hint {
            known.keys.extend(&hint.keys);
            known.code.extend(&hint.code);
        }
        if let Some(list) = &self.request.access_list {
            known.access_list(list, MAX_CALL_KEYS);
        }
        let state = snapshot.at(at.number())?;
        let requests = snapshot.requests();
        let missing = known.missing(&state);
        let found = snapshot.header_with(at, state.ranges(&missing)).await?;
        let Some((block, rows)) = found else {
            return Ok(None);
        };
        let read = (missing, rows);
        let state = CallState::new(state, requests, read, &known.code, MAX_CALL_CODES).await;

        let overrides = self.block_overrides.as_deref();
        let context = context(state, &block, self.pending, overrides, rules)?;
        // With overrides, a call can make any contract read anything.
        let plain = self.state_overrides.is_none() && self.block_overrides.is_none();
        Ok(Some(ReadyCall {
            function: function.filter(|_| plain),
            call: self,
            context,
        }))
    }
}

impl<R: ExecutionRules> ReadyCall<R> {
    /// Applies the overrides, and passes the transaction to `run`, on the thread that has `seat`.
    pub(crate) fn run<T, E: From<ExecutionError>>(
        self,
        seat: Seat,
        run: impl FnOnce(&mut Runner<R>, CallTx) -> Result<T, E>,
    ) -> Result<T, E> {
        let Self {
            call,
            context,
            function,
        } = self;
        let memory = context.state.state.snapshot().reader().clone();
        let reads = Arc::clone(&context.state.reads);
        let sender = call.request.from.unwrap_or_default();
        let mut runner = Runner::new(context, seat);
        if let Some(state) = &call.state_overrides {
            runner.apply_state_overrides(state)?;
        }
        if let Some(block) = &call.block_overrides {
            runner.apply_block_overrides(block)?;
        }
        let gas_cap = call
            .gas_cap
            .min(runner.rules().tx_gas_limit_cap(runner.spec()));
        let tx = CallTx::new(call.request, runner.chain_id(), gas_cap, runner.db_mut()?)?
            .with_spec(runner.spec());
        let result = run(&mut runner, tx);
        if let Some(function) = function.filter(|_| runner.finished()) {
            let mut hint = std::mem::take(&mut reads.lock().hint);
            // Every call reads its own sender and target.
            let own = [sender, function.0].map(StateKey::Account);
            hint.keys.retain(|key| !own.contains(key));
            memory.calls().learn(function, hint);
        }
        result
    }
}

/// The context of a simulation on `state`, which is that after `block`. It runs in `block`, or if
/// `pending`, in the one after it. The rules are those at the number and time that `overrides` set.
fn context<R: ExecutionRules>(
    state: CallState,
    block: &HeaderRecord,
    pending: bool,
    overrides: Option<&BlockOverrides>,
    rules: &Arc<R>,
) -> Result<SimContext<CallState, R>, ExecutionError> {
    let header = &block.header;
    let env = if pending {
        rules.pending_block_env(header)
    } else {
        rules.block_env(header)
    };
    let mut spec_at = (block.number(), header.timestamp);
    if pending {
        spec_at = (
            u64::try_from(env.number).unwrap_or(block.number().saturating_add(1)),
            u64::try_from(env.timestamp).unwrap_or(header.timestamp),
        );
    }
    if let Some(overrides) = overrides {
        if let Some(number) = overrides.number {
            let too_large = "block number override exceeds u64";
            spec_at.0 = u64::try_from(number)
                .map_err(|_| ExecutionError::InvalidParams(too_large.into()))?;
        }
        spec_at.1 = overrides.time.unwrap_or(spec_at.1);
    }
    Ok(SimContext {
        state,
        rules: Arc::clone(rules),
        spec: rules.spec_at(spec_at.0, spec_at.1)?,
        env,
        mode: SimMode::Call,
        cached_block_hash: pending.then(|| (block.number(), block.hash)),
    })
}

/// Prepares a simulation of which nothing is known, on the state after block `at`. Reads only the
/// block's header. `None` if the block is not published at `snapshot`.
pub(crate) async fn open<R: ExecutionRules>(
    snapshot: &Snapshot,
    at: BlockRef,
    pending: bool,
    overrides: Option<&BlockOverrides>,
    rules: &Arc<R>,
) -> Result<Option<SimContext<CallState, R>>, ExecutionError> {
    let state = snapshot.at(at.number())?;
    let requests = snapshot.requests();
    let Some(block) = snapshot.header(at).await? else {
        return Ok(None);
    };
    let state = CallState::new(state, requests, (Vec::new(), Ok(Vec::new())), &[], 0).await;
    context(state, &block, pending, overrides, rules).map(Some)
}

/// Prepares to replay the first `txs` transactions of `block`, which is published at `snapshot` and
/// not the genesis block.
pub(crate) async fn replay<R: ExecutionRules>(
    snapshot: &Snapshot,
    rules: &Arc<R>,
    block: &BlockRecord,
    txs: usize,
) -> Result<SimContext<CallState, R>, ExecutionError> {
    let parent = block.number().checked_sub(1);
    let parent = parent.ok_or_else(|| {
        ExecutionError::Internal("the genesis block has no state before it".into())
    })?;
    let mut known = Known::default();
    for (raw, sender) in block.transactions.iter().zip(&block.senders).take(txs) {
        if known.keys.len() >= MAX_REPLAY_KEYS {
            break;
        }
        known.contract(*sender);
        // The replay reports a transaction that cannot be decoded.
        let Ok(tx) = TxEnvelope::decode_2718(&mut raw.as_ref()) else {
            continue;
        };
        if let Some(to) = tx.to() {
            known.contract(to);
        }
        if let Some(list) = tx.access_list() {
            known.access_list(list, MAX_REPLAY_KEYS);
        }
    }
    let spec = rules.spec_at(block.number(), block.header.timestamp)?;
    let state = snapshot.at(parent)?;
    let requests = snapshot.requests();
    let missing = known.missing(&state);
    let rows = snapshot.ranges(&state.ranges(&missing)).await;
    let read = (missing, rows);
    let state = CallState::new(state, requests, read, &known.code, MAX_REPLAY_CODES).await;
    Ok(SimContext {
        state,
        rules: Arc::clone(rules),
        spec,
        env: rules.block_env(&block.header),
        mode: SimMode::Block,
        cached_block_hash: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        execution::{simpool::SimPool, ForkSchedule, StandardEvmRules},
        head::Head,
        state::StateMap,
        ChainIdentity, GenesisAccount, PreparedBlock, Reader, StateDiff, Writer,
    };
    use alloy_consensus::Header;
    use alloy_eips::eip2930::AccessListItem;
    use alloy_primitives::bytes;
    use exoware_sdk::{StoreClient, StoreWriteBatch};
    use std::{
        collections::BTreeMap,
        time::{Duration, Instant},
    };

    const CONTRACT: Address = Address::repeat_byte(1);

    /// What is read first is used even if the shared map and the code cache have no room for it.
    #[tokio::test(flavor = "multi_thread")]
    async fn full_memory_does_not_waste_the_first_read() {
        let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
        let client = StoreClient::new(&url);
        let rules = Arc::new(StandardEvmRules::new(1, ForkSchedule::osaka()));
        // Returns slot 0.
        let account = GenesisAccount {
            code: bytes!("5f545f5260205ff3"),
            storage: BTreeMap::from([(U256::ZERO, U256::from(5))]),
            ..GenesisAccount::default()
        };
        let alloc = BTreeMap::from([(CONTRACT, account)]);
        let chain = ChainIdentity::from_alloc(1, &alloc);
        let mut batch = StoreWriteBatch::new();
        let writer = Writer::create(client.unprefixed(), chain, &mut batch);
        let writer = writer.await.unwrap();
        writer.stage_genesis(&alloc, &mut batch).unwrap();
        let block = BlockRecord::new(Header::default(), vec![], vec![], vec![]);
        let block = PreparedBlock::ethereum(&block, &StateDiff::default(), &*rules).unwrap();
        writer.stage_block_atomic(&block, &mut batch).unwrap();
        batch.commit(&client).await.unwrap();

        let reader = Reader::from_store(client.unprefixed(), chain).with_code_cache(0);
        let pool = SimPool::new(1, 1, 1);
        for (room, requests) in [(0, 2), (100, 2), (0, 2)] {
            let (_, head) = reader.look_up_head().await.unwrap();
            let head = Head {
                state: Arc::new(StateMap::new(room)),
                ..head.unwrap()
            };
            let snapshot = Snapshot::new(&reader, Arc::new(head));
            let item = AccessListItem {
                address: CONTRACT,
                storage_keys: vec![B256::ZERO],
            };
            let call = Call {
                request: TransactionRequest::default()
                    .to(CONTRACT)
                    .access_list(AccessList(vec![item])),
                state_overrides: None,
                block_overrides: None,
                pending: false,
                gas_cap: 100_000,
            };
            let ready = call.prepare(&snapshot, 0.into(), &rules).await.unwrap();
            let ready = ready.unwrap();
            let deadline = Instant::now() + Duration::from_secs(60);
            let run = pool.run(None, deadline, move |seat| {
                ready.run(seat, |runner, tx| runner.call(&tx.build(tx.gas())?))
            });
            let outcome = run.await.unwrap();
            let expected = Bytes::from(U256::from(5).to_be_bytes::<32>());
            assert!(
                matches!(&outcome, crate::Outcome::Success { output, .. } if *output == expected),
                "{outcome:?}"
            );
            assert_eq!(snapshot.requests(), requests, "room for {room}");
        }
        // The sender, the contract, its code, and its slot, each time.
        let reads = reader.call_reads();
        assert_eq!((reads.first, reads.held, reads.single), (12, 0, 0));
    }

    #[test]
    fn known_keys_are_limited() {
        let slots = |n: u64| (0..n).map(|slot| B256::from(U256::from(slot)));
        let list = |n: u64| {
            let item = |address| AccessListItem {
                address: Address::with_last_byte(address),
                storage_keys: slots(n).collect(),
            };
            AccessList((0..10).map(item).collect())
        };
        let mut known = Known::default();
        known.access_list(&list(3), 100);
        assert_eq!((known.keys.len(), known.code.len()), (40, 10));
        known.access_list(&list(1_000_000), 100);
        assert_eq!(known.keys.len(), 100);
        known.access_list(&list(3), 100);
        assert_eq!((known.keys.len(), known.code.len()), (100, 11));
    }

    /// A list of what a call read has the first keys only, and those of its accounts with code.
    #[test]
    fn hints_are_limited() {
        let mut reads = Reads::default();
        let hash = B256::repeat_byte(7);
        let with_code = AccountInfo {
            code_hash: hash,
            ..AccountInfo::default()
        };
        reads.account(CONTRACT, Some(&with_code), Source::First);
        reads.account(Address::ZERO, None, Source::Single);
        reads.code(hash, Source::Held);
        for slot in 0..100 {
            let key = StateKey::Slot(CONTRACT, U256::from(slot));
            reads.key(key, Source::Single);
        }
        assert_eq!(reads.hint.keys.len(), MAX_HINTED_KEYS);
        assert_eq!(reads.hint.keys[1], StateKey::Account(Address::ZERO));
        assert_eq!(reads.hint.code, [CONTRACT]);
        let counts = reads.counts;
        assert_eq!((counts.first, counts.held, counts.single), (1, 1, 101));

        let memory = CallMemory::default();
        for n in 0..=MAX_HINTS.get() as u64 {
            let function = (Address::left_padding_from(&n.to_be_bytes()), [0; 4]);
            memory.learn(function, Hint::default());
        }
        assert_eq!(memory.hints.lock().len(), MAX_HINTS.get());
        assert!(memory.hint(&(Address::ZERO, [0; 4])).is_none());
    }
}
