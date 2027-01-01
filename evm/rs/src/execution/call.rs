//! Calls and replays on the state after a published block, and how they read it.
//!
//! The EVM asks for one value at a time, and each one that is not in memory costs a Store request.
//! So a call first reads together what it is known to need. What nobody knew, it finds by running with
//! placeholders: an account that does not exist, empty code, and zero.
//!
//! ```text
//! request      the block's header, if it is not in memory
//!              sender | target
//!              what the last call of this target and function read
//!              access list, until there are [`MAX_CALL_KEYS`] accounts and slots in all
//! request      the code of those that need it, if it is not cached
//!
//! run 1        gives a placeholder for each value that is not in memory, and notes its key
//!              nothing noted: this is the answer
//! request      the accounts, slots, and block hashes that were noted
//! request      code that was noted, plus uncached code of accounts without overrides
//! run 2        the same from a clean start, and so on
//!
//! run 9        if run 8 noted something too: waits for each further value, one request each
//! ```
//!
//! A replay first reads the senders, recipients, access lists, and code that its block names. Then it
//! runs once, and waits for each further value. A placeholder in one of its transactions would change
//! all those after it.
//!
//! # Why the answer is that of a call that reads one value at a time
//!
//! What a run does depends only on the call, the block, and the values it is given. All values are
//! those at one block, where nothing changes. So a run that got no placeholder is the same run that
//! gets each of its values by a request of its own, up to its output, its gas, and its error. Only
//! such a run is returned. One that got a placeholder is dropped, whatever follows its first `?`:
//! output, revert, halt, error, or panic.
//!
//! ```text
//! run 1   real real ? .......              dropped
//! run 2   real real real real ? ..         dropped
//! run 3   real real real real real real    returned
//! ```
//!
//! - Each run has an empty EVM overlay, the overrides applied again, and the call built again. The
//!   overlay keeps every value it is given, and an override or a nonce may come from a placeholder.
//! - [`Runner`] fails instead of returning a result after a placeholder, so nobody can use one. An
//!   inspector gets a run only after one without it has missed nothing, or in a run that waits.
//! - Placeholders are made here, above the shared memory, and go nowhere but to the EVM. What a run
//!   read is counted and remembered only if it got no placeholder.
//! - A value that the EVM does not ask for has no effect, even if it cannot be decoded, or its request
//!   fails. If the EVM asks for a value of a request that failed, and nobody has read it since, the
//!   run fails with that failure, as if it had made the request itself. Such a run is dropped too if
//!   it got a placeholder before.
//! - The hash of a block before the first available one is never a placeholder or zero. A run that asks
//!   for it fails at once, and is dropped too if it got a placeholder before.
//! - Reading early changes no gas. The EVM alone decides which addresses and slots are warm.
//!
//! # Why every round gets further
//!
//! Up to its first placeholder, a run is the same as the one that is returned in the end. So the first
//! key it notes is one that the call needs. Every request for noted keys has room for that key, and
//! what is read stays with the call. So each round reads at least one key that the call needs and that
//! no earlier round read. In a chain, where each value names the next key, it is exactly one:
//!
//! ```text
//! slot 0 = 7, slot 7 = 19, slot 19 = 3      run 1 notes slot 0, run 2 slot 7, run 3 slot 19
//! 100 balances of 100 tokens                run 1 notes 100 accounts, run 2 notes 100 slots
//! ```
//!
//! If the request for the first noted key failed, the next run fails with that failure. If the key
//! still has no value after its request, because its row is malformed or its code is not there, the
//! call cannot succeed either. The next run then waits, and fails as it should.
//!
//! # What it costs
//!
//! A call gets at most [`MAX_ROUNDS`] runs with placeholders and one that waits, each up to its gas
//! limit. With an inspector, a run with placeholders that misses nothing executes the call twice. A
//! placeholder can make a loop endless, and only gas ends it. All runs share the deadline of the
//! request, which each of them checks when it asks for a value, and no run starts after it. A run
//! that has noted [`MAX_ROUND_KEYS`] keys stops at the next value that is missing. Between two runs,
//! a call holds no thread, CPU slot, or place in the queue. It keeps its place in the pool, which
//! has no more calls between runs than places.
//!
//! What a call read is remembered for the next call of the same function, which may take another
//! path. A hostile call can leave a useless list behind. That costs the next call the rows of at most
//! [`MAX_HINTED_KEYS`] keys and their code, in its first two requests, and then it leaves its own list.

use crate::{
    blocks::{BlockRef, Rows},
    execution::{
        sim::{CallTx, Runner, SimContext, SimMode},
        simpool::{db_error, DbError, Seat, Share, SimPool},
        ExecutionError, ExecutionRules,
    },
    metrics::Histogram,
    reader::{point_range, ReadError, Snapshot},
    schema,
    state::{HistoricalDatabase, StateKey, Values},
    types::{BlockRecord, HeaderRecord},
};
use alloy_consensus::{Transaction as _, TxEnvelope};
use alloy_eips::{eip2718::Decodable2718 as _, eip2930::AccessList};
use alloy_primitives::{Address, Bytes, TxKind, B256, U256};
use alloy_rpc_types_eth::{state::StateOverride, BlockOverrides, TransactionRequest};
use evm2::{
    bytecode::Bytecode,
    env::BlockEnv,
    evm::{r#async::AsyncDatabase, AccountInfo},
    interpreter::Word,
    SpecId,
};
use exoware_sdk::limits::MAX_RANGE_MANY_RANGES;
use foldhash::{HashMap, HashSet};
use lru::LruCache;
use parking_lot::{Mutex, MutexGuard};
use std::{
    collections::BTreeSet,
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Instant,
};

/// Most accounts and slots remembered for one function of a contract.
const MAX_HINTED_KEYS: usize = 64;
/// Most functions remembered. With full lists they take about 20 MiB.
const MAX_HINTS: NonZeroUsize = NonZeroUsize::new(4_096).unwrap();
/// Most accounts and slots read before a call. The rest of a longer access list is read when a run
/// asks for it.
const MAX_CALL_KEYS: usize = 256;
/// Most contracts whose code is read before a call, about 1.5 MiB.
const MAX_CALL_CODES: usize = 64;
/// The same for a replay, whose block has paid gas for what it names.
const MAX_REPLAY_KEYS: usize = 16_384;
const MAX_REPLAY_CODES: usize = 1_024;

/// Most runs with placeholders. If another contract asks for it, a balance of a token behind a proxy
/// takes four: the proxy, its slot with the address of the token, the token, and the balance. Some
/// tokens ask further contracts, and each step takes one or two more.
const MAX_ROUNDS: usize = 8;
/// Most keys that a run notes. They fit one request, even if each is a slot of another contract, which
/// takes two ranges. Four times as many cold slots cost more gas than a transaction may use since
/// Osaka.
const MAX_ROUND_KEYS: usize = (MAX_RANGE_MANY_RANGES - 1) / 2;
/// Most contracts whose code is read in a round, about 6 MiB.
const MAX_ROUND_CODES: usize = 256;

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
    /// Runs of calls, each from a clean start. A call runs again if values were missing. A replay
    /// runs once, which does not count here.
    pub runs: u64,
    /// Times that a call read all values that a run had missed.
    pub rounds: u64,
    /// Values used that were in memory: read at the same head before, or cached code. Only the last
    /// run of a call counts, here and below, and only if it got no placeholder.
    pub held: u64,
    /// Values used that were read together with others before the run.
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
    /// Runs of each call. Not of replays, and not of calls that ended before their first run.
    runs: Histogram<MAX_ROUNDS>,
    rounds: AtomicU64,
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
            // A call with more runs than these has one more.
            runs: Histogram::new([1, 2, 3, 4, 5, 6, 7, 8]),
            rounds: AtomicU64::new(0),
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
            runs: self.runs.sum(),
            rounds: read(&self.rounds),
            held: read(&self.held),
            first: read(&self.first),
            single: read(&self.single),
        }
    }

    pub(crate) const fn runs(&self) -> &Histogram<MAX_ROUNDS> {
        &self.runs
    }

    fn add(&self, reads: &CallReads) {
        if reads.runs > 0 {
            self.runs.observe(reads.runs);
        }
        for (total, new) in [
            (&self.calls, reads.calls),
            (&self.requests, reads.requests),
            (&self.rounds, reads.rounds),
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

/// How many values came from each [`Source`].
#[derive(Clone, Copy, Debug, Default)]
struct Sources {
    held: u64,
    first: u64,
    single: u64,
}

/// The real values that a run was given so far.
#[derive(Debug, Default)]
struct Reads {
    /// Accounts and slots.
    state: Sources,
    code: Sources,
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

impl Sources {
    const fn count(&mut self, source: Source) {
        let count = match source {
            Source::Held => &mut self.held,
            Source::First => &mut self.first,
            Source::Single => &mut self.single,
        };
        *count += 1;
    }
}

impl Reads {
    fn key(&mut self, key: StateKey, source: Source) {
        self.state.count(source);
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
        self.code.count(source);
        let with_code = self.hashes.iter().filter(|(_, hash)| *hash == code_hash);
        self.hint
            .code
            .extend(with_code.map(|(address, _)| *address));
    }
}

/// Something that a run asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Key {
    State(StateKey),
    Code(B256),
    BlockHash(u64),
}

/// What was read for the runs of one call. Kept here too, because shared memory may be full.
#[derive(Debug, Default)]
struct Loaded {
    values: Values,
    codes: HashMap<B256, Bytes>,
    hashes: HashMap<u64, B256>,
    /// Keys of requests that failed. They are not read again.
    failed: HashMap<Key, Arc<ReadError>>,
}

impl Loaded {
    fn fail(&mut self, keys: impl IntoIterator<Item = Key>, err: ReadError) {
        let err = Arc::new(err);
        let failed = keys.into_iter().map(|key| (key, Arc::clone(&err)));
        self.failed.extend(failed);
    }

    /// Whether a run that asks for `key` gets its value, or the failure of its request.
    fn answers(&self, key: &Key) -> bool {
        self.failed.contains_key(key)
            || match key {
                Key::State(StateKey::Account(address)) => self.values.account(*address).is_some(),
                Key::State(StateKey::Slot(address, slot)) => {
                    self.values.slot(*address, *slot).is_some()
                }
                Key::Code(hash) => self.codes.contains_key(hash),
                Key::BlockHash(number) => self.hashes.contains_key(number),
            }
    }
}

/// One run of a call or a replay.
#[derive(Debug, Default)]
struct Run {
    /// Answers with a placeholder instead of waiting for the Store.
    guesses: bool,
    /// The keys of the placeholders that it gave, in order.
    noted: Vec<Key>,
    reads: Reads,
}

#[derive(Debug, Default)]
struct Progress {
    loaded: Loaded,
    run: Run,
    runs: u64,
    rounds: u64,
}

#[derive(Debug)]
struct Shared {
    state: HistoricalDatabase,
    /// Requests of the snapshot before the first one for this call.
    requests: u64,
    progress: Mutex<Progress>,
}

/// The state that the runs of one call, or a replay, are given. It counts what the EVM asks for.
#[derive(Clone, Debug)]
pub(crate) struct CallState(Arc<Shared>);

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
        let call = Self(Arc::new(Shared {
            state,
            requests,
            progress: Mutex::default(),
        }));
        call.keep(&keys, rows);
        let hashes = code
            .iter()
            .filter_map(|address| call.missing_code(*address));
        call.load_codes(hashes.collect(), most_codes).await;
        call
    }

    fn progress(&self) -> MutexGuard<'_, Progress> {
        self.0.progress.lock()
    }

    fn keep(&self, keys: &[StateKey], rows: Result<Vec<Rows>, ReadError>) {
        match rows {
            // The call may not need a malformed row. If it does, it reads the row again and fails.
            Ok(rows) => {
                let (values, _) = self.0.state.keep(keys, rows);
                self.progress().loaded.values.extend(values);
            }
            // Nor may it need any row of a request that failed. If it does, it fails like the request.
            Err(err) => {
                let keys = keys.iter().copied().map(Key::State);
                self.progress().loaded.fail(keys, err);
            }
        }
    }

    /// Hash of the code of an account that was read, if the code still has to be.
    fn missing_code(&self, address: Address) -> Option<B256> {
        let state = &self.0.state;
        let account = self.progress().loaded.values.account(address);
        let account = account.or_else(|| state.held_account(address)).flatten();
        let hash = account?.code_hash;
        let answered = self.progress().loaded.answers(&Key::Code(hash));
        (!answered && state.held_code(hash).is_none()).then_some(hash)
    }

    /// Reads the first `most` codes of `hashes` in one request, or none if there are none.
    async fn load_codes(&self, mut hashes: Vec<B256>, most: usize) {
        let mut seen = HashSet::default();
        hashes.retain(|hash| seen.insert(*hash));
        hashes.truncate(most);
        if hashes.is_empty() {
            return;
        }
        let codes = self.0.state.load_codes(&hashes).await;
        let loaded = &mut self.progress().loaded;
        match codes {
            // Code that is missing or wrong is left out, like a malformed row in [`Self::keep`].
            Ok(codes) => {
                let codes = codes.into_iter();
                let codes = codes.filter_map(|(hash, code)| Some((hash, code.ok()?)));
                loaded.codes.extend(codes);
            }
            Err(err) => loaded.fail(hashes.into_iter().map(Key::Code), err),
        }
    }

    /// Reads what a run has `noted` in one request, and the code in one more. Most account
    /// reads precede a call, but applying an override alone also reads the account.
    ///
    /// Returns whether a later run gets past the first of `noted`. If not, only a run that waits can
    /// tell what is wrong with it.
    async fn load(&self, noted: &[Key], overrides: Option<&StateOverride>) -> bool {
        self.progress().rounds += 1;
        let state = &self.0.state;
        let snapshot = state.snapshot();
        let (mut keys, mut codes, mut numbers) = (Vec::new(), Vec::new(), Vec::new());
        for key in noted {
            match *key {
                Key::State(key) => keys.push(key),
                Key::Code(hash) => codes.push(hash),
                Key::BlockHash(number) => numbers.push(number),
            }
        }

        // The slots of one contract follow each other, so that its clear is read once.
        keys.sort_unstable();
        let mut ranges = state.ranges(&keys);
        let of_state = ranges.len();
        let heads = numbers.iter().map(|&number| schema::head(number));
        ranges.extend(heads.map(point_range));
        match snapshot.ranges(&ranges).await {
            Ok(mut rows) => {
                let heads = rows.split_off(of_state);
                self.keep(&keys, Ok(rows));
                let hashes = numbers.iter().zip(heads).filter_map(|(&number, head)| {
                    let Some(row) = head.first() else {
                        return Some((number, B256::ZERO));
                    };
                    // A malformed row is left out, as in [`Self::keep`].
                    snapshot.keep_hash(row).ok()
                });
                self.progress().loaded.hashes.extend(hashes);
            }
            Err(err) => {
                let keys = keys.into_iter().map(Key::State);
                let numbers = numbers.into_iter().map(Key::BlockHash);
                self.progress().loaded.fail(keys.chain(numbers), err);
            }
        }

        // Code that the run asked for comes first, and is read even if it is cached by now, because it
        // may leave the cache again.
        let accounts = noted.iter().filter_map(|key| match key {
            Key::State(StateKey::Account(address))
                if !overrides.is_some_and(|map| map.contains_key(address)) =>
            {
                self.missing_code(*address)
            }
            _ => None,
        });
        codes.extend(accounts);
        self.load_codes(codes, MAX_ROUND_CODES).await;

        let first = noted.first();
        first.is_some_and(|key| self.progress().loaded.answers(key))
    }

    /// Starts a run, which gives placeholders if `guesses`.
    fn start(&self, guesses: bool) {
        self.progress().run = Run {
            guesses,
            ..Run::default()
        };
    }

    /// Whether the run was given a placeholder, so that nothing it does means anything.
    pub(crate) fn guessed(&self) -> bool {
        !self.progress().run.noted.is_empty()
    }

    /// From now on, the run waits for what is not in memory.
    pub(crate) fn wait(&self) {
        self.progress().run.guesses = false;
    }

    /// Whether to answer with a placeholder for `key`, which is not in memory. If not, it has to be
    /// read now. Fails if a request for it has failed, and if the run has noted enough.
    fn guess(&self, key: Key) -> Result<bool, DbError> {
        let mut progress = self.progress();
        let Progress { loaded, run, .. } = &mut *progress;
        if let Some(err) = loaded.failed.get(&key) {
            return Err(db_error(err.to_string()));
        }
        if run.guesses {
            if run.noted.len() == MAX_ROUND_KEYS {
                return Err(db_error("too many values are missing"));
            }
            run.noted.push(key);
        }
        Ok(run.guesses)
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        let snapshot = self.state.snapshot();
        let Progress {
            run, runs, rounds, ..
        } = self.progress.get_mut();
        // A run that got a placeholder was dropped, and so is what it read.
        let (state, code) = if run.noted.is_empty() {
            (run.reads.state, run.reads.code)
        } else {
            Default::default()
        };
        let reads = CallReads {
            calls: 1,
            requests: snapshot.requests() - self.requests,
            runs: *runs,
            rounds: *rounds,
            held: state.held + code.held,
            first: state.first + code.first,
            single: state.single + code.single,
        };
        tracing::debug!(
            requests = reads.requests,
            runs = reads.runs,
            rounds = reads.rounds,
            held = reads.held,
            first = reads.first,
            single = reads.single,
            "state reads of a simulation"
        );
        // The state counts each value that was read alone when it is asked for it.
        self.state.count_lookups(state.held, state.first);
        let reader = snapshot.reader();
        reader.code_lookups().add(code.held, code.first);
        reader.calls().add(&reads);
    }
}

/// The error of a read that failed. A block before the first available one stays what it is, so that
/// the run fails with it. Of any other error, only the text is kept.
fn failed(err: ReadError) -> DbError {
    match err {
        ReadError::BeforeFirst { .. } => DbError::new(err, true),
        _ => db_error(err.to_string()),
    }
}

impl AsyncDatabase for CallState {
    type Error = DbError;

    async fn get_account(&mut self, address: Address) -> Result<Option<AccountInfo>, DbError> {
        let state = &self.0.state;
        let loaded = self.progress().loaded.values.account(address);
        let (account, source) = if let Some(account) = loaded {
            (account, Source::First)
        } else if let Some(account) = state.held_account(address) {
            (account, Source::Held)
        } else if self.guess(Key::State(StateKey::Account(address)))? {
            return Ok(None);
        } else {
            let account = state.account(address).await.map_err(failed)?;
            (account, Source::Single)
        };
        let reads = &mut self.progress().run.reads;
        reads.account(address, account.as_ref(), source);
        Ok(account)
    }

    async fn get_code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, DbError> {
        let state = &self.0.state;
        let loaded = self.progress().loaded.codes.get(&code_hash).cloned();
        let (code, source) = if let Some(code) = loaded {
            (code, Source::First)
        } else if let Some(code) = state.held_code(code_hash) {
            (code, Source::Held)
        } else if self.guess(Key::Code(code_hash))? {
            return Ok(Bytecode::default());
        } else {
            let code = state.code_by_hash(code_hash).await.map_err(failed)?;
            (code, Source::Single)
        };
        self.progress().run.reads.code(code_hash, source);
        Ok(Bytecode::from_stored(code))
    }

    async fn get_storage(&mut self, address: Address, slot: Word) -> Result<Word, DbError> {
        let state = &self.0.state;
        let key = StateKey::Slot(address, slot);
        let loaded = self.progress().loaded.values.slot(address, slot);
        let (value, source) = if let Some(value) = loaded {
            (value, Source::First)
        } else if let Some(value) = state.held_slot(address, slot) {
            (value, Source::Held)
        } else if self.guess(Key::State(key))? {
            return Ok(Word::ZERO);
        } else {
            let value = state.storage(address, slot).await.map_err(failed)?;
            (value, Source::Single)
        };
        self.progress().run.reads.key(key, source);
        Ok(value)
    }

    async fn get_block_hash(&mut self, number: Word) -> Result<B256, DbError> {
        let state = &self.0.state;
        let number = number.saturating_to();
        let loaded = self.progress().loaded.hashes.get(&number).copied();
        if let Some(hash) = loaded {
            return Ok(hash);
        }
        if let Some(hash) = state.held_block_hash(number).map_err(failed)? {
            return Ok(hash);
        }
        if self.guess(Key::BlockHash(number))? {
            return Ok(B256::ZERO);
        }
        state.block_hash(number).await.map_err(failed)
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

/// A [`Call`] with everything it needs to run on a simulation thread, more than once.
pub(crate) struct ReadyCall<R: ExecutionRules> {
    call: Call,
    state: CallState,
    rules: Arc<R>,
    spec: SpecId,
    env: BlockEnv<R::Types>,
    /// The head, which is the parent of the pending block.
    parent: Option<(u64, B256)>,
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
        let SimContext {
            state,
            spec,
            env,
            cached_block_hash: parent,
            ..
        } = context;
        // With overrides, a call can make any contract read anything.
        let plain = self.state_overrides.is_none() && self.block_overrides.is_none();
        Ok(Some(ReadyCall {
            state,
            rules: Arc::clone(rules),
            spec,
            env,
            parent,
            function: function.filter(|_| plain),
            call: self,
        }))
    }
}

impl<R: ExecutionRules> ReadyCall<R> {
    /// Passes the call to `run` on a thread of `pool`, until a run gets no placeholder, and returns
    /// what that one returned. Reads what is missing in between, without a thread.
    ///
    /// `run` gets an error instead of the result of any transaction that got a placeholder. It must
    /// have no effect besides its return value before its first transaction has a result.
    pub(crate) async fn run<T, E>(
        self,
        pool: &SimPool,
        share: Option<Share>,
        deadline: Instant,
        run: impl Fn(&mut Runner<R>, CallTx) -> Result<T, E> + Send + Sync + 'static,
    ) -> Result<T, E>
    where
        T: Send + 'static,
        E: From<ExecutionError> + Send + 'static,
    {
        let state = self.state.clone();
        let call = Arc::new((self, run));
        // Its place in the pool, from the first run on.
        let mut place = None;
        let (mut rounds, mut guesses) = (0, true);
        loop {
            guesses &= rounds < MAX_ROUNDS;
            state.start(guesses);
            let job = {
                let call = Arc::clone(&call);
                move |seat| call.0.execute(seat, guesses, &call.1)
            };
            let run = pool.run(Some(&mut place), share.clone(), deadline, job);
            let result = run.await;
            // A copy, because a thread that is late may still ask whether it was given a placeholder.
            let noted = state.progress().run.noted.clone();
            if noted.is_empty() {
                return result;
            }
            if Instant::now() >= deadline {
                return Err(ExecutionError::TimedOut.into());
            }
            let load = Box::pin(state.load(&noted, call.0.call.state_overrides.as_ref()));
            let load = tokio::time::timeout_at(deadline.into(), load).await;
            guesses = load.map_err(|_| ExecutionError::TimedOut)?;
            rounds += 1;
        }
    }

    /// Runs the call once from a clean start: over an empty overlay, with the overrides applied and the
    /// transaction built from what this run is given. That may be placeholders if it `guesses`. The
    /// base fees depend only on the request and the block, so they are the same in every run.
    fn execute<T, E: From<ExecutionError>>(
        &self,
        seat: Seat,
        guesses: bool,
        run: &impl Fn(&mut Runner<R>, CallTx) -> Result<T, E>,
    ) -> Result<T, E> {
        self.state.progress().runs += 1;
        let context = SimContext {
            state: self.state.clone(),
            rules: Arc::clone(&self.rules),
            spec: self.spec,
            env: self.env,
            mode: SimMode::Call,
            cached_block_hash: self.parent,
        };
        let mut runner = Runner::new(context, seat);
        if guesses {
            runner = runner.with_guesses(self.state.clone());
        }
        let call = &self.call;
        if let Some(state) = &call.state_overrides {
            runner.apply_state_overrides(state)?;
        }
        if let Some(block) = &call.block_overrides {
            runner.apply_block_overrides(block)?;
        }
        let gas_cap = call
            .gas_cap
            .min(runner.rules().tx_gas_limit_cap(runner.spec()));
        let request = call.request.clone();
        let tx = CallTx::new(request, runner.chain_id(), gas_cap, runner.db_mut()?)?
            .with_spec(runner.spec());
        runner.waive_fees(&tx)?;
        let result = run(&mut runner, tx);
        if let Some(function) = self.function.filter(|_| runner.finished()) {
            let mut hint = std::mem::take(&mut self.state.progress().run.reads.hint);
            // Every call reads its own sender and target.
            let sender = call.request.from.unwrap_or_default();
            let own = [sender, function.0].map(StateKey::Account);
            hint.keys.retain(|key| !own.contains(key));
            let memory = self.state.0.state.snapshot().reader().calls();
            memory.learn(function, hint);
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
        // Only a block that is built from scratch has these, as in Geth.
        for (name, set) in [
            ("beaconRoot", overrides.beacon_root.is_some()),
            ("withdrawals", overrides.withdrawals.is_some()),
        ] {
            if set {
                let refused = format!("block override {name} is not supported");
                return Err(ExecutionError::InvalidParams(refused));
            }
        }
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
/// block's header. Its one run gets no placeholders. `None` if the block is not published at
/// `snapshot`.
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

/// Prepares to replay the first `txs` transactions of `block`, which must be available, or the next one
/// after the head of `snapshot`, and not the genesis block.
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
    let state = snapshot.at_parent(parent)?;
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
        execution::{ForkSchedule, StandardEvmRules},
        head::Head,
        state::StateMap,
        ChainIdentity, GenesisAccount, Outcome, PreparedBlock, Reader, StateDiff, Writer,
    };
    use alloy_consensus::Header;
    use alloy_eips::eip2930::AccessListItem;
    use alloy_primitives::bytes;
    use evm2::{interpreter::Interpreter, BaseEvmTypes, Inspector};
    use exoware_sdk::{StoreClient, StoreWriteBatch};
    use std::{collections::BTreeMap, time::Duration};

    const CONTRACT: Address = Address::repeat_byte(1);

    /// Publishes a block with one contract, which returns slot 0. That is 5.
    async fn publish(url: &str, rules: &StandardEvmRules) -> Reader {
        let client = StoreClient::new(url);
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
        let block = PreparedBlock::ethereum(&block, &StateDiff::default(), rules).unwrap();
        writer.stage_block_atomic(&block, &mut batch).unwrap();
        batch.commit(&client).await.unwrap();
        Reader::from_store(client.unprefixed(), chain).with_code_cache(0)
    }

    /// Prepares a call of the contract, at a head with `room` for that many values.
    async fn prepare(
        reader: &Reader,
        rules: &Arc<StandardEvmRules>,
        room: usize,
        list: Vec<AccessListItem>,
    ) -> (Snapshot, ReadyCall<StandardEvmRules>) {
        let (_, head) = reader.look_up_head().await.unwrap();
        let head = Head {
            state: Arc::new(StateMap::new(room)),
            ..head.unwrap()
        };
        let snapshot = Snapshot::new(reader, Arc::new(head));
        let call = Call {
            request: TransactionRequest::default()
                .to(CONTRACT)
                .access_list(AccessList(list)),
            state_overrides: None,
            block_overrides: None,
            pending: false,
            gas_cap: 100_000,
        };
        let ready = call.prepare(&snapshot, 0.into(), rules).await.unwrap();
        (snapshot, ready.unwrap())
    }

    fn is_five(outcome: &Outcome) -> bool {
        let expected = Bytes::from(U256::from(5).to_be_bytes::<32>());
        matches!(outcome, Outcome::Success { output, .. } if *output == expected)
    }

    const MINUTE: Duration = Duration::from_secs(60);

    /// What is read before a run is used even if the shared map and the code cache have no room for it.
    #[tokio::test(flavor = "multi_thread")]
    async fn full_memory_does_not_waste_a_read() {
        let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
        let rules = Arc::new(StandardEvmRules::new(1, ForkSchedule::osaka()));
        let reader = publish(&url, &rules).await;
        let pool = SimPool::new(1, 1, 1);
        let item = AccessListItem {
            address: CONTRACT,
            storage_keys: vec![B256::ZERO],
        };
        // The slot is read first, or after a run.
        for (room, list, requests) in [
            (0, vec![item.clone()], 2),
            (100, vec![item], 2),
            (0, vec![], 3),
        ] {
            // Without what the call before has left behind.
            let reader = reader.clone().with_code_cache(0);
            let (snapshot, ready) = prepare(&reader, &rules, room, list).await;
            let deadline = Instant::now() + MINUTE;
            let run = ready.run(&pool, None, deadline, |runner, tx| {
                runner.call(&tx.build(tx.gas())?)
            });
            let outcome = run.await.unwrap();
            assert!(is_five(&outcome), "{outcome:?}");
            assert_eq!(snapshot.requests(), requests, "room for {room}");
            // The sender, the contract, its code, and its slot.
            let reads = reader.call_reads();
            assert_eq!((reads.first, reads.held, reads.single), (4, 0, 0));
        }
    }

    /// Counts the instructions that it sees.
    struct Steps(Arc<AtomicU64>);

    impl Inspector<BaseEvmTypes> for Steps {
        fn step(&mut self, _: &mut Interpreter<'_, '_, BaseEvmTypes>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Nobody gets a result that depends on a guess, and an inspector gets no such run. If the caller
    /// panics because of that, it does not count either. A panic in the last run ends the call, and
    /// the thread is free for the next one.
    #[tokio::test(flavor = "multi_thread")]
    async fn only_the_last_run_counts() {
        let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
        let rules = Arc::new(StandardEvmRules::new(1, ForkSchedule::osaka()));
        let reader = publish(&url, &rules).await;
        let pool = SimPool::new(1, 1, 0);
        for panics in [true, false] {
            let reader = reader.clone().with_code_cache(0);
            let (_, ready) = prepare(&reader, &rules, 0, vec![]).await;
            let steps = Arc::new(AtomicU64::new(0));
            let seen = Arc::clone(&steps);
            let run = ready.run(&pool, None, Instant::now() + MINUTE, move |runner, tx| {
                let mut inspector = Steps(Arc::clone(&seen));
                let tx = tx.build(tx.gas())?;
                let result = runner.run(&tx, Some(&mut inspector));
                let result = result.expect("the first run has no slot");
                assert!(!panics, "the last run panics too");
                Ok::<_, ExecutionError>(Outcome::from_result::<BaseEvmTypes>(&result.result))
            });
            let outcome = run.await;
            // The contract has seven instructions.
            assert_eq!(steps.load(Ordering::Relaxed), 7);
            assert_eq!(reader.call_reads().runs, 2);
            if panics {
                assert!(matches!(outcome, Err(ExecutionError::Internal(_))));
            } else {
                assert!(is_five(&outcome.unwrap()));
            }
        }
    }

    /// If the time is up when a run ends that has missed something, nothing is read or run after it.
    #[tokio::test(flavor = "multi_thread")]
    async fn no_round_starts_after_the_deadline() {
        let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
        let rules = Arc::new(StandardEvmRules::new(1, ForkSchedule::osaka()));
        let reader = publish(&url, &rules).await;
        let (snapshot, ready) = prepare(&reader, &rules, 0, vec![]).await;
        let pool = SimPool::new(1, 1, 0);
        let deadline = Instant::now() + Duration::from_millis(100);
        let run = ready.run(&pool, None, deadline, |runner, tx| {
            let outcome = runner.call(&tx.build(tx.gas())?);
            while !runner.cancel().is_cancelled() {
                std::thread::yield_now();
            }
            outcome
        });
        let outcome = run.await;
        assert!(
            matches!(outcome, Err(ExecutionError::TimedOut)),
            "{outcome:?}"
        );
        assert_eq!(snapshot.requests(), 2);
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
        let Sources {
            held,
            first,
            single,
        } = reads.state;
        assert_eq!((held, first, single), (0, 1, 101));
        assert_eq!(reads.code.held, 1);

        let memory = CallMemory::default();
        for n in 0..=MAX_HINTS.get() as u64 {
            let function = (Address::left_padding_from(&n.to_be_bytes()), [0; 4]);
            memory.learn(function, Hint::default());
        }
        assert_eq!(memory.hints.lock().len(), MAX_HINTS.get());
        assert!(memory.hint(&(Address::ZERO, [0; 4])).is_none());
    }
}
