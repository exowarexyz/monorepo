//! The published head and recent blocks in memory, and the task that keeps them current.
//!
//! ```text
//! task            1. read META and the newest HEAD    -> block 500, at sequence 105
//!                 2. load block 500, hold it as the head
//!                 3. subscribe to HEAD rows from 106     no write between 1 and 3 is missed
//!                       |
//!      +--------------> wait <-----------------------------------+
//!      |                |  event: HEAD 501 in write 109          |
//!      |                v                                        |
//!      |          4. load all rows of 501, from a replica >= 109 |
//!      |          5. check them                                  |
//!      |          6. add 501 to recent blocks                    |
//!      |          7. hold 501 as the head                        |
//!      |          8. tell WebSocket clients ---------------------+
//!      |
//!      +-- from 1 again: the stream ends or fails, its cursor is evicted, a read or check fails,
//!          or the poll was first to load a block
//! ```
//!
//! A stream cannot tell that it stalled, so a poll runs beside all of these steps. Every poll
//! interval it reads the newest `HEAD`. If that block is not the head yet, the poll loads and
//! installs it too, whatever the stream is waiting for. If the poll is first, the stream is opened
//! again. A poll that fails changes nothing, and is made again an interval later.
//!
//! The order keeps every request on one published block:
//!
//! - A request copies the head once. A later head does not reach it.
//! - Block 501 is loaded only after its `HEAD` row was seen, and is in memory (6), if memory keeps
//!   it, before it is held as the head (7). Requests at 500 ignore it.
//! - The head carries write 109. Every read of a request at 501 requires a replica that has it.
//! - Clients hear of 501 (8) when requests already answer at it (7).
//!
//! # Who owns what
//!
//! ```text
//! state            changed by                             rule
//! head             the task, `RpcServer::notify_block`    only while the task runs, never backwards
//! first block      whoever reads the lowest `HEAD`        once, before any head is held
//! state at a head  requests at that head                 what the Store returned, until it is full
//! recent blocks    the same, backfill, and start-up       published blocks only
//! next to tell     whoever has that block                 under a lock, in order, each block once
//! ```
//!
//! When the head skips blocks, the newest is loaded first. A second loop then loads the skipped ones
//! in order for WebSocket clients, and for them reads a head that is too large for memory whole. It
//! reads at one head until all blocks up to it are sent, so a replica that always trails the newest
//! head holds it up only for as long as it trails. A third one loads the blocks before the first head
//! once.
//!
//! When the task ends, the head is dropped, so readers that outlive the server look it up again.

use crate::{
    blocks::{Loaded, MAX_KEPT_ROWS},
    metrics::Lookups,
    reader::{ReadError, Reader, Snapshot},
    recent::{Block, Recent},
    schema::{self, Malformed},
    state::StateMap,
    types::{HeaderRecord, TxLocation},
};
use alloy_primitives::B256;
use parking_lot::Mutex;
use std::{
    fmt,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    sync::{broadcast, watch, Notify},
    task::yield_now,
    time::{sleep, Instant},
};

/// Blocks a slow WebSocket client may fall behind before it is disconnected.
const FEED_CAPACITY: usize = 256;

/// Most blocks loaded from before the first head, and for a gap that nobody waits for. This is the
/// longest fee history.
const MAX_WARM_BLOCKS: u64 = 1_024;

/// Hashes of older blocks that the `BLOCKHASH` opcode can read.
const BLOCKHASH_WINDOW: u64 = 256;

/// First wait before trying again. Doubles while each try ends within the longest wait.
const FIRST_RETRY: Duration = Duration::from_millis(50);

/// Longest wait before trying again, unless the poll interval is shorter.
const MAX_RETRY: Duration = Duration::from_secs(2);

/// A published block that requests answer at.
#[derive(Debug)]
pub(crate) struct Head {
    pub(crate) number: u64,
    /// The first available block, which is the lowest published one.
    pub(crate) first: u64,
    pub(crate) hash: B256,
    /// A Store sequence that includes the block's `HEAD` row.
    pub(crate) sequence: u64,
    /// `None` if the head was looked up for one request, which may not need it.
    pub(crate) header: Option<HeaderRecord>,
    /// Accounts and slots that requests at this head have read. Empty at first, and gone with it.
    pub(crate) state: Arc<StateMap>,
}

#[derive(Debug, Default)]
struct Held {
    /// Whether a head task runs. Without one, nothing would replace a held head.
    following: bool,
    head: Option<Arc<Head>>,
    /// Highest block that clients may know of from a time without a held head. A request answered
    /// at it, a task held it when it ended, or it was installed without a task.
    served: Option<u64>,
    /// When the head last moved, or the Store last had no newer one.
    confirmed: Option<Instant>,
}

/// The head and recent blocks of the clones of one reader.
pub(crate) struct Memory {
    held: watch::Sender<Held>,
    /// Lowest published block. No block is ever published below it, so it never changes.
    first: OnceLock<u64>,
    recent: Mutex<Recent>,
    lookups: Lookups,
}

impl fmt::Debug for Memory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Memory").finish_non_exhaustive()
    }
}

impl Memory {
    /// Keeps recent blocks up to `limit` bytes.
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            held: watch::Sender::default(),
            first: OnceLock::new(),
            recent: Mutex::new(Recent::new(limit)),
            lookups: Lookups::default(),
        }
    }

    /// Changes the held state without waking those that wait for a head.
    fn update<T>(&self, change: impl FnOnce(&mut Held) -> T) -> Option<T> {
        let mut result = None;
        self.held.send_if_modified(|held| {
            result = Some(change(held));
            false
        });
        result
    }

    /// Lets a head be held until the guard is dropped.
    fn follow(self: &Arc<Self>) -> Following {
        self.update(|held| held.following = true);
        Following(Arc::clone(self))
    }

    /// The first available block, if it is known.
    pub(crate) fn first(&self) -> Option<u64> {
        self.first.get().copied()
    }

    /// Remembers the lowest published block, unless it is known. Returns the known one.
    pub(crate) fn learn_first(&self, lowest: u64) -> u64 {
        *self.first.get_or_init(|| lowest)
    }

    /// The held head.
    pub(crate) fn head(&self) -> Option<Arc<Head>> {
        self.held.borrow().head.clone()
    }

    /// The held head, and when it last moved or the Store last had no newer one.
    pub(crate) fn confirmed(&self) -> Option<(Arc<Head>, Instant)> {
        let held = self.held.borrow();
        Some((held.head.clone()?, held.confirmed?))
    }

    /// Reads that rows of recent blocks may answer.
    pub(crate) const fn lookups(&self) -> &Lookups {
        &self.lookups
    }

    /// Picks the head for a request that looked one up because none was held: the held one, if there
    /// is one by now.
    ///
    /// Remembers it, so that a head held later is not older.
    pub(crate) fn settle(&self, found: Option<Head>) -> Option<Arc<Head>> {
        self.update(|held| {
            let head = held.head.clone().or_else(|| found.map(Arc::new));
            held.served = held.served.max(head.as_ref().map(|head| head.number));
            head
        })?
    }

    /// Holds the head that `head` makes of block `number` and the first available one, if a task
    /// runs, the first block is known, and the head is newer than the held one and no older than any
    /// block that clients may know of. Returns whether it does. The block must be in memory already,
    /// unless it cannot be kept.
    ///
    /// Whether the first block is known is checked under the same lock as the held head. Otherwise a
    /// task could learn it and hold an older head between the check and the record of this block.
    ///
    /// Calls `then` if it does, before any other head can be held.
    fn hold(&self, number: u64, head: impl FnOnce(u64) -> Head, then: impl FnOnce()) -> bool {
        self.held.send_if_modified(|held| {
            let Some(first) = self.first().filter(|_| held.following) else {
                // Clients are told of the block all the same.
                held.served = held.served.max(Some(number));
                return false;
            };
            let newer = held.head.as_ref().is_none_or(|old| old.number < number);
            if !newer || held.served > Some(number) {
                return false;
            }
            held.head = Some(Arc::new(head(first)));
            held.confirmed = Some(Instant::now());
            then();
            true
        })
    }

    /// Records that the Store, asked at `asked`, had no newer head than the held one.
    fn confirm(&self, asked: Instant) {
        self.update(|held| held.confirmed = held.confirmed.max(Some(asked)));
    }

    /// Waits until a head is held.
    async fn first_head(&self) -> Option<Arc<Head>> {
        let mut held = self.held.subscribe();
        let held = held.wait_for(|held| held.head.is_some()).await.ok()?;
        held.head.clone()
    }

    /// Adds a published block. Returns whether it is held now.
    fn keep(&self, block: Arc<Block>) -> bool {
        self.recent.lock().insert(block)
    }

    /// Block `number`. Like in every lookup here, `None` does not mean that it is not published,
    /// and the block may be above the head of the request that asks.
    pub(crate) fn block(&self, number: u64) -> Option<Arc<Block>> {
        self.recent.lock().block(number).cloned()
    }

    /// Blocks `from..=to`, if all of them are here.
    pub(crate) fn blocks(&self, from: u64, to: u64) -> Option<Vec<Arc<Block>>> {
        self.recent.lock().range(from, to)
    }

    /// Number of the block with `hash`.
    pub(crate) fn number(&self, hash: &B256) -> Option<u64> {
        self.recent.lock().number(hash)
    }

    /// Place of the transaction with `hash`.
    pub(crate) fn transaction(&self, hash: &B256) -> Option<TxLocation> {
        self.recent.lock().transaction(hash)
    }
}

/// Permission to hold a head. Dropped with the task, however it ends.
#[derive(Debug)]
struct Following(Arc<Memory>);

impl Drop for Following {
    fn drop(&mut self) {
        self.0.update(|held| {
            held.following = false;
            let last = held.head.take().map(|head| head.number);
            held.served = held.served.max(last);
        });
    }
}

/// Published blocks for WebSocket clients, in order and each one once.
///
/// It starts after the first head that is held, so a client that sees a head hears of every block
/// after it. Before that, it starts with block 0 if the chain is found to have no blocks, or with
/// the first block that is installed without being held.
#[derive(Debug)]
pub(crate) struct Feed {
    blocks: broadcast::Sender<Arc<Block>>,
    /// Number of the next block to send. `None` until the first block is known.
    next: Mutex<Option<u64>>,
    /// Wakes those that wait for the feed to start.
    started: Notify,
    /// Wakes the backfill when it may have a block to send: one that the head went past, or a head
    /// that is too large for memory.
    behind: Notify,
}

impl Default for Feed {
    fn default() -> Self {
        Self {
            blocks: broadcast::Sender::new(FEED_CAPACITY),
            next: Mutex::new(None),
            started: Notify::new(),
            behind: Notify::new(),
        }
    }
}

impl Feed {
    /// Blocks sent from now on.
    pub(crate) fn subscribe(&self) -> broadcast::Receiver<Arc<Block>> {
        self.blocks.subscribe()
    }

    /// Waits until the feed has started. Whoever subscribes after that hears of every block that is
    /// published later.
    pub(crate) async fn started(&self) {
        let started = self.started.notified();
        tokio::pin!(started);
        // A start between the check and the wait still wakes this.
        started.as_mut().enable();
        if self.next.lock().is_none() {
            started.await;
        }
    }

    /// Starts with block `next`, unless the feed has started.
    fn start(&self, next: u64) {
        self.next.lock().get_or_insert_with(|| {
            self.started.notify_waiters();
            next
        });
    }

    /// Sends a block that requests can already see, if it is the next one. If blocks before it are
    /// missing, leaves it to the backfill. A feed that has not started starts with this block.
    fn publish(&self, block: Arc<Block>) {
        let number = block.number();
        let mut next = self.next.lock();
        let due = *next.get_or_insert_with(|| {
            self.started.notify_waiters();
            number
        });
        if due == number {
            *next = Some(number.saturating_add(1));
            // Fails if nobody listens.
            let _ = self.blocks.send(block);
        } else if due < number {
            self.behind.notify_one();
        }
    }

    /// Goes past block `number` without sending it.
    fn skip(&self, number: u64) {
        let mut next = self.next.lock();
        if *next == Some(number) {
            *next = Some(number.saturating_add(1));
        }
    }

    fn has_listeners(&self) -> bool {
        self.blocks.receiver_count() > 0
    }

    /// The next block to send, if it is published at `head`. A feed that started before the chain had
    /// a block goes on with the `first` one.
    ///
    /// Without listeners, the feed gives up on old blocks. One that subscribes meanwhile expects
    /// only blocks above the head at that time, which is not below `head`.
    fn missing(&self, first: u64, head: u64) -> Option<u64> {
        let mut next = self.next.lock();
        let mut oldest = first;
        if !self.has_listeners() {
            oldest = oldest.max(head.saturating_sub(MAX_WARM_BLOCKS));
        }
        *next = next.map(|next| next.max(oldest));
        next.filter(|next| *next <= head)
    }
}

/// Makes a published block the head, then sends it to WebSocket clients. Returns whether it became
/// the head, which a block that is not newer does not.
///
/// It does not become the head either while the first available block is not known. The lookup of a
/// request finds both then.
///
/// `sequence` is a Store sequence that includes its `HEAD` row.
pub(crate) fn install(reader: &Reader, feed: &Feed, sequence: u64, loaded: Loaded) -> bool {
    let (header, block) = match loaded {
        Loaded::Whole(block) => (block.header().clone(), Some(block)),
        Loaded::Large(header) => (*header, None),
    };
    // A later lookup must not find an older head.
    reader.advance_min_sequence(sequence);
    let memory = reader.memory();
    if let Some(block) = &block {
        memory.keep(Arc::clone(block));
    }
    let number = header.number();
    reader.cache_hash(number, header.hash);
    if number == 0 {
        memory.learn_first(0);
    }
    let head = |first| Head {
        number,
        first,
        hash: header.hash,
        sequence,
        header: Some(header),
        state: Arc::default(),
    };
    // The first head that is held is not news. Every block after it is.
    let held = memory.hold(number, head, || feed.start(number.saturating_add(1)));
    match block {
        Some(block) => feed.publish(block),
        // The backfill reads the block whole to send it, which only a listener needs. A feed that
        // has not started starts with this block.
        None => {
            feed.start(number);
            if !feed.has_listeners() {
                feed.skip(number);
            }
            feed.behind.notify_one();
        }
    }
    held
}

/// The task that keeps a reader's memory at the published head.
#[derive(Debug)]
pub(crate) struct Follower {
    reader: Reader,
    feed: Arc<Feed>,
    /// How often the newest head is looked up beside the stream.
    poll: Duration,
    _following: Following,
}

impl Follower {
    pub(crate) fn new(reader: Reader, feed: Arc<Feed>, poll: Duration) -> Self {
        let following = reader.memory().follow();
        Self {
            reader,
            feed,
            poll: poll.max(FIRST_RETRY),
            _following: following,
        }
    }

    /// Runs until dropped.
    pub(crate) async fn run(self) {
        tokio::join!(self.follow(), self.backfill(), self.warm());
    }

    /// Longest wait before trying again.
    fn longest_retry(&self) -> Duration {
        MAX_RETRY.min(self.poll)
    }

    /// The wait after `delay`, if the next try ends at once too.
    fn next_retry(&self, delay: Duration) -> Duration {
        delay.saturating_mul(2).min(self.longest_retry())
    }

    async fn follow(&self) {
        let mut delay = FIRST_RETRY;
        loop {
            let started = Instant::now();
            if let Err(err) = Box::pin(self.follow_once()).await {
                tracing::warn!(%err, "cannot follow the published head; will retry");
            }
            // A run that lasted longer than the longest wait starts over.
            if started.elapsed() > self.longest_retry() {
                delay = FIRST_RETRY;
            }
            sleep(delay).await;
            delay = self.next_retry(delay);
        }
    }

    /// Follows the stream until it has to be opened again. The poll runs beside every step of it,
    /// so a read of the stream that gets no answer holds the head back only until the poll has
    /// loaded it.
    async fn follow_once(&self) -> Result<(), ReadError> {
        tokio::select! {
            ended = self.stream() => ended,
            () = self.poll() => Ok(()),
        }
    }

    /// Looks up the head and installs it, then the newest head of each later write. Returns when
    /// the stream ends.
    async fn stream(&self) -> Result<(), ReadError> {
        let asked = Instant::now();
        let (sequence, newest) = self.look_up().await?;
        if let Some(head) = newest {
            self.advance(head).await?;
        }
        self.reader.memory().confirm(asked);

        let store = self.reader.prefixed_store().stream();
        let since = sequence.saturating_add(1);
        let mut stream = store.subscribe(schema::heads(), Some(since)).await?;
        while let Some(batch) = stream.next().await? {
            let mut newest = None;
            let mut lowest = u64::MAX;
            for row in &batch.entries {
                let number = schema::decode_head_height(&row.key)?;
                newest = newest.max(Some((number, &row.value)));
                lowest = lowest.min(number);
            }
            let (number, hash) = newest.ok_or_else(|| Malformed("a write without rows".into()))?;
            let head = Head {
                number,
                // If it is not known, the lookup found no block, and this is the first write of any.
                first: self.reader.memory().learn_first(lowest),
                hash: schema::decode_hash(hash, "block hash")?,
                sequence: batch.sequence_number,
                header: None,
                state: Arc::default(),
            };
            // A lookup made from now on must not find an older head, and take it for the newest.
            self.reader.advance_min_sequence(head.sequence);
            self.advance(head).await?;
        }
        Ok(())
    }

    /// Checks the head every poll interval. Returns once it was first to install one, so that
    /// the stream, which should have been, is opened again.
    ///
    /// A check that fails is made again an interval later. It does not end a stream that may
    /// still work.
    async fn poll(&self) {
        loop {
            sleep(self.poll).await;
            match self.check().await {
                Ok(true) => {
                    tracing::debug!("the head stream is behind the store; opening it again");
                    return;
                }
                Ok(false) => {}
                Err(err) => tracing::warn!(%err, "cannot check the published head; will retry"),
            }
        }
    }

    /// Reads the newest head, and the sequence it was read at. If no block is published yet,
    /// clients hear of every block from the first on.
    async fn look_up(&self) -> Result<(u64, Option<Head>), ReadError> {
        let (sequence, newest) = self.reader.look_up_head().await?;
        if newest.is_none() {
            self.feed.start(0);
        }
        Ok((sequence, newest))
    }

    /// Reads the newest head, and installs it if the stream has not. Returns whether it did.
    async fn check(&self) -> Result<bool, ReadError> {
        let asked = Instant::now();
        let (_, newest) = self.look_up().await?;
        // The stream may be loading the same block. The copy that is ready first is installed.
        if let Some(newest) = newest {
            if self.advance(newest).await? {
                return Ok(true);
            }
        }
        self.reader.memory().confirm(asked);
        Ok(false)
    }

    /// Loads the block of `head` and installs it, unless the held head is as new. Returns whether
    /// it became the head.
    async fn advance(&self, head: Head) -> Result<bool, ReadError> {
        let held = self.reader.memory().head();
        if held.is_some_and(|held| held.number >= head.number) {
            return Ok(false);
        }
        let (sequence, at) = (head.sequence, (&head).into());
        let snapshot = Snapshot::new(&self.reader, Arc::new(head));
        let loaded = snapshot.load(at, MAX_KEPT_ROWS).await?;
        Ok(install(&self.reader, &self.feed, sequence, loaded))
    }

    /// Sends the blocks that the head did not send itself, in order: those it went past, and a head
    /// that is too large for memory.
    async fn backfill(&self) {
        let mut delay = FIRST_RETRY;
        loop {
            self.feed.behind.notified().await;
            let mut kept: Option<Arc<Head>> = None;
            while let Some(newest) = self.reader.memory().head() {
                let Some(number) = self.feed.missing(newest.first, newest.number) else {
                    break;
                };
                // A replica that always trails never has the write of the newest head. It gets to
                // that of one head, which stays until all blocks up to it are sent:
                //
                //     to send            7     7     7     8 .. 20     21
                //     newest head        20    21    22    22          22
                //     read at            20    20    20    20          22
                //     replica has it     no    no    yes   yes         no, and so on
                let head = kept.take().filter(|head| head.number >= number);
                let head = kept.insert(head.unwrap_or(newest));
                match self.send(Arc::clone(head), number).await {
                    Ok(()) => delay = FIRST_RETRY,
                    Err(err) => {
                        tracing::warn!(%err, number, "cannot load a block to announce; will retry");
                        sleep(delay).await;
                        delay = self.next_retry(delay);
                    }
                }
                // Blocks from memory take no wait. Sent in one run, they would overrun the feed
                // before a client can take the first.
                yield_now().await;
            }
        }
    }

    /// Sends block `number`, which is published at `head`.
    async fn send(&self, head: Arc<Head>, number: u64) -> Result<(), ReadError> {
        let memory = self.reader.memory();
        if let Some(block) = memory.block(number) {
            self.feed.publish(block);
            return Ok(());
        }
        // A block that is too large for memory is read whole only if somebody listens.
        let most = if self.feed.has_listeners() {
            usize::MAX
        } else {
            MAX_KEPT_ROWS
        };
        let snapshot = Snapshot::new(&self.reader, head);
        match snapshot.load(number.into(), most).await? {
            Loaded::Whole(block) => {
                memory.keep(Arc::clone(&block));
                self.feed.publish(block);
            }
            Loaded::Large(_) => self.feed.skip(number),
        }
        Ok(())
    }

    /// Loads what requests at the first head need from before it: at most 1,024 blocks, down to
    /// the first available one, or the first one that memory does not keep. A block that cannot be
    /// read is left to the Store.
    async fn warm(&self) {
        let Some(head) = self.reader.memory().first_head().await else {
            return;
        };
        let newest = head.number;
        let oldest = |count| newest.saturating_sub(count).max(head.first);
        let (hashes, blocks) = (oldest(BLOCKHASH_WINDOW), oldest(MAX_WARM_BLOCKS));
        let snapshot = Snapshot::new(&self.reader, head);
        let hashes: Vec<_> = (hashes..newest).collect();
        if let Err(err) = snapshot.block_hashes(&hashes).await {
            tracing::debug!(%err, "cannot load recent block hashes");
        }
        for number in (blocks..newest).rev() {
            match snapshot.load(number.into(), MAX_KEPT_ROWS).await {
                Ok(Loaded::Whole(block)) => {
                    if !self.reader.memory().keep(block) {
                        return;
                    }
                }
                Ok(Loaded::Large(_)) => return,
                Err(err) => {
                    tracing::debug!(%err, number, "cannot load a recent block");
                    sleep(FIRST_RETRY).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        execution::{ForkSchedule, StandardEvmRules},
        prepared::PreparedBlock,
        types::{BlockRecord, ChainIdentity, StateDiff},
    };
    use alloy_consensus::Header;
    use buffa::Message as _;
    use bytes::Bytes;
    use exoware_sdk::{
        proto::{
            common::Entry,
            query::{Detail, RangeManyFrame, RangeManyRequest, RangeManyResult},
        },
        transport::{BoxFuture, ClientBody, ClientTransport, Request, Response},
        ConnectError, Key, RetryConfig, StoreClient,
    };
    use http::header::CONTENT_TYPE;
    use http_body_util::{BodyExt as _, Full};
    use std::{collections::BTreeMap, future::pending};
    use tokio::{
        sync::broadcast::{error::TryRecvError, Receiver},
        time::sleep_until,
    };

    fn head(number: u64) -> Head {
        Head {
            number,
            first: 0,
            hash: B256::with_last_byte(number as u8),
            sequence: number,
            header: None,
            state: Arc::default(),
        }
    }

    fn prepared(number: u64) -> PreparedBlock {
        let header = Header {
            number,
            ..Header::default()
        };
        let block = BlockRecord::new(header, vec![], vec![], vec![]);
        let rules = StandardEvmRules::new(1, ForkSchedule::osaka());
        PreparedBlock::ethereum(&block, &StateDiff::default(), &rules).unwrap()
    }

    fn block(number: u64) -> Arc<Block> {
        Arc::new(Block::prepared(&prepared(number)).unwrap())
    }

    /// A Store to which write `n` adds block `n`. Its only replica shows each write some time later.
    #[derive(Clone)]
    struct Trailing {
        rows: Arc<BTreeMap<Key, Bytes>>,
        started: Instant,
    }

    impl Trailing {
        /// Time between two writes.
        const WRITE: Duration = Duration::from_millis(100);
        /// Time from a write until the replica shows it.
        const LAG: Duration = Duration::from_secs(1);

        fn new(chain: ChainIdentity, blocks: u64) -> Self {
            let mut rows = BTreeMap::from([(schema::meta_chain(), schema::chain_value(chain))]);
            for block in (1..=blocks).map(prepared) {
                rows.extend(block.rows().iter().cloned());
                let hash = Bytes::copy_from_slice(block.hash().as_slice());
                rows.insert(schema::head(block.number()), hash);
            }
            Self {
                rows: Arc::new(rows),
                started: Instant::now(),
            }
        }

        /// When write `number` is made.
        fn written(&self, number: u64) -> Instant {
            self.started + Self::WRITE * number as u32
        }

        fn answer(&self, body: &[u8]) -> Result<Response<Full<Bytes>>, ConnectError> {
            // Flags and a length come before the message.
            let request = RangeManyRequest::decode_from_slice(&body[5..]).unwrap();
            let sequence = request.min_sequence_number.expect("the load names a write");
            if (self.written(sequence) + Self::LAG) > Instant::now() {
                return Err(ConnectError::aborted("the replica lags"));
            }
            let results = (0u32..).zip(request.ranges).map(|(range_index, range)| {
                let limit = range.limit.map_or(usize::MAX, |limit| limit as usize);
                let rows = self.rows.range(range.start..=range.end).take(limit);
                let entries = rows.map(|(key, value)| Entry {
                    key: key.clone(),
                    value: value.clone(),
                    ..Entry::default()
                });
                RangeManyResult {
                    range_index,
                    entries: entries.collect(),
                    ..RangeManyResult::default()
                }
            });
            let detail = Detail {
                sequence_number: sequence,
                ..Detail::default()
            };
            let frame = RangeManyFrame {
                results: results.collect(),
                detail: detail.into(),
                ..RangeManyFrame::default()
            };
            let mut reply = Vec::new();
            for (flags, message) in [(0, frame.encode_to_vec()), (2, b"{}".to_vec())] {
                reply.push(flags);
                reply.extend((message.len() as u32).to_be_bytes());
                reply.extend(message);
            }
            let reply = Response::builder()
                .header(CONTENT_TYPE, "application/connect+proto")
                .body(Full::new(reply.into()));
            Ok(reply.unwrap())
        }
    }

    impl ClientTransport for Trailing {
        type ResponseBody = Full<Bytes>;
        type Error = ConnectError;

        fn send(
            &self,
            request: Request<ClientBody>,
        ) -> BoxFuture<'static, Result<Response<Full<Bytes>>, ConnectError>> {
            let store = self.clone();
            Box::pin(async move {
                let body = request.into_body().collect().await?.to_bytes();
                store.answer(&body)
            })
        }
    }

    fn held(memory: &Memory) -> Option<u64> {
        memory.head().map(|head| head.number)
    }

    fn hold(memory: &Memory, number: u64) -> bool {
        let head = |first| Head {
            first,
            ..head(number)
        };
        memory.hold(number, head, || ())
    }

    #[test]
    fn the_head_never_goes_back() {
        let memory = Arc::new(Memory::new(0));
        memory.learn_first(0);
        // Nothing would replace it. Clients may still know of the block.
        hold(&memory, 3);
        assert_eq!(held(&memory), None);
        let following = memory.follow();
        hold(&memory, 2);
        assert_eq!(held(&memory), None);

        // A request answered at block 5 before the task held a head.
        assert_eq!(memory.settle(Some(head(5))).unwrap().number, 5);
        hold(&memory, 4);
        assert_eq!(held(&memory), None);
        hold(&memory, 5);
        assert_eq!(held(&memory), Some(5));
        for (number, expected) in [(7, 7), (6, 7), (7, 7), (8, 8)] {
            hold(&memory, number);
            assert_eq!(held(&memory), Some(expected));
        }
        // A lookup that began before a head was held uses the held one.
        assert_eq!(memory.settle(Some(head(9))).unwrap().number, 8);
        assert_eq!(memory.settle(None).unwrap().number, 8);

        // The next task starts no lower than the last one ended.
        drop(following);
        assert_eq!(held(&memory), None);
        let _following = memory.follow();
        hold(&memory, 7);
        assert_eq!(held(&memory), None);
        hold(&memory, 8);
        assert_eq!(held(&memory), Some(8));
    }

    /// A block that comes before the first one is known is not held. Clients may still know of it, so
    /// no older head is held once the first block is known.
    #[test]
    fn no_head_is_held_before_the_first_block_is_known() {
        let memory = Arc::new(Memory::new(0));
        let _following = memory.follow();
        hold(&memory, 6);
        assert_eq!(held(&memory), None);
        memory.learn_first(2);
        hold(&memory, 5);
        assert_eq!(held(&memory), None);
        hold(&memory, 6);
        let head = memory.head().unwrap();
        assert_eq!((head.number, head.first), (6, 2));
    }

    /// The blocks above the head of a request are in memory as soon as they are published.
    #[tokio::test]
    async fn requests_ignore_blocks_above_their_head() {
        // Nothing listens there, so a read of the Store would fail.
        let store = StoreClient::with_retry_config("http://127.0.0.1:1", RetryConfig::disabled());
        let chain = ChainIdentity::new(1, B256::ZERO);
        let reader = Reader::from_store(store.unprefixed(), chain).with_memory(usize::MAX);
        for number in 1..=3 {
            reader.memory().keep(block(number));
            reader.cache_hash(number, block(number).hash());
        }
        let at = |number| {
            let head = Head {
                hash: block(number).hash(),
                ..head(number)
            };
            Snapshot::new(&reader, Arc::new(head))
        };
        let (second, third) = (at(2), at(3));
        let hash = block(3).hash();

        assert!(third.header(3.into()).await.unwrap().is_some());
        assert_eq!(second.header(3.into()).await.unwrap(), None);
        assert_eq!(third.block_hash(3).await.unwrap(), Some(hash));
        assert_eq!(second.block_hash(3).await.unwrap(), None);
        assert_eq!(third.recent_blocks(1, 3).unwrap().len(), 3);
        assert!(second.recent_blocks(1, 3).is_none());
        // The lookup goes on to the Store, which knows older blocks.
        assert!(third.find_block(hash).await.unwrap().is_some());
        assert!(second.find_block(hash).await.is_err());
        assert!(second.at(3).is_err());
    }

    fn received(blocks: &mut Receiver<Arc<Block>>) -> Vec<u64> {
        let mut numbers = Vec::new();
        loop {
            match blocks.try_recv() {
                Ok(block) => numbers.push(block.number()),
                Err(TryRecvError::Empty) => return numbers,
                Err(err) => panic!("{err}"),
            }
        }
    }

    /// A client that sees a head hears of every block after it, whoever installed that head.
    #[test]
    fn the_feed_starts_after_the_first_held_head() {
        // Nothing listens there, and nothing is read.
        let store = StoreClient::with_retry_config("http://127.0.0.1:1", RetryConfig::disabled());
        let chain = ChainIdentity::new(1, B256::ZERO);
        let reader = Reader::from_store(store.unprefixed(), chain).with_memory(usize::MAX);
        reader.memory().learn_first(0);
        let feed = Feed::default();
        let _following = reader.memory().follow();
        let mut blocks = feed.subscribe();
        let held = |number| install(&reader, &feed, 0, Loaded::Whole(block(number)));

        // The first head is not news. A block that is no newer changes nothing.
        assert!(held(10));
        assert!(held(11));
        assert!(!held(10));
        assert!(held(12));
        assert_eq!(received(&mut blocks), [11, 12]);
    }

    /// A head that is too large for memory starts the feed like any other block.
    #[test]
    fn a_large_head_starts_the_feed() {
        let store = StoreClient::with_retry_config("http://127.0.0.1:1", RetryConfig::disabled());
        let chain = ChainIdentity::new(1, B256::ZERO);
        let reader = Reader::from_store(store.unprefixed(), chain).with_memory(usize::MAX);
        let feed = Feed::default();
        // No task holds it, and nobody listens.
        let large = Loaded::Large(Box::new(block(5).header().clone()));
        assert!(!install(&reader, &feed, 0, large));
        assert_eq!(feed.missing(0, 9), Some(6));
    }

    #[test]
    fn the_feed_sends_each_block_once_and_in_order() {
        let feed = Feed::default();
        let mut blocks = feed.subscribe();
        feed.start(3);
        feed.start(9);
        for number in [2, 3, 3, 5, 4, 4, 5, 3] {
            feed.publish(block(number));
        }
        assert_eq!(received(&mut blocks), [3, 4, 5]);
        assert_eq!(feed.missing(0, 5), None);
        assert_eq!(feed.missing(0, 8), Some(6));
        // Only the next block can be skipped.
        feed.skip(7);
        assert_eq!(feed.missing(0, 8), Some(6));
        feed.skip(6);
        assert_eq!(feed.missing(0, 8), Some(7));
    }

    /// Blocks in memory need no request, but are not sent in one run that no client could follow.
    #[tokio::test]
    async fn the_backfill_does_not_outrun_a_client() {
        // Nothing listens there, and nothing is read.
        let store = StoreClient::with_retry_config("http://127.0.0.1:1", RetryConfig::disabled());
        let chain = ChainIdentity::new(1, B256::ZERO);
        let reader = Reader::from_store(store.unprefixed(), chain).with_memory(usize::MAX);
        let feed = Arc::new(Feed::default());
        let follower = Follower::new(reader.clone(), Arc::clone(&feed), Duration::MAX);
        let last = FEED_CAPACITY as u64 + 1;
        for number in 1..=last {
            reader.memory().keep(block(number));
        }
        reader.memory().learn_first(0);
        hold(reader.memory(), last);
        feed.start(1);
        let mut blocks = feed.subscribe();
        feed.behind.notify_one();

        let receive = async {
            for number in 1..=last {
                assert_eq!(blocks.recv().await.unwrap().number(), number);
            }
        };
        tokio::select! {
            () = follower.backfill() => unreachable!(),
            () = receive => {}
        }
    }

    /// This process publishes blocks faster than the replica shows them, and has told the server of
    /// all but the first. Without memory, that one and all that the head went past have to be read.
    #[tokio::test(start_paused = true)]
    async fn clients_hear_of_skipped_blocks_from_a_replica_that_trails() {
        const BLOCKS: u64 = 100;
        let chain = ChainIdentity::new(1, B256::ZERO);
        let store = Trailing::new(chain, BLOCKS);
        let client = StoreClient::builder()
            .url("http://127.0.0.1:1")
            .client_transport(store.clone())
            .retry_config(RetryConfig::disabled())
            .build()
            .unwrap();
        let reader = Reader::from_store(client.unprefixed(), chain).with_memory(0);
        reader.memory().learn_first(1);
        let feed = Arc::new(Feed::default());
        feed.start(1);
        let mut blocks = feed.subscribe();
        let follower = Follower::new(reader.clone(), Arc::clone(&feed), Duration::MAX);

        let publish = async {
            for number in 2..=BLOCKS {
                sleep_until(store.written(number)).await;
                assert!(install(
                    &reader,
                    &feed,
                    number,
                    Loaded::Whole(block(number))
                ));
            }
            pending::<()>().await;
        };
        // A load succeeds at most 1.55 s after its first try, given the lag and the waits between
        // tries. A block waits for one round of loads before its own.
        let longest = Duration::from_millis(3_100) + Trailing::WRITE;
        let receive = async {
            for number in 1..=BLOCKS {
                assert_eq!(blocks.recv().await.unwrap().number(), number);
                assert!(held(reader.memory()) >= Some(number));
                let late = store.written(number).elapsed();
                assert!(late <= longest, "block {number} after {late:?}");
            }
        };
        tokio::select! {
            () = follower.backfill() => unreachable!(),
            () = publish => unreachable!(),
            () = receive => {}
        }
    }

    #[test]
    fn a_long_gap_is_loaded_only_for_listeners() {
        let feed = Feed::default();
        feed.start(1);
        let blocks = feed.subscribe();
        assert_eq!(feed.missing(0, 10_000), Some(1));
        drop(blocks);
        assert_eq!(feed.missing(0, 10_000), Some(10_000 - MAX_WARM_BLOCKS));
    }
}
