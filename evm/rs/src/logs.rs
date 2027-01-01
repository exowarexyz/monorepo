//! Log queries.
//!
//! `LOG_ADDRESS` rows hold whole logs, in chain order for each contract. `LOG_TOPIC` rows list where
//! in them the logs with a topic are. The Store limits a range by rows, and says that a range is
//! complete only when the whole reply ends. So a query with several constraints first reads the
//! start of each range, with few rows for those whose rows are large:
//!
//! ```text
//! filter                first                   then                  then
//! few blocks, in memory -
//! addresses             their rows
//! nothing               every RECEIPTS row
//! one topic             its list                rows it names
//! more than one         start of each range
//!   all addresses fit     -> filter them
//!   a topic list fits     -> join the lists     rows they name
//!   nothing fits          -> the shortest is
//!     the addresses                             rest of their rows
//!     a topic list                              rest of the list      rows it names
//! ```
//!
//! Each step is one request, except that several read the rows that lists name if there are many, a
//! few at once. The rows of addresses alone, and those of receipts, are read as a few ranges of
//! blocks in one request. Both arrive in any order.
//!
//! A log is left out only because a complete list does not have it, or because the log itself does
//! not match. A list that was cut says nothing about the logs after the cut.
//!
//! All paths collect logs in the same way, so the limits on results, bytes, and shared memory are
//! the same for all of them.

use crate::{
    blocks::{BlockRef, MinedReceipt},
    reader::{spans, LogLimits, ReadError, Reader, Snapshot, SPANS},
    recent::Block,
    rows::{AddressLogs, TopicLogs},
    rpc::limits::{ClientKey, Exhausted, Held, PerClient},
    schema::{self, Key, Malformed},
    types::log_json_bytes,
};
use alloy_primitives::{Address, Bytes, Log as PrimitiveLog, B256};
use alloy_rpc_types_eth::{Filter, Log};
use commonware_codec::DecodeExt as _;
use exoware_sdk::{limits::MAX_RANGE_MANY_RANGES, RangeManyRange, RangeMode};
use foldhash::{HashMap, HashMapExt as _};
use std::{
    collections::hash_map::Entry,
    mem::{size_of, size_of_val},
    slice,
    sync::Arc,
};
use tokio::time::Instant;

/// Default maximum logs returned by one `eth_getLogs` query.
pub const MAX_LOG_RESULTS: usize = 10_000;
/// Default maximum estimated JSON bytes returned by one `eth_getLogs` query.
pub const MAX_LOG_BYTES: usize = 25 * 1024 * 1024;
/// Default bytes that all log queries on one [`Reader`] may hold together.
pub const DEFAULT_LOG_MEMORY_BYTES: usize = 64 * 1024 * 1024;
/// Most logs that a query reads in the rows of its addresses, or that the topic list it follows
/// names, to find the ones that match. The rows that a list names are read whole. A query without
/// an address or a topic scans receipts, and each receipt counts too.
pub const MAX_LOG_CANDIDATES: usize = 100_000;

/// Most logs and receipts that a query with an address or a topic filters in memory, about eight
/// blocks of mainnet. It has to decode all of them, and the rows of the Store lead to its logs. So
/// with more, asking the Store is faster.
const MAX_FILTERED: usize = 10_000;

/// Most alternatives for the addresses, or for one topic position, that are looked up. The five of
/// them and the chain marker must fit one request. A filter with more is checked on each log.
const MAX_ALTERNATIVES: usize = (MAX_RANGE_MANY_RANGES - 1) / 5;

/// How much a query reads before it has to decide.
///
/// Rows are for one part of the filter: the addresses, or one topic position. Its alternatives share
/// them, but each gets at least one. Each also gets one more, which tells whether there are more.
#[derive(Clone, Copy, Debug)]
struct Bounds {
    /// Rows of whole logs, about 4 KiB each.
    address_rows: usize,
    /// Rows for topic position 0. It is mostly the event signature, and a common event has hundreds
    /// of logs in every block, so these rows are large.
    event_rows: usize,
    /// The same for a filter with addresses, whose rows are more likely to be the ones that fit.
    event_rows_with_address: usize,
    /// Rows for each other topic position. Most topics there are in few logs of a block.
    topic_rows: usize,
    candidates: usize,
    /// See [`MAX_FILTERED`].
    filtered: usize,
}

const BOUNDS: Bounds = Bounds {
    address_rows: 128,
    event_rows: 32,
    event_rows_with_address: 8,
    topic_rows: 1_024,
    candidates: MAX_LOG_CANDIDATES,
    filtered: MAX_FILTERED,
};

/// How a query found its logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plan {
    /// Filtered the receipts of blocks in memory.
    Memory,
    /// Filtered every receipt.
    Receipts,
    /// Read every row of the addresses at once.
    Addresses,
    /// Read the only topic list, then the rows it names.
    List,
    /// Read the start of each range, and all rows of the addresses were there.
    AddressesFit,
    /// Joined the lists that were complete, then read the rows they name.
    Join,
    /// Nothing was complete. Read the rest of the addresses.
    RestOfAddresses,
    /// Nothing was complete. Read the rest of one list, then the rows it names.
    RestOfList,
}

/// Memory that the log queries of one reader share, in bytes. The queries of one client hold at
/// most half of it, so that one client leaves the other half to the others.
#[derive(Clone, Debug)]
pub(crate) struct LogMemory {
    pool: Arc<PerClient>,
    size: usize,
    /// What the queries of one client may hold together.
    share: usize,
}

impl LogMemory {
    pub(crate) fn new(bytes: usize) -> Self {
        let size = bytes.max(1);
        let share = size / 2;
        Self {
            pool: PerClient::new(share, size),
            size,
            share,
        }
    }

    pub(crate) fn used(&self) -> usize {
        self.pool.used()
    }

    /// Most that a query of `client` may ever hold, or one without a client.
    const fn most(&self, client: Option<ClientKey>) -> usize {
        match client {
            Some(_) => self.share,
            None => self.size,
        }
    }
}

/// The logs a query found, within its limits.
///
/// It holds shared memory for them until it is dropped, and for the topic lists read on the way.
#[derive(Debug)]
pub(crate) struct Found {
    logs: Vec<Log>,
    json_bytes: usize,
    limits: LogLimits,
    memory: LogMemory,
    /// Who asked, if it is a client of a server.
    client: Option<ClientKey>,
    held: Option<Held>,
}

impl Found {
    fn new(reader: &Reader, client: Option<ClientKey>) -> Self {
        Self {
            logs: Vec::new(),
            json_bytes: 0,
            limits: reader.log_limits,
            memory: reader.log_memory().clone(),
            client,
            held: None,
        }
    }

    pub(crate) fn logs(&self) -> &[Log] {
        &self.logs
    }

    pub(crate) fn into_logs(self) -> Vec<Log> {
        self.logs
    }

    /// Takes shared memory. Fails for good if the query alone needs more than it may ever hold,
    /// and for now if other queries hold what it needs.
    fn hold(&mut self, bytes: usize) -> Result<(), ReadError> {
        let max = self.memory.most(self.client);
        let held = self.held.as_ref().map_or(0, Held::amount);
        if held.saturating_add(bytes) > max {
            return Err(ReadError::TooManyBytes { max });
        }
        let taken = match &mut self.held {
            Some(held) => held.grow(bytes),
            None => {
                let held = self.memory.pool.hold(self.client, bytes);
                held.map(|held| self.held = Some(held))
            }
        };
        taken.map_err(|cause| {
            let max = match cause {
                Exhausted::Client => max,
                Exhausted::Node | Exhausted::Response(_) => self.memory.size,
            };
            ReadError::InFlight { max }
        })
    }

    /// Gives shared memory back.
    fn release(&mut self, bytes: usize) {
        if let Some(held) = &mut self.held {
            held.shrink(bytes);
        }
    }

    const fn too_many(&self) -> ReadError {
        ReadError::TooManyResults {
            max: self.limits.results,
        }
    }

    /// Adds a log that matches.
    fn add(&mut self, mut log: Log) -> Result<(), ReadError> {
        if self.logs.len() >= self.limits.results {
            return Err(self.too_many());
        }
        self.json_bytes = self.json_bytes.saturating_add(log_json_bytes(&log.inner));
        if self.json_bytes > self.limits.bytes {
            return Err(ReadError::TooManyBytes {
                max: self.limits.bytes,
            });
        }
        self.hold(held_bytes(&log))?;
        // The data is part of a whole frame of the reply, which would stay in memory with it.
        let data = &mut log.inner.data;
        data.data = Bytes::copy_from_slice(&data.data);
        self.logs.push(log);
        Ok(())
    }

    fn add_receipts(
        &mut self,
        filter: &Filter,
        receipts: Vec<MinedReceipt>,
    ) -> Result<(), ReadError> {
        let logs = receipts.into_iter().flat_map(receipt_logs);
        for log in logs.filter(|log| filter.matches(&log.inner)) {
            self.add(log)?;
        }
        Ok(())
    }

    /// Forgets the logs, which will be found again, and gives their memory back. Keeps the memory
    /// of the topic lists.
    fn clear(&mut self) {
        self.release(self.logs.iter().map(held_bytes).sum());
        // Not `clear`, which would keep the buffer.
        self.logs = Vec::new();
        self.json_bytes = 0;
    }

    /// Puts logs that arrived by contract in chain order.
    fn sort(&mut self) {
        self.logs
            .sort_unstable_by_key(|log| (log.block_number, log.log_index));
    }
}

/// Shared memory that a found log takes.
fn held_bytes(log: &Log) -> usize {
    let data = &log.inner.data;
    size_of::<Log>() + size_of_val(data.topics()) + data.data.len()
}

/// The transaction that emitted some logs, and its place in the chain.
pub(crate) struct Emitter {
    pub(crate) block_hash: B256,
    pub(crate) block_number: u64,
    pub(crate) timestamp: u64,
    pub(crate) tx_hash: B256,
    pub(crate) tx_index: u64,
}

impl From<&MinedReceipt> for Emitter {
    fn from(mined: &MinedReceipt) -> Self {
        Self {
            block_hash: mined.block_hash,
            block_number: mined.number,
            timestamp: mined.timestamp,
            tx_hash: mined.receipt.tx_hash,
            tx_index: mined.index.into(),
        }
    }
}

impl Emitter {
    /// Builds the RPC [`Log`] at `index` in the block.
    pub(crate) const fn log(&self, index: u64, inner: PrimitiveLog) -> Log {
        Log {
            inner,
            block_hash: Some(self.block_hash),
            block_number: Some(self.block_number),
            block_timestamp: Some(self.timestamp),
            transaction_hash: Some(self.tx_hash),
            transaction_index: Some(self.tx_index),
            log_index: Some(index),
            removed: false,
        }
    }
}

/// Every RPC [`Log`] of a receipt, in order.
pub(crate) fn receipt_logs(mined: MinedReceipt) -> impl Iterator<Item = Log> {
    let emitter = Emitter::from(&mined);
    let logs = (mined.first_log..).zip(mined.receipt.inner.logs);
    logs.map(move |(index, log)| emitter.log(index, log))
}

/// Reads the logs of blocks `from..=to` that match the addresses and topics of `filter`, in chain
/// order, for `client` if a client of a server asked. Fails if `to` is above the head of
/// `snapshot`, or `from` is before the first available block.
pub(crate) async fn get_logs(
    snapshot: &Snapshot,
    filter: &Filter,
    from: u64,
    to: u64,
    client: Option<ClientKey>,
) -> Result<Found, ReadError> {
    if from > to {
        return Ok(Found::new(snapshot.reader(), client));
    }
    let (found, plan) = search(snapshot, filter, (from, to), BOUNDS, client).await?;
    tracing::debug!(?plan, from, to, logs = found.logs.len(), "log query");
    Ok(found)
}

/// Reads the logs of one block that match the addresses and topics of `filter`. `None` if the block
/// is not published.
pub(crate) async fn block_logs(
    snapshot: &Snapshot,
    filter: &Filter,
    at: BlockRef,
    client: Option<ClientKey>,
) -> Result<Option<Found>, ReadError> {
    let Some(receipts) = snapshot.receipts(at).await? else {
        return Ok(None);
    };
    let mut found = Found::new(snapshot.reader(), client);
    found.add_receipts(filter, receipts)?;
    Ok(Some(found))
}

async fn search(
    snapshot: &Snapshot,
    filter: &Filter,
    (from, to): (u64, u64),
    bounds: Bounds,
    client: Option<ClientKey>,
) -> Result<(Found, Plan), ReadError> {
    snapshot.require(from)?;
    snapshot.require(to)?;
    let mut query = Query {
        snapshot,
        filter,
        from,
        to,
        bounds,
        deadline: snapshot.reader().store().read_deadline(),
        topics: filter.topics.iter().filter(|t| !t.is_empty()).count(),
        found: Found::new(snapshot.reader(), client),
    };
    let plan = query.run().await?;
    query.found.sort();
    Ok((query.found, plan))
}

/// Decodes a `LOG_ADDRESS` row. Returns its block and its logs, which are in order.
fn address_logs(
    key: &Key,
    value: bytes::Bytes,
) -> Result<(u64, impl ExactSizeIterator<Item = Log>), Malformed> {
    let (address, number, first) = schema::decode_log_address(key)?;
    let malformed = |err| Malformed(format!("logs of {address} in block {number}: {err}"));
    let row = AddressLogs::decode(value).map_err(|err| malformed(err.to_string()))?;
    let found = row.logs[0].index;
    if found != first {
        let err = format!("the row for log {first} starts at log {found}");
        return Err(malformed(err));
    }
    let logs = row.logs.into_iter().map(move |log| {
        let emitter = Emitter {
            block_hash: row.block_hash,
            block_number: number,
            timestamp: row.timestamp,
            tx_hash: log.tx_hash,
            tx_index: log.tx_index.into(),
        };
        let data = log.data;
        emitter.log(log.index.into(), PrimitiveLog { address, data })
    });
    Ok((number, logs))
}

/// A log that a topic list names.
#[derive(Clone, Copy, Debug)]
struct Candidate {
    number: u64,
    index: u32,
    address: Address,
    /// First log index of its `LOG_ADDRESS` row.
    first: u32,
}

impl Candidate {
    const fn place(&self) -> (u64, u32) {
        (self.number, self.index)
    }
}

/// The logs that are in all of `lists`, in chain order.
fn join(lists: impl Iterator<Item = Vec<Candidate>>) -> Vec<Candidate> {
    let mut lists: Vec<_> = lists.collect();
    for list in &mut lists {
        list.sort_unstable_by_key(Candidate::place);
    }
    lists.sort_by_key(Vec::len);
    let mut lists = lists.into_iter();
    let mut joined = lists.next().unwrap_or_default();
    for list in lists {
        joined.retain(|log| {
            let found = list.binary_search_by_key(&log.place(), Candidate::place);
            found.is_ok()
        });
    }
    joined
}

/// One alternative of a [`Part`], or a span of blocks of one, and how far its rows were read.
#[derive(Clone, Debug)]
struct Alternative {
    /// Where to go on.
    start: Key,
    end: Key,
    /// Logs in the rows that were read.
    read: usize,
    /// Block of the last row that was read.
    reached: u64,
    complete: bool,
}

/// The addresses of a filter, or its topics at one position.
#[derive(Clone, Debug)]
struct Part {
    /// `None` for the addresses.
    position: Option<usize>,
    alternatives: Vec<Alternative>,
    /// Logs in the rows that were read.
    read: usize,
    /// The logs that the topic rows name, without those of contracts the filter does not have.
    /// Empty for addresses, whose rows hold the logs, and for a part that is too long.
    listed: Vec<Candidate>,
    /// The rows have more logs than a query may read, so the part is of no use.
    too_long: bool,
}

impl Part {
    fn new(position: Option<usize>, ranges: impl Iterator<Item = (Key, Key)>) -> Self {
        let alternatives = ranges.map(|(start, end)| Alternative {
            start,
            end,
            read: 0,
            reached: 0,
            complete: false,
        });
        Self {
            position,
            alternatives: alternatives.collect(),
            read: 0,
            listed: Vec::new(),
            too_long: false,
        }
    }

    fn is_complete(&self) -> bool {
        !self.too_long && self.alternatives.iter().all(|range| range.complete)
    }

    /// Adds the logs that a `LOG_TOPIC` row names, unless the rows then name more than `max`. It
    /// first calls `hold` with the number of logs to add. Returns the block of the row, and how many
    /// logs it names with those of other contracts.
    fn list(
        &mut self,
        filter: &Filter,
        (key, value): (&Key, bytes::Bytes),
        max: usize,
        hold: impl FnOnce(usize) -> Result<(), ReadError>,
    ) -> Result<(u64, usize), ReadError> {
        let number = schema::decode_log_topic(key)?;
        let TopicLogs(mut groups) = TopicLogs::decode(value)
            .map_err(|err| Malformed(format!("topic list of block {number}: {err}")))?;
        let logs: usize = groups.iter().map(|group| group.logs.len()).sum();
        if !self.too_long && self.read.saturating_add(logs) <= max {
            groups.retain(|group| filter.matches_address(group.address));
            hold(groups.iter().map(|group| group.logs.len()).sum())?;
            self.listed.extend(groups.into_iter().flat_map(|group| {
                let candidate = move |index| Candidate {
                    number,
                    index,
                    address: group.address,
                    first: group.first,
                };
                group.logs.into_iter().map(candidate)
            }));
        }
        Ok((number, logs))
    }

    /// About how many logs the rows of blocks `from..=to` have, if the blocks that were not read are
    /// like those that were.
    fn estimate(&self, from: u64, to: u64) -> u128 {
        let logs = self.alternatives.iter().map(|range| {
            let read = range.read as u128;
            if range.complete {
                return read;
            }
            let blocks = |last: u64| u128::from(last - from) + 1;
            read * blocks(to) / blocks(range.reached)
        });
        logs.sum()
    }
}

/// A search for the logs of blocks `from..=to`.
struct Query<'a> {
    snapshot: &'a Snapshot,
    filter: &'a Filter,
    from: u64,
    to: u64,
    bounds: Bounds,
    /// For all of its requests.
    deadline: Instant,
    /// Number of topic positions that the filter constrains.
    topics: usize,
    found: Found,
}

impl Query<'_> {
    /// The blocks from memory, if all are there and have no more than a query may read: their logs,
    /// and with `scan`, which is for a query that filters every receipt, their receipts too. With
    /// more, the Store answers or refuses. So memory answers nothing that the Store would refuse as
    /// too broad. Without `scan`, the Store also answers if it is faster.
    fn recent(&self, scan: bool) -> Option<Vec<Arc<Block>>> {
        let blocks = self.snapshot.recent_blocks(self.from, self.to)?;
        let logs: u64 = blocks.iter().map(|block| block.logs()).sum();
        let receipts: usize = blocks.iter().map(|block| block.tx_hashes().len()).sum();
        let all = logs + receipts as u64;
        let Bounds {
            candidates,
            filtered,
            ..
        } = self.bounds;
        let few = if scan {
            all <= candidates as u64
        } else {
            logs <= candidates as u64 && all <= filtered as u64
        };
        few.then_some(blocks)
    }

    async fn run(&mut self) -> Result<Plan, ReadError> {
        let mut parts = self.parts();
        let held = self.recent(parts.is_empty());
        self.snapshot.count_lookup(held.is_some());
        if let Some(blocks) = held {
            for block in blocks {
                // Decoding many blocks in a row would hold up other requests.
                tokio::task::yield_now().await;
                self.found.add_receipts(self.filter, block.receipts()?)?;
            }
            return Ok(Plan::Memory);
        }

        if parts.is_empty() {
            self.scan().await?;
            return Ok(Plan::Receipts);
        }
        // The only part is needed whole, so there is nothing to decide.
        if let [part] = &mut parts[..] {
            self.read_rest(part).await?;
            if part.position.is_none() {
                return Ok(Plan::Addresses);
            }
            self.fetch(parts).await?;
            return Ok(Plan::List);
        }

        // Read the start of each range. This filters the logs of the addresses as they arrive.
        let bounds = self.bounds;
        let by_address = parts[0].position.is_none();
        let rows = |part: &Part| match part.position {
            None => bounds.address_rows,
            Some(0) if by_address => bounds.event_rows_with_address,
            Some(0) => bounds.event_rows,
            Some(_) => bounds.topic_rows,
        };
        self.read(&mut parts, rows).await?;
        if by_address && parts[0].is_complete() {
            return Ok(Plan::AddressesFit);
        }

        // Every log that matches is in each complete list.
        if parts.iter().any(Part::is_complete) {
            parts.retain(Part::is_complete);
            self.found.clear();
            self.fetch(parts).await?;
            return Ok(Plan::Join);
        }

        // Go on with what looks shortest. A part that is too long is the last choice.
        parts.sort_by_key(|part| (part.too_long, part.estimate(self.from, self.to)));
        parts.truncate(1);
        let shortest = &mut parts[0];
        if shortest.position.is_none() {
            self.read_rest(shortest).await?;
            return Ok(Plan::RestOfAddresses);
        }
        self.found.clear();
        self.read_rest(shortest).await?;
        self.fetch(parts).await?;
        Ok(Plan::RestOfList)
    }

    /// The parts of the filter that can be looked up, addresses first. If they are the only one, they
    /// are needed whole, so they are split into spans.
    fn parts(&self) -> Vec<Part> {
        let (from, to) = (self.from, self.to);
        let mut parts = Vec::new();
        for (position, topics) in self.filter.topics.iter().enumerate() {
            if (1..=MAX_ALTERNATIVES).contains(&topics.len()) {
                let key = |topic: &B256, number| schema::log_topic(position as u8, *topic, number);
                let ranges = topics
                    .iter()
                    .map(|topic| (key(topic, from), key(topic, to)));
                parts.push(Part::new(Some(position), ranges));
            }
        }
        if (1..=MAX_ALTERNATIVES).contains(&self.filter.address.len()) {
            let most = if parts.is_empty() { SPANS } else { 1 };
            parts.insert(0, self.addresses(most));
        }
        parts
    }

    /// The addresses of the filter, each with a range for each of up to `most` spans of the blocks.
    fn addresses(&self, most: u64) -> Part {
        let addresses = &self.filter.address;
        let most = most.min((MAX_RANGE_MANY_RANGES - 1) as u64 / addresses.len() as u64);
        let ranges = addresses.iter().flat_map(|address| {
            spans(self.from, self.to, most).map(|(from, to)| {
                let start = schema::log_address(*address, from, 0);
                (start, schema::log_address(*address, to, u32::MAX))
            })
        });
        Part::new(None, ranges)
    }

    /// Filters every receipt.
    async fn scan(&mut self) -> Result<(), ReadError> {
        let (filter, found, max) = (self.filter, &mut self.found, self.bounds.candidates);
        let mut read = 0;
        let take = |receipts: Vec<MinedReceipt>| {
            let logs = receipts.iter().map(|mined| mined.receipt.inner.logs.len());
            read += receipts.len() + logs.sum::<usize>();
            found.add_receipts(filter, receipts)?;
            if read > max {
                return Err(ReadError::QueryTooBroad { max });
            }
            Ok(())
        };
        self.snapshot
            .stream_receipts(self.from, self.to, self.deadline, take)
            .await
    }

    /// Reads all rows of `part` that were not read yet.
    async fn read_rest(&mut self, part: &mut Part) -> Result<(), ReadError> {
        let max = self.bounds.candidates;
        if part.too_long {
            return Err(ReadError::QueryTooBroad { max });
        }
        // Every row has a log, so these are all rows, or the query fails.
        let alternatives = part.alternatives.len();
        self.read(slice::from_mut(part), |_| max.saturating_mul(alternatives))
            .await
    }

    /// Reads more rows of each of `parts`, in one request. Adds the logs in address rows that match
    /// to what was found, and lists those that topic rows name.
    ///
    /// Each alternative of a part gets its share of the `rows` for the part, and one more, which
    /// tells whether there are more. Fails if the only part is too long.
    async fn read(
        &mut self,
        parts: &mut [Part],
        rows: impl Fn(&Part) -> usize,
    ) -> Result<(), ReadError> {
        let mut ranges = Vec::new();
        let mut owners = Vec::new();
        for (index, part) in parts.iter().enumerate() {
            let share = (rows(part) / part.alternatives.len()).max(1);
            for (alternative, range) in part.alternatives.iter().enumerate() {
                if !range.complete {
                    ranges.push(RangeManyRange {
                        start: range.start.clone(),
                        end: range.end.clone(),
                        limit: share + 1,
                        mode: RangeMode::Forward,
                    });
                    owners.push((index, alternative));
                }
            }
        }

        let (filter, found, max) = (self.filter, &mut self.found, self.bounds.candidates);
        let alone = parts.len() == 1;
        let exact = self.topics == 1;
        // Rows of each range.
        let mut read = vec![0; ranges.len()];
        let take = |range: usize, key: Key, value| {
            let (part, alternative) = owners[range];
            let part = &mut parts[part];
            let (number, logs) = if part.position.is_none() {
                let (number, logs) = address_logs(&key, value)?;
                let count = logs.len();
                for log in logs.filter(|log| filter.matches(&log.inner)) {
                    found.add(log)?;
                }
                (number, count)
            } else {
                let hold = |logs| found.hold(size_of::<Candidate>() * logs);
                let row = part.list(filter, (&key, value), max, hold)?;
                // Each listed log matches if the filter has no other topic.
                if exact && part.listed.len() > found.limits.results {
                    return Err(found.too_many());
                }
                row
            };
            read[range] += 1;

            part.read += logs;
            let range = &mut part.alternatives[alternative];
            range.read += logs;
            range.reached = number;
            // The smallest key after this one. It is a copy, because the key is a part of its
            // frame, which would stay in memory with it.
            range.start = [&key[..], &[0]].concat().into();
            if part.read > max {
                if alone {
                    return Err(ReadError::QueryTooBroad { max });
                }
                part.too_long = true;
                found.release(size_of::<Candidate>() * part.listed.len());
                part.listed = Vec::new();
            }
            Ok(())
        };
        self.snapshot
            .stream_ranges(&ranges, self.deadline, take)
            .await?;

        for ((range, rows), (part, alternative)) in ranges.iter().zip(read).zip(owners) {
            parts[part].alternatives[alternative].complete = rows < range.limit;
        }
        Ok(())
    }

    /// Reads the logs that all of `parts` list, which must be complete, and adds those that match.
    async fn fetch(&mut self, parts: Vec<Part>) -> Result<(), ReadError> {
        let positions: Vec<_> = parts.iter().filter_map(|part| part.position).collect();
        let candidates = join(parts.into_iter().map(|part| part.listed));
        // Each candidate matches if no topic is left to check.
        if positions.len() == self.topics && candidates.len() > self.found.limits.results {
            return Err(self.found.too_many());
        }

        let mut rows: HashMap<Key, Vec<u64>> = HashMap::new();
        let mut keys = Vec::new();
        for log in candidates {
            let key = schema::log_address(log.address, log.number, log.first);
            let logs = match rows.entry(key) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    keys.push(entry.key().clone());
                    entry.insert(Vec::new())
                }
            };
            logs.push(log.index.into());
        }

        let (filter, found) = (self.filter, &mut self.found);
        let take = |key: Key, value| {
            let unlisted = || Malformed(format!("unexpected row {key:?}"));
            let wanted = rows.remove(&key).ok_or_else(unlisted)?;
            let mut wanted = wanted.into_iter().peekable();
            let missing = |index| Malformed(format!("listed log {index} is not in row {key:?}"));
            if let Some(value) = value {
                for log in address_logs(&key, value)?.1 {
                    if wanted
                        .next_if(|index| log.log_index == Some(*index))
                        .is_none()
                    {
                        continue;
                    }
                    let listed = |&position: &usize| {
                        let topic = log.inner.topics().get(position);
                        topic.is_some_and(|topic| filter.topics[position].matches(topic))
                    };
                    if !positions.iter().all(listed) {
                        let err = format!("a log in row {key:?} is listed for another topic");
                        return Err(Malformed(err).into());
                    }
                    if filter.matches(&log.inner) {
                        found.add(log)?;
                    }
                }
            }
            wanted
                .next()
                .map_or(Ok(()), |index| Err(missing(index).into()))
        };
        self.snapshot
            .stream_keys(&keys, self.deadline, take)
            .await?;
        rows.keys().next().map_or(Ok(()), |key| {
            Err(Malformed(format!("no answer for row {key:?}")).into())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        blocks::Loaded,
        head::{self, Feed},
        prepared::PreparedBlock,
        recent::tests::prepared_with,
        rows::TopicGroup,
        types::{BlockRecord, ChainIdentity},
        Writer,
    };
    use alloy_primitives::keccak256;
    use alloy_rpc_types_eth::Topic;
    use commonware_codec::Encode as _;
    use exoware_sdk::{StoreClient, StoreKeyPrefix, StoreWriteBatch};
    use rand::{rngs::StdRng, seq::IndexedRandom as _, RngExt as _, SeedableRng as _};
    use std::collections::BTreeSet;

    const A: Address = Address::repeat_byte(0xa0);
    const B: Address = Address::repeat_byte(0xb0);
    const X: B256 = B256::repeat_byte(1);
    const Y: B256 = B256::repeat_byte(2);

    fn log(address: Address, topics: &[B256], data: usize) -> PrimitiveLog {
        PrimitiveLog::new_unchecked(address, topics.to_vec(), vec![0xda; data].into())
    }

    /// Published blocks, and a reader that has none of them in memory.
    struct Chain {
        records: Vec<BlockRecord>,
        prepared: Vec<PreparedBlock>,
        client: StoreClient,
        reader: Reader,
        /// Sequence of the write that published the blocks.
        sequence: u64,
    }

    impl Chain {
        /// Writes one block for each entry of `blocks`, which has the logs of each transaction.
        async fn new(url: &str, blocks: Vec<Vec<Vec<PrimitiveLog>>>) -> Self {
            let client = StoreClient::new(url);
            let space = client.prefixed(StoreKeyPrefix::identity());
            let id = ChainIdentity::new(1, B256::ZERO);
            let mut batch = StoreWriteBatch::new();
            let writer = Writer::create(space.clone(), id, &mut batch).await.unwrap();
            let blocks = (0u64..).zip(blocks);
            let blocks = blocks.map(|(number, logs)| prepared_with(number, number * 1_000, logs));
            let (records, prepared): (Vec<_>, Vec<_>) = blocks.unzip();
            for block in &prepared {
                writer.stage_block_atomic(block, &mut batch).unwrap();
            }
            let sequence = batch.commit(&client).await.unwrap();
            let reader = Reader::from_store(space, id);
            reader.advance_min_sequence(sequence);
            Self {
                records,
                prepared,
                client,
                reader,
                sequence,
            }
        }

        /// A reader with every block in memory.
        fn in_memory(&self) -> Reader {
            let reader = self.reader.clone().with_memory(usize::MAX);
            for block in &self.prepared {
                let block = Block::prepared(block).unwrap();
                let block = Loaded::Whole(Arc::new(block));
                head::install(&reader, &Feed::default(), self.sequence, block);
            }
            reader
        }

        /// The logs of blocks `from..=to` that `matches` picks, straight from the receipts.
        fn scan(
            &self,
            (from, to): (u64, u64),
            matches: impl Fn(&PrimitiveLog) -> bool,
        ) -> Vec<Log> {
            let mut found = Vec::new();
            for block in &self.records[from as usize..=to as usize] {
                let mut log_index = 0;
                for (tx, receipt) in block.receipts.iter().enumerate() {
                    for inner in receipt.logs() {
                        if matches(inner) {
                            found.push(Log {
                                inner: inner.clone(),
                                block_hash: Some(block.hash),
                                block_number: Some(block.number()),
                                block_timestamp: Some(block.header.timestamp),
                                transaction_hash: Some(keccak256(&block.transactions[tx])),
                                transaction_index: Some(tx as u64),
                                log_index: Some(log_index),
                                removed: false,
                            });
                        }
                        log_index += 1;
                    }
                }
            }
            found
        }

        fn last(&self) -> u64 {
            self.records.len() as u64 - 1
        }

        /// Writes `rows` over those of the chain.
        async fn overwrite(&self, rows: Vec<(Key, bytes::Bytes)>) {
            let mut batch = StoreWriteBatch::new();
            for (key, value) in rows {
                let space = self.reader.prefixed_store();
                batch.push(space, &key, value).unwrap();
            }
            let sequence = batch.commit(&self.client).await.unwrap();
            self.reader.advance_min_sequence(sequence);
        }
    }

    async fn run(
        reader: &Reader,
        filter: &Filter,
        range: (u64, u64),
        bounds: Bounds,
    ) -> Result<(Found, Plan), ReadError> {
        let snapshot = reader.snapshot_with(range.1).await.unwrap();
        search(&snapshot, filter, range, bounds, None).await
    }

    fn filter(addresses: &[Address], topics: [&[B256]; 4]) -> Filter {
        Filter {
            address: addresses.to_vec().into(),
            topics: topics.map(|topics| Topic::from(topics.to_vec())),
            ..Filter::default()
        }
    }

    /// Random filters over random blocks find what a scan of the receipts finds, however the logs
    /// are looked up, and are refused if there is one log or one byte too many.
    #[tokio::test(flavor = "multi_thread")]
    async fn every_plan_finds_what_a_scan_finds() {
        let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
        let mut rng = StdRng::seed_from_u64(4);
        let addresses: Vec<_> = (0..5).map(Address::repeat_byte).collect();
        let topics: Vec<_> = (0..6).map(B256::repeat_byte).collect();

        // Contract 0 emits half of the logs and contract 4 nearly none, and likewise for topics. The
        // last topic is in no log. Some blocks have rows cut at the target, and a few logs are over
        // it.
        let blocks = (0..60).map(|_| {
            let transactions = rng.random_range(0..4);
            let transactions = (0..transactions).map(|_| {
                let logs = rng.random_range(0..8);
                let logs = (0..logs).map(|_| {
                    let mut skewed = |len: usize| {
                        let picked = rng.random_range(0..len) * rng.random_range(0..2);
                        picked.min(rng.random_range(0..len))
                    };
                    let address = addresses[skewed(5)];
                    let count = skewed(5).max(skewed(5));
                    let topics: Vec<_> = (0..count).map(|_| topics[skewed(5)]).collect();
                    let data = [0, 32, 900, 5_000][skewed(4)];
                    log(address, &topics, data)
                });
                logs.collect()
            });
            transactions.collect()
        });
        let chain = Chain::new(&url, blocks.collect()).await;
        let memory = chain.in_memory();
        let rows = |tag| {
            let rows = chain.prepared.iter().flat_map(|block| block.rows());
            rows.filter(move |(key, _)| key[0] == tag).count()
        };
        let contracts: BTreeSet<_> = chain
            .scan((0, chain.last()), |_| true)
            .iter()
            .map(|log| (log.address(), log.block_number))
            .collect();
        assert!(rows(9) > contracts.len(), "no contract has two rows");

        let mut plans = Vec::new();
        for case in 0..600 {
            let mut pick = |all: &[B256], chance: f64| -> Vec<B256> {
                let count = if rng.random_bool(chance) {
                    rng.random_range(1..=3)
                } else {
                    0
                };
                all.sample(&mut rng, count).copied().collect()
            };
            let wanted = [0.6, 0.4, 0.2, 0.1].map(|chance| pick(&topics, chance));
            let count = [0, 0, 1, 1, 2, 5][rng.random_range(0..6)];
            let from_any: Vec<_> = addresses.sample(&mut rng, count).copied().collect();
            let filter = filter(&from_any, wanted.each_ref().map(Vec::as_slice));
            let from = rng.random_range(0..=chain.last());
            let range = (from, rng.random_range(from..=chain.last()));
            let bounds = Bounds {
                address_rows: rng.random_range(1..30),
                event_rows: rng.random_range(1..30),
                event_rows_with_address: rng.random_range(1..30),
                topic_rows: rng.random_range(1..30),
                candidates: 10_000,
                filtered: 10_000,
            };
            let expected = chain.scan(range, |log| {
                let topics = log.topics();
                let has = |(position, wanted): (usize, &Vec<B256>)| {
                    wanted.is_empty() || topics.get(position).is_some_and(|t| wanted.contains(t))
                };
                (from_any.is_empty() || from_any.contains(&log.address))
                    && wanted.iter().enumerate().all(has)
            });
            let bytes = expected.iter().map(|log| log_json_bytes(&log.inner));
            let (count, bytes) = (expected.len(), bytes.sum::<usize>());

            for reader in [&chain.reader, &memory] {
                let exact = reader.clone().with_log_limits(count, bytes);
                let (found, plan) = run(&exact, &filter, range, bounds).await.unwrap();
                assert_eq!(
                    found.logs, expected,
                    "{case}: {plan:?} {filter:?} {range:?}"
                );
                plans.push(plan);
                if count == 0 {
                    continue;
                }
                let fewer = reader.clone().with_log_limits(count - 1, bytes);
                let err = run(&fewer, &filter, range, bounds).await.unwrap_err();
                let max = count - 1;
                assert!(
                    matches!(err, ReadError::TooManyResults { max: found } if found == max),
                    "{case}: {plan:?} {err}"
                );
                let shorter = reader.clone().with_log_limits(count, bytes - 1);
                let err = run(&shorter, &filter, range, bounds).await.unwrap_err();
                let max = bytes - 1;
                assert!(
                    matches!(err, ReadError::TooManyBytes { max: found } if found == max),
                    "{case}: {plan:?} {err}"
                );
            }
        }
        for plan in [
            Plan::Memory,
            Plan::Receipts,
            Plan::Addresses,
            Plan::List,
            Plan::AddressesFit,
            Plan::Join,
            Plan::RestOfAddresses,
            Plan::RestOfList,
        ] {
            let count = plans.iter().filter(|found| **found == plan).count();
            assert!(count >= 10, "{plan:?} ran {count} times");
        }
        assert_eq!(chain.reader.log_memory_used(), 0);
        assert_eq!(memory.log_memory_used(), 0);
    }

    /// A query is refused once it had to read more logs than allowed, unless it is short in another
    /// way. Blocks in memory with more are looked up like all others, so memory refuses nothing
    /// that the Store answers, and answers nothing that the Store refuses.
    #[tokio::test(flavor = "multi_thread")]
    async fn candidates_are_limited() {
        let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
        // Four blocks with one transaction, whose three logs are by `A`, by `B`, and by `B` again.
        let logs = vec![log(A, &[X], 0), log(B, &[X, Y], 0), log(B, &[X], 0)];
        let chain = Chain::new(&url, vec![vec![logs]; 4]).await;
        let memory = chain.in_memory();
        let with = |candidates| Bounds {
            address_rows: 1,
            event_rows: 1,
            event_rows_with_address: 1,
            topic_rows: 1,
            candidates,
            filtered: MAX_FILTERED,
        };
        let none: &[B256] = &[];
        for (filter, reads, logs, plan) in [
            // Four receipts and twelve logs.
            (filter(&[], [none; 4]), 16, 12, Plan::Receipts),
            (filter(&[B], [none; 4]), 8, 8, Plan::Addresses),
            (filter(&[], [&[X], none, none, none]), 12, 12, Plan::List),
            // The addresses have four logs, and the list has all twelve.
            (
                filter(&[A], [&[X], none, none, none]),
                4,
                4,
                Plan::RestOfAddresses,
            ),
            // The first list has twelve logs, and the second has four.
            (
                filter(&[], [&[X], &[Y], none, none]),
                4,
                4,
                Plan::RestOfList,
            ),
        ] {
            // Memory has twelve logs, and four receipts for a query that filters every receipt.
            let held = if plan == Plan::Receipts { 16 } else { 12 };
            for (reader, in_memory) in [(&chain.reader, false), (&memory, true)] {
                let found = run(reader, &filter, (0, 3), with(reads)).await;
                let (found, by) = found.unwrap();
                assert_eq!(found.logs.len(), logs, "{plan:?}");
                let expected = if in_memory && reads >= held {
                    Plan::Memory
                } else {
                    plan
                };
                assert_eq!(by, expected);
                let max = reads - 1;
                let err = run(reader, &filter, (0, 3), with(max)).await.unwrap_err();
                assert!(
                    matches!(err, ReadError::QueryTooBroad { max: found } if found == max),
                    "{plan:?}: {err}"
                );
            }
        }

        // The list is too long to be of use, but the addresses fit.
        let long = filter(&[A], [&[X], none, none, none]);
        let bounds = Bounds {
            address_rows: 4,
            event_rows_with_address: 4,
            ..with(4)
        };
        let (found, plan) = run(&chain.reader, &long, (0, 3), bounds).await.unwrap();
        assert_eq!((found.logs.len(), plan), (4, Plan::AddressesFit));

        // The first list was read to its end, but is too long to exclude a log. The second is not.
        let both = filter(&[], [&[X], &[Y], none, none]);
        let bounds = Bounds {
            event_rows: 4,
            ..with(4)
        };
        let alone = chain
            .reader
            .clone()
            .with_log_memory(DEFAULT_LOG_MEMORY_BYTES);
        let (found, plan) = run(&alone, &both, (0, 3), bounds).await.unwrap();
        assert_eq!((found.logs.len(), plan), (4, Plan::RestOfList));
        // It holds its four logs of two topics and their list, and nothing of the other list.
        let held = 4 * (size_of::<Log>() + 64 + size_of::<Candidate>());
        assert_eq!(alone.log_memory_used(), held);

        // A list with more results than allowed is refused before it is read to its end.
        let few = chain.reader.clone().with_log_limits(5, MAX_LOG_BYTES);
        let list = filter(&[], [&[X], none, none, none]);
        let err = run(&few, &list, (0, 3), with(11)).await.unwrap_err();
        assert!(matches!(err, ReadError::TooManyResults { max: 5 }), "{err}");

        // Twelve logs are in memory.
        for (candidates, expected) in [(12, Plan::Memory), (11, Plan::Addresses)] {
            let filter = filter(&[A], [none; 4]);
            let (found, plan) = run(&memory, &filter, (0, 3), with(candidates))
                .await
                .unwrap();
            assert_eq!((found.logs.len(), plan), (4, expected));
        }

        // So are four receipts, and a query that looks up its logs decodes both.
        let some = filter(&[A], [none; 4]);
        let all = filter(&[], [none; 4]);
        for (filter, filtered, expected) in [
            (&some, 16, Plan::Memory),
            (&some, 15, Plan::Addresses),
            (&all, 15, Plan::Memory),
        ] {
            let bounds = Bounds {
                filtered,
                ..with(16)
            };
            let (_, plan) = run(&memory, filter, (0, 3), bounds).await.unwrap();
            assert_eq!(plan, expected);
        }
    }

    /// Logs that a query forgets take no memory any more, counted or not.
    #[tokio::test]
    async fn forgotten_logs_are_freed() {
        let space = StoreClient::new("http://127.0.0.1:9").prefixed(StoreKeyPrefix::identity());
        let reader = Reader::from_store(space, ChainIdentity::new(1, B256::ZERO));
        let mut found = Found::new(&reader, None);
        let emitter = Emitter {
            block_hash: X,
            block_number: 0,
            timestamp: 0,
            tx_hash: X,
            tx_index: 0,
        };
        found.add(emitter.log(0, log(A, &[X], 100))).unwrap();
        assert_eq!(reader.log_memory_used(), size_of::<Log>() + 32 + 100);
        found.clear();
        assert_eq!((found.logs.capacity(), reader.log_memory_used()), (0, 0));
    }

    /// A row that takes a list over what a query may read is counted, but its logs are not listed.
    #[test]
    fn a_list_is_no_longer_than_a_query_may_read() {
        let group = TopicGroup {
            address: A,
            first: 0,
            logs: vec![0, 1, 2],
        };
        let key = schema::log_topic(0, X, 7);
        let value = TopicLogs(vec![group]).encode();
        let any = Filter::default();
        let mut part = Part::new(Some(0), std::iter::empty());
        // One log was read before, so these three are over a limit of three.
        part.read = 1;
        let mut held = Vec::new();
        let mut list = |part: &mut Part, max| {
            let hold = |logs| {
                held.push(logs);
                Ok(())
            };
            part.list(&any, (&key, value.clone()), max, hold).unwrap()
        };
        assert_eq!(list(&mut part, 3), (7, 3));
        assert!(part.listed.is_empty());
        assert_eq!(list(&mut part, 4), (7, 3));
        assert_eq!(part.listed.len(), 3);
        assert_eq!(held, [3]);

        // Nothing is listed if the memory for it is refused.
        let refuse = |_| Err(ReadError::InFlight { max: 0 });
        let refused = part.list(&any, (&key, value), 4, refuse);
        assert!(matches!(refused, Err(ReadError::InFlight { .. })));
        assert_eq!(part.listed.len(), 3);
    }

    /// The part that looks shortest is read to its end, unless it is known to be too long.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_shortest_part_is_continued() {
        let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
        let none: &[B256] = &[];
        let by_both = filter(&[A], [&[X], none, none, none]);
        let bounds = |candidates| Bounds {
            address_rows: 1,
            event_rows: 1,
            event_rows_with_address: 1,
            topic_rows: 1,
            candidates,
            filtered: MAX_FILTERED,
        };
        // `A` has two rows in block 4 and no log after it. `X` is in one more log of each later block.
        // Counted from block 4, the rows of `A` that were read stand for eight logs, and the list
        // for six.
        let large = vec![log(A, &[X], 5_000), log(A, &[X], 5_000)];
        let mut blocks = vec![vec![]; 4];
        blocks.push(vec![large.clone()]);
        blocks.extend(vec![vec![vec![log(B, &[X], 0)]]; 3]);
        let chain = Chain::new(&url, blocks).await;
        let (found, plan) = run(&chain.reader, &by_both, (4, 7), bounds(100))
            .await
            .unwrap();
        assert_eq!((found.logs.len(), plan), (2, Plan::RestOfList));

        // The whole list was read, and has twelve logs, which are too many. The two rows of `A`
        // that were read stand for twenty logs, but it has three.
        let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
        let mut blocks = vec![vec![large]];
        blocks.extend(vec![vec![vec![log(B, &[X], 0)]]; 8]);
        blocks.push(vec![vec![log(B, &[X], 0), log(A, &[X], 0)]]);
        let chain = Chain::new(&url, blocks).await;
        let wide = |candidates| Bounds {
            event_rows_with_address: 16,
            ..bounds(candidates)
        };
        let (found, plan) = run(&chain.reader, &by_both, (0, 9), wide(10))
            .await
            .unwrap();
        assert_eq!((found.logs.len(), plan), (3, Plan::RestOfAddresses));
        let err = run(&chain.reader, &by_both, (0, 9), wide(2))
            .await
            .unwrap_err();
        assert!(matches!(err, ReadError::QueryTooBroad { max: 2 }), "{err}");
    }

    /// Queries share memory for the logs they hold, from the Store and from memory alike.
    #[tokio::test(flavor = "multi_thread")]
    async fn queries_share_memory() {
        let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
        let logs = vec![log(A, &[X], 100); 3];
        let chain = Chain::new(&url, vec![vec![logs]; 2]).await;
        let size = 6 * (size_of::<Log>() + 32 + 100);
        let filter = filter(&[A], [&[]; 4]);
        for reader in [&chain.reader, &chain.in_memory()] {
            // One byte short for one query, which can never succeed.
            let max = size - 1;
            let small = reader.clone().with_log_memory(max);
            let err = run(&small, &filter, (0, 1), BOUNDS).await.unwrap_err();
            assert!(
                matches!(err, ReadError::TooManyBytes { max: found } if found == max),
                "{err}"
            );
            assert_eq!(small.log_memory_used(), 0);

            // Enough for one at a time.
            let max = size * 2 - 1;
            let shared = reader.clone().with_log_memory(max);
            let (first, _) = run(&shared, &filter, (0, 1), BOUNDS).await.unwrap();
            assert_eq!(shared.log_memory_used(), size);
            let err = run(&shared, &filter, (0, 1), BOUNDS).await.unwrap_err();
            assert!(
                matches!(err, ReadError::InFlight { max: found } if found == max),
                "{err}"
            );
            assert_eq!(shared.log_memory_used(), size);
            drop(first);
            let (found, _) = run(&shared, &filter, (0, 1), BOUNDS).await.unwrap();
            assert_eq!(found.logs.len(), 6);
        }

        // A query from the Store also holds the list of a topic, and each log once, however often
        // it was read.
        let none: &[B256] = &[];
        let by_topic = self::filter(&[], [&[X], none, none, none]);
        let by_both = self::filter(&[A], [&[X], none, none, none]);
        let cut = Bounds {
            address_rows: 1,
            ..BOUNDS
        };
        let max = size + 6 * size_of::<Candidate>();
        for (filter, bounds, plan) in [
            (&by_topic, BOUNDS, Plan::List),
            (&by_both, BOUNDS, Plan::AddressesFit),
            (&by_both, cut, Plan::Join),
        ] {
            let enough = chain.reader.clone().with_log_memory(max);
            let (found, by) = run(&enough, filter, (0, 1), bounds).await.unwrap();
            assert_eq!((found.logs.len(), by), (6, plan));
            assert_eq!(enough.log_memory_used(), max, "{plan:?}");
            let short = chain.reader.clone().with_log_memory(max - 1);
            let err = run(&short, filter, (0, 1), bounds).await.unwrap_err();
            let max = max - 1;
            assert!(
                matches!(err, ReadError::TooManyBytes { max: found } if found == max),
                "{plan:?}: {err}"
            );
        }
    }

    /// The queries of one client hold at most half of the shared memory together. Other clients,
    /// and queries without a client, have the rest.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_holds_at_most_half_of_the_memory() {
        let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
        let logs = vec![log(A, &[X], 100); 3];
        let chain = Chain::new(&url, vec![vec![logs]; 2]).await;
        let size = 6 * (size_of::<Log>() + 32 + 100);
        let filter = filter(&[A], [&[]; 4]);
        let [first, second] = [1, 2].map(|last| ClientKey::of([10, 0, 0, last].into()));
        let ask = async |reader: &Reader, client: Option<ClientKey>| {
            let snapshot = reader.snapshot_with(1).await.unwrap();
            let found = search(&snapshot, &filter, (0, 1), BOUNDS, client).await;
            found.map(|(found, _)| found)
        };
        for reader in [&chain.reader, &chain.in_memory()] {
            // One query is half of the memory.
            let shared = reader.clone().with_log_memory(2 * size);
            let held = ask(&shared, Some(first)).await.unwrap();
            let err = ask(&shared, Some(first)).await.unwrap_err();
            assert!(
                matches!(err, ReadError::InFlight { max } if max == size),
                "{err}"
            );
            assert_eq!(shared.log_memory_used(), size);

            // Another client has the other half. Then nothing is left.
            let other = ask(&shared, Some(second)).await.unwrap();
            let err = ask(&shared, None).await.unwrap_err();
            assert!(
                matches!(err, ReadError::InFlight { max } if max == 2 * size),
                "{err}"
            );
            drop(held);
            assert_eq!(ask(&shared, Some(first)).await.unwrap().logs.len(), 6);
            drop(other);
            assert_eq!(shared.log_memory_used(), 0);

            // A query that needs more than the half never succeeds for a client.
            let small = reader.clone().with_log_memory(2 * size - 2);
            let err = ask(&small, Some(first)).await.unwrap_err();
            let max = size - 1;
            assert!(
                matches!(err, ReadError::TooManyBytes { max: found } if found == max),
                "{err}"
            );
            assert_eq!(ask(&small, None).await.unwrap().logs.len(), 6);
        }
    }

    /// A query within the default limits fits the half of the default memory that one client may
    /// hold. It holds a list of as many logs as it may read for each topic position, and its logs.
    /// Half of the JSON bytes counted for a log cover all that it holds but its fixed size over 200
    /// bytes.
    #[test]
    fn a_query_within_the_default_limits_fits_a_client() {
        let lists = schema::MAX_TOPICS * MAX_LOG_CANDIDATES * size_of::<Candidate>();
        let fixed = size_of::<Log>().saturating_sub(200);
        let logs = MAX_LOG_BYTES / 2 + MAX_LOG_RESULTS * fixed;
        let client = ClientKey::of([10, 0, 0, 1].into());
        let share = LogMemory::new(DEFAULT_LOG_MEMORY_BYTES).most(Some(client));
        assert!(lists + logs <= share, "{lists} + {logs} > {share}");
    }

    /// A filter with more alternatives than one request can look up is checked on each log.
    #[tokio::test(flavor = "multi_thread")]
    async fn filters_can_have_any_number_of_alternatives() {
        let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
        let logs = vec![
            log(A, &[X], 0),
            log(B, &[Y, X], 0),
            log(A, &[Y], 0),
            log(B, &[X, X], 0),
        ];
        let chain = Chain::new(&url, vec![vec![logs]]).await;
        let topics = |count: u64| -> Vec<B256> {
            let others = (1..count).map(|n| B256::left_padding_from(&n.to_be_bytes()));
            others.chain([Y]).collect()
        };
        let addresses = |count: u64| -> Vec<Address> {
            let others = (1..count).map(|n| Address::left_padding_from(&n.to_be_bytes()));
            others.chain([A]).collect()
        };
        let most = MAX_ALTERNATIVES as u64;
        let (all, over) = (topics(most), topics(most + 1));
        for (addresses, topics, found, plan) in [
            // As many ranges as one request can have, one short of the marker.
            (addresses(most), [&all[..]; 4], vec![], Plan::AddressesFit),
            (
                addresses(most),
                [&all, &[], &[], &[]],
                vec![2],
                Plan::AddressesFit,
            ),
            (
                addresses(most + 1),
                [&all, &[], &[], &[]],
                vec![2],
                Plan::List,
            ),
            (
                addresses(most),
                [&over, &[], &[], &[]],
                vec![2],
                Plan::Addresses,
            ),
            (vec![], [&over, &[], &[], &[]], vec![1, 2], Plan::Receipts),
            (vec![], [&over, &[X], &[], &[]], vec![1], Plan::List),
        ] {
            // No more results are allowed than there are. A list that also has logs which the part
            // that is not looked up excludes does not tell how many there are.
            let reader = chain
                .reader
                .clone()
                .with_log_limits(found.len(), MAX_LOG_BYTES);
            let filter = filter(&addresses, topics);
            let (logs, by) = run(&reader, &filter, (0, 0), BOUNDS).await.unwrap();
            let logs: Vec<_> = logs.logs.iter().filter_map(|log| log.log_index).collect();
            assert_eq!((logs, by), (found, plan));
        }
    }

    /// A list that names a log which is not where it says is an error, never a missing result.
    #[tokio::test(flavor = "multi_thread")]
    async fn wrong_rows_are_malformed() {
        let list = |address, first, index| {
            let logs = vec![index];
            let group = TopicGroup {
                address,
                first,
                logs,
            };
            (schema::log_topic(0, X, 0), TopicLogs(vec![group]).encode())
        };
        let by_topic = filter(&[], [&[X], &[], &[], &[]]);
        let by_address = filter(&[A], [&[]; 4]);
        let logs = vec![log(A, &[X], 0), log(B, &[Y], 0), log(A, &[Y], 0)];
        for (what, wrong, filter) in [
            ("no such row", list(A, 1, 1), &by_topic),
            ("a row of another contract", list(B, 1, 1), &by_topic),
            ("no such log", list(A, 0, 1), &by_topic),
            ("a log after the last", list(A, 0, 3), &by_topic),
            ("a log with another topic", list(A, 0, 2), &by_topic),
            (
                "an empty list",
                (schema::log_topic(0, X, 0), bytes::Bytes::from_static(&[0])),
                &by_topic,
            ),
            (
                "a truncated row",
                (
                    schema::log_address(A, 0, 0),
                    bytes::Bytes::from_static(&[0; 40]),
                ),
                &by_address,
            ),
        ] {
            let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
            let chain = Chain::new(&url, vec![vec![logs.clone()]]).await;
            assert!(run(&chain.reader, filter, (0, 0), BOUNDS).await.is_ok());
            chain.overwrite(vec![wrong]).await;
            let result = run(&chain.reader, filter, (0, 0), BOUNDS).await;
            assert!(
                matches!(result, Err(ReadError::Malformed(_))),
                "{what}: {result:?}"
            );
        }

        // A row under the key of another first log.
        let (_sim, url) = exoware_simulator::open_temp().await.unwrap();
        let chain = Chain::new(&url, vec![vec![logs]]).await;
        let mut rows = chain.prepared[0].rows().iter();
        let (_, value) = rows.find(|(key, _)| key[0] == 9).unwrap();
        let moved = (schema::log_address(A, 0, 1), value.clone());
        chain.overwrite(vec![moved]).await;
        let result = run(&chain.reader, &by_address, (0, 0), BOUNDS).await;
        assert!(matches!(result, Err(ReadError::Malformed(_))), "{result:?}");
    }

    /// The size counted for a log covers its JSON and a comma, so logs within the byte limit fit the
    /// response.
    #[test]
    fn logs_are_no_larger_than_counted() {
        for topics in 0..=4 {
            for data in [0, 1, 1_000] {
                let log = Log {
                    block_hash: Some(X),
                    block_number: Some(u64::MAX >> 8),
                    block_timestamp: Some(u64::MAX >> 8),
                    transaction_hash: Some(X),
                    transaction_index: Some(u32::MAX.into()),
                    log_index: Some(u32::MAX.into()),
                    inner: log(A, &vec![X; topics], data),
                    removed: false,
                };
                let json = serde_json::to_string(&log).unwrap();
                assert!(json.len() < log_json_bytes(&log.inner), "{json}");
            }
        }
    }
}
