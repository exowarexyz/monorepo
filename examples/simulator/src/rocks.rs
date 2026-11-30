//! Naive reference storage for local development. User keys and values are written as-is to
//! RocksDB's default column family, in descending key order (see `state_cf_options`). A `log`
//! column family keeps one row per commit group, the exact `log.stream.v1.GetResponse` bytes the
//! stream service serves for that sequence, loaded on demand. A `meta` column family holds the
//! state-floor row, the log-floor row, the retention rule and the prune policies. Both store
//! their keys in ascending order.
//!
//! Everything is addressed by key. Recovery and pruning never assume which SST files rows live
//! in for their correctness, so RocksDB is free to place and compact them however it likes.
//!
//! # Write pipeline
//!
//! ```text
//!                                          stage workers
//!   put a --+                             +--> wave 6 --+
//!   put b --+   requests          waves   |             |   groups
//!   put c --+-----------> prepare --------+--> wave 7 --+-----------> commit --wake-up--> merge
//!   put d --+   unbounded    |   4 queued |             |   4 queued    |      1 queued
//!     ^                      |            +--> wave 8 --+               |
//!     |                   a b -> 6                                   6, 7, 8
//!     |                   c   -> 7                                   in order
//!     |                   d   -> 8                                      |
//!     +---------- each put gets its sequence, once published -----------+
//! ```
//!
//! Stage workers finish in any order, and `commit` holds a staged group until every earlier one
//! is applied. Both queues of four are defaults of [`RocksWritePipelineConfig`], and the wake-up
//! channel has room for one.
//!
//! # One commit
//!
//! ```text
//!                              ingest log file      apply state, publish         reply
//!                                     |                       |                    |
//!   time  ----------------------------+-----------------------+--------------------+------->
//!   log row 8                         [=====================================================
//!   state rows 8                                              [=============================
//!   published        <------------------ 7 ------------------>|<------------ 8 -------------
//!                                     |                       |
//!   a crash here     8 never existed  |  open replays row 8   |  8 is complete
//! ```
//!
//! A stage worker writes each group's log row and state rows as two SST files, and `commit`
//! ingests both (see `stage_wave`). Ingestion bypasses the WAL and the memtables.
//!
//! The durable log row alone defines a group. Each ingestion is atomic, and `commit` applies a
//! group's state before it ingests the next group's log row. A crash can therefore leave only
//! the newest group with a log row and no state, never a partial row or a partial state. `open`
//! re-applies the newest row above the state floor whether or not its state was complete (see
//! `replay_newest_log_row`).
//!
//! Any write failure in the pipeline is fatal. The writer panics and the next open rolls the
//! store forward (see `commit_group`).
//!
//! # Log files
//!
//! Each log row is ingested as its own file, bracketed by sentinel keys with empty values so that
//! ingestion, and `open` when the row needs no replay, can skip its payload block (see
//! `stage_log_file`). RocksDB rebuilds a column family's file list on every ingestion into it, so
//! commits slow down as the families gain files. A log file lands in the bottom level, unless a
//! file below it has a recorded upper bound equal to the new file's first key. Only a store that
//! still holds a range tombstone has such a file. The new file then lands in a level above the
//! bottom, and it can join a merge of the run listed before it.
//!
//! ```text
//!   log family, bottom level, without the merge
//!
//!   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ - - +-+
//!   |1|2|3|4|5|6|7|8| | | | | | | | | | | | | | | | | | | | | | | | |     |N|
//!   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ - - +-+
//!   |<------ N files after N commits, and every ingestion walks all N ----->|
//!
//!   with the merge
//!
//!   +-----------------+-----------------+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ - - +-+
//!   | 1 ..            |                 | | | | | | | | | | | | | | |     |N|
//!   +-----------------+-----------------+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ - - +-+
//!   |<--------- merged files ---------->|<-------- not merged yet --------->|
//! ```
//!
//! `commit` wakes the merge every `log_merge_files` groups, 1,024 by default (see
//! `plan_log_merge`). The merge copies each row with its sentinels, evicted rows included. The
//! store writes no range tombstone. One that a store already holds still hides the rows under it,
//! and a merge whose run it overlaps drops them.
//!
//! # Floor and retention
//!
//! Evicting a batch moves a number and deletes nothing. A retention rule (see the [`Retention`]
//! impl) and the log floor, a meta row each, give the cutoff below which a read finds no batch (see
//! `Frontiers::retained`). The cutoff follows the published frontier by itself, so a Put does no
//! work for a rule. The log floor keeps a batch evicted when the rule that evicted it is replaced
//! or cleared.
//!
//! `open` raises the log floor past rows that are missing at the cutoff, in a store whose log lost
//! them to a range tombstone, and stores it (see `raise_log_floor_to_first_row`). From then on a
//! read finds every batch from the cutoff to the published frontier. So the oldest retained batch
//! is the one at the cutoff, or batch 1 under a cutoff of 0, and a lookup of it reads nothing (see
//! `Frontiers::oldest_retained`).
//!
//! ```text
//!   sequence      1 ......................... 40 | 41 ........ 55 | 56 ...... 64
//!   log files     [ merged, all below the cut ]  [ merged, cut inside ]  [ ] [ ] [ ]
//!                                                       ^ cutoff 48
//!   reads         a batch below 48 is not found, whatever is on disk
//!   wake-up       the first file is dropped whole, and the second stays
//! ```
//!
//! The merge worker frees the space, at start and at each wake-up (see `evict_log_files`). It
//! drops every file of levels one to the bottom whose recorded key range lies below the cutoff,
//! stopped at one above the published frontier, without reading it. A file that the cutoff falls
//! inside stays, evicted rows included, until the cutoff has passed the last key it records.
//!
//! A step leaves a dead file that is in a running compaction. What that compaction writes in its
//! place can go in a later step, after the cutoff rises or the store reopens. No step drops a
//! file in level zero, and such a file leaves only when a compaction moves it.
//!
//! `open` derives the frontier from the newest log row on disk and the state floor, a meta row.
//! An eviction step that takes the newest row first raises the state floor to the published
//! frontier, and `open` raises it to a row it re-applies. So the frontier never falls below a
//! sequence the store issued, even after every log file is dropped.
//!
//! # Background jobs
//!
//! RocksDB compacts the state family on background threads, and each log merge is a manual
//! compaction on them. [`RocksEngineConfig::max_background_jobs`] is the budget for the flushes
//! and compactions that RocksDB starts by itself. A commit does not wait for the state family's
//! compactions. When they fall behind, state files gather in level zero, where each adds to the
//! work of a commit and a state read may have to look into each. A deployment whose Puts slow
//! down while level zero grows needs more jobs or a disk that writes more.
//!
//! RocksDB stops every write that goes through its WAL while one column family holds as many
//! level-zero files as its stop trigger, and a stopped write holds back every ingestion queued
//! behind it. The store's meta rows go through the WAL. So the state family's triggers are out of
//! reach (see `state_cf_options`), and a backlog of state files stops no write. The meta and log
//! families keep RocksDB's limits, and a commit can still wait for another write, for a flush or
//! for a lock inside RocksDB.
//!
//! # Key pruning
//!
//! Pruning is lazy by design. A Prune call stores the request's document in a meta row, in place of
//! the document stored before, and replies. Its policies are compiled from the bytes it stores,
//! before they are written, and handed to the state family's compaction filters once the row is
//! durable (see `RocksStore::install_prune_policies` and `PruneFilter`). The rows a policy removes
//! leave later, when RocksDB compacts the files that hold them, and the store schedules no
//! compaction for that.
//!
//! ```text
//!   Prune call   -----------[ write row ][ swap ]--> reply
//!                                       |       |
//!   meta row     .......................[############ stored document ##########################
//!   policies     ...............................[####### compiled policies #####################
//!                                                                 |                   |
//!                                                                 v                   v
//!   compactions  -----------[ started before the swap ]----[ newer files ]-----[ every file ]--->
//!   a read finds k1 and k8 ..............................................| k1 ..............| none
//!
//!   # held from here on         | the compaction above has finished
//! ```
//!
//! Both rows are ones a policy of the document removes, k1 in the oldest file and k8 in a new one.
//! A compaction of the newer files removes k8, and k1 stays readable until a compaction takes the
//! oldest file.
//!
//! A filter keeps the list of compiled policies it was built with. RocksDB builds a filter when a
//! compaction starts on a range of keys, and a compaction split into several ranges builds one
//! filter per range. Every filter built after the swap applies the request's document, to rows
//! written before the call and to rows written after it, until another request replaces the
//! document. A filter built before the swap decides the rest of its range under the list it holds.
//! Its removals land when its compaction finishes, which can be after the reply, and they can take
//! rows that the request's document keeps (see `PruneFilter`).
//!
//! Which rows `KeepLatest` removes depends on the other rows of their group, and a filter is shown
//! one row at a time. The state family stores its keys in descending order, so a compaction shows
//! the rows of a group newest first where the group's keys sort together and their key order
//! follows their order values. The filter counts the rows of a group as they pass. It removes a
//! row only when it has kept at least `count` rows of the group and the row ranks below every one
//! of them (see `PruneFilter`). It decides from the rows it is shown alone.
//!
//! ```text
//!   KeepLatest 2 over group g, whose versions 1 to 7 are live
//!
//!   newer file    g|7    g|6
//!   older file                  g|5    g|4    g|3    g|2    g|1
//!
//!   a compaction of the older file is shown   g|5    g|4    g|3    g|2    g|1
//!   and decides                               keep   keep   remove remove remove
//!
//!   a later one of both files is shown        g|7    g|6    g|5    g|4
//!   and decides                               keep   keep   remove remove
//! ```
//!
//! A filter counts only the rows its compaction shows it. The first compaction is not shown
//! versions 6 and 7, so versions 4 and 5 wait for a compaction that takes them together with two
//! newer rows. A group whose keys do not sort together, or that a split compaction cuts, can keep
//! extra rows in the same way. A filter removes none of the newest `count` rows ever written to a
//! group of a `KeepLatest` policy it holds.
//!
//! `open` loads the document before the store serves. Re-applying the newest log row at open (see
//! `replay_newest_log_row`) can bring back rows of its commit group that a compaction had removed.
//! It does so once for a row, since it stores the row's sequence as the state floor. A policy that
//! is still installed can remove them again when a compaction takes them. A `KeepLatest` policy
//! does so only when that compaction also shows it `count` newer rows of their group. A row that
//! no installed policy removes stays.

#[cfg(test)]
use buffa::Message;
use buffa::{DecodeOptions, ViewEncode};
use bytes::Bytes;
use commonware_codec::{Copying, DecodeExt, Encode};
#[cfg(test)]
use exoware_sdk::common::kv::v1::Entry;
#[cfg(test)]
use exoware_sdk::log::stream::v1::GetResponse as StreamGetResponse;
use exoware_sdk::{
    common::kv::v1::EntryView,
    keys::Prefix,
    limits::{
        put_encoded_len, PutTooLarge, MAX_PUT_ENTRIES, MAX_REQUEST_MESSAGE_BYTES,
        MAX_RESPONSE_ELEMENT_MEMORY_BYTES, MAX_RESPONSE_MESSAGE_BYTES,
    },
    log::stream::v1::GetResponseView as StreamGetResponseView,
    prune_policy::{
        decode_policy_document, encode_policy_document, KeysScope, OrderEncoding, PrunePolicy,
        PrunePolicyDocument, RetainPolicy, PRUNE_POLICY_CONTROL_KEY,
    },
    retention::{validate_retention_policy, RetentionPolicy},
    selector::compile_payload_regex,
};
use exoware_server::{
    ingest::{BudgetConfig, ByteLease, DecodeBuffers, IngestBudget, RequestLease},
    Ingest, IngestError, Log, LogBatch, Prune, PutError, PutInput, Query, QueryExtra, QueryResult,
    RangeScan, RangeScanBatch, RangeScanResult, Retention, Sequence, StreamNotifier,
};
use parking_lot::Mutex;
use regex::bytes::{Captures, Regex};
use rocksdb::{
    compaction_filter::CompactionFilter,
    compaction_filter_factory::{CompactionFilterContext, CompactionFilterFactory},
    BlockBasedOptions, BottommostLevelCompaction, ColumnFamily, ColumnFamilyDescriptor,
    CompactOptions, CompactionDecision, DBCompactionStyle, DBCompressionType, DBRawIterator,
    DBRecoveryMode, IngestExternalFileOptions, Options, ReadOptions, Snapshot, SstFileWriter,
    WriteOptions, DB,
};
use std::{
    cell::Cell,
    collections::BTreeMap,
    ffi::CStr,
    marker::PhantomPinned,
    num::{NonZeroU32, NonZeroUsize},
    ops::Range,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc, Arc,
    },
    thread,
};
use tokio::sync::oneshot;
use tracing::debug;

/// Column family of the state rows, RocksDB's default one.
const STATE_CF: &str = rocksdb::DEFAULT_COLUMN_FAMILY_NAME;

/// Name of RocksDB's built-in comparator for descending keys, the order of the state column
/// family (see [`state_cf_options`]).
const STATE_COMPARATOR: &str = "rocksdb.ReverseBytewiseComparator";

/// Column family of the store's own rows, the state floor, the log floor, the retention rule and
/// the prune policies.
const META_CF: &str = "meta";

/// Meta row holding the state floor, a sequence number (see [`read_floor`]).
const SEQ_META_KEY: &[u8] = b"sequence";

/// Meta row holding the log floor, the sequence below which every batch is evicted whatever the
/// rule says (see [`Frontiers::retained`]). It is encoded like the state floor.
const LOG_FLOOR_META_KEY: &[u8] = b"log-floor";

/// Meta row holding the active sequence-log retention rule (the codec-encoded
/// [`RetentionPolicy`]). Absence of the row means no rule is installed.
const RETENTION_META_KEY: &[u8] = b"retention";

/// Meta row holding the installed prune policies as the SDK encodes a
/// [`PrunePolicyDocument`]. Absence of the row means no policy is installed.
const PRUNE_META_KEY: &[u8] = PRUNE_POLICY_CONTROL_KEY.as_bytes();

/// Default for [`RocksWritePipelineConfig::max_commit_batch_bytes`]. A larger wave commits
/// more requests at once and holds more memory while it is queued or staged. The value is a
/// round number.
const DEFAULT_COMMIT_COALESCE_MAX_BATCH_BYTES: usize = 16 * 1024 * 1024;

/// Most entries in one sequence, the protocol's limit for one put. A wave stops coalescing at
/// the limits of a single put, so every sequence fits in one response.
const MAX_SEQUENCE_ENTRIES: usize = MAX_PUT_ENTRIES;

/// Directory inside the store path where commit groups stage their SST files, so that ingestion
/// can hard-link them into the database. Where hard links are unsupported, as across
/// filesystems, RocksDB copies the file.
const LOG_INGEST_DIR: &str = "ingest";

/// Column family of the sequence log, one row per commit group.
const LOG_CF: &str = "log";

/// Length of a log row's key, the sequence number as a big-endian `u64`. Sentinel keys are
/// one byte longer, and readers tell them from rows by that length.
const LOG_BATCH_KEY_LEN: usize = 8;

/// Bottom level of the log column family, the last of RocksDB's default seven levels. Ingested
/// log files never overlap one another, so they normally land there, and the merge rewrites
/// them within it.
const LOG_BOTTOM_LEVEL: i32 = 6;

/// Default for [`RocksWritePipelineConfig::log_merge_files`]. The value is a round number.
const DEFAULT_LOG_MERGE_FILES: usize = 1024;

/// Size at which the merge cuts its output files. Larger files leave fewer for every commit
/// to pay for, and a file keeps its evicted rows on disk until the retention cutoff has passed
/// its last row. The value is a round number.
const LOG_MERGE_TARGET_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Log files below this size are merged with their small neighbors. A merge's last output file can
/// fall below it and be merged again, so this also bounds what a merge rewrites of an earlier
/// one's output. The value equals RocksDB's default target file size.
const LOG_MERGE_SMALL_BYTES: u64 = 64 * 1024 * 1024;

/// Most bytes of bottom-level files one merge selects. This bounds a merge's temporary disk use
/// and the size of each merge a closing store waits for, unless a range tombstone that the store
/// already holds overlaps the run and widens the compaction to every file it covers. The value
/// is a round number.
const LOG_MERGE_PASS_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Most files per pass, four times the default trigger. RocksDB picks them in quadratic time
/// under the database mutex that commits and snapshots need. Planning also lists every live
/// file in every family under that mutex, regardless of the pass bounds.
const LOG_MERGE_PASS_FILES: usize = 4096;

/// Size at which compaction cuts the state files it writes below level zero. Large files keep
/// down the file count that every state ingestion pays for. The value is four times RocksDB's
/// default target file size.
const STATE_TARGET_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Threads in the bottom-priority pool of RocksDB's default environment, which every database on
/// it in the process shares. Two let a log merge run beside a last-level state compaction. A job
/// on the pool counts against `max_background_jobs`, so a thread adds no compaction slot.
const BOTTOM_POOL_THREADS: i32 = 2;

/// Default for [`RocksEngineConfig::max_background_jobs`]. RocksDB gives six of eight jobs to
/// compactions and two to flushes. The value is a round number.
const DEFAULT_BACKGROUND_JOBS: u32 = 8;

/// Default for [`RocksEngineConfig::compaction_readahead_size`], RocksDB's default.
const DEFAULT_COMPACTION_READAHEAD_BYTES: usize = 2 * 1024 * 1024;

/// Name prefix of every writer thread. A failed write is fatal to the store and panics its writer
/// thread, so a process can abort when a thread with this prefix panics.
pub const WRITER_THREAD_PREFIX: &str = "simulator-rocks-";

/// Default for [`RocksWritePipelineConfig::stage_workers`] and
/// [`RocksWritePipelineConfig::max_queued_waves`]. Each added worker or queue slot lets one more
/// wave stage or wait and holds that wave's payload in memory. The value is a round number.
const DEFAULT_STAGE_WORKERS: usize = 4;

/// Flat memory charge for one request, added to the charges that grow with its rows (see
/// [`writer_growth`]). The value is a round number.
const WRITER_OVERHEAD: usize = 16 * 1024;

/// A resource dropped strictly after the database has closed (see [`Database`]).
type Closer = Box<dyn std::any::Any + Send + Sync>;

/// The open RocksDB handle plus everything that must outlive it.
///
/// Every holder of the database (store clones, the writer threads, open range-scan cursors,
/// in-flight blocking reads) shares one `Arc<Database>`, so the database closes exactly when
/// the last holder drops, wherever that happens. A closer attached at open drops strictly
/// after the database (fields drop in declaration order).
struct Database {
    db: DB,
    /// Dropped only after `db`: any resource that must outlive the open database. For a
    /// store opened with [`RocksStore::open_owned`], this is the owner whose drop deletes
    /// the data directory (for example a `tempfile::TempDir`).
    _closer: Option<Closer>,
}

impl std::ops::Deref for Database {
    type Target = DB;

    fn deref(&self) -> &DB {
        &self.db
    }
}

/// A snapshot and its published sequence, captured under the publication lock.
struct OwnedRocksSnapshot {
    snapshot: Snapshot<'static>,
    sequence_number: u64,
    /// The database that `snapshot` reads. `_db` keeps it open.
    db: &'static DB,
    _db: Arc<Database>,
}

impl OwnedRocksSnapshot {
    fn capture(db: Arc<Database>, frontiers: &Frontiers) -> Self {
        let _guard = frontiers.persist.lock();
        // SAFETY: `_db` keeps `db_ref` alive, and fields drop in declaration order,
        // so `snapshot` is released before its database.
        let db_ref: &'static DB = unsafe { &(*Arc::as_ptr(&db)).db };
        Self {
            snapshot: db_ref.snapshot(),
            sequence_number: frontiers.published.load(Ordering::Acquire),
            db: db_ref,
            _db: db,
        }
    }

    /// Reads `keys` from the state family as of the snapshot. The values are in the order of
    /// `keys`.
    fn multi_get(&self, keys: &[Bytes]) -> Result<Vec<Option<Bytes>>, String> {
        let mut options = ReadOptions::default();
        options.set_snapshot(&self.snapshot);
        let state_cf = self
            .db
            .cf_handle(STATE_CF)
            .expect("state CF must exist (created on open)");

        // RocksDB answers in the order of the request and pins each value where it holds it, so
        // a value is copied once, into the reply. The keys are in the request's order and not
        // the family's, so RocksDB is told that they are unsorted.
        self.db
            .batched_multi_get_cf_opt(state_cf, keys, false, &options)
            .into_iter()
            .map(|value| {
                let value = value.map_err(|e| e.to_string())?;
                Ok(value.map(|value| Bytes::copy_from_slice(&value)))
            })
            .collect()
    }
}

/// The iterator drops before its snapshot, which drops before the database.
struct OwnedRocksIterator {
    iter: DBRawIterator<'static>,
    _snapshot: OwnedRocksSnapshot,
}

impl OwnedRocksIterator {
    fn new(snapshot: OwnedRocksSnapshot, mut options: ReadOptions) -> Self {
        options.set_snapshot(&snapshot.snapshot);
        let iter = snapshot.db.raw_iterator_opt(options);
        Self {
            iter,
            _snapshot: snapshot,
        }
    }
}

struct RocksRangeScanState {
    iterator: OwnedRocksIterator,
    start: Bytes,
    limit: usize,
    forward: bool,
    /// Whether a reverse scan compares each key with `start`, because the iterator has no bound
    /// that stands for it.
    checks_start: bool,
    /// Whether the iterator stands on a row that no page has returned. The seek leaves it so.
    unread: bool,
    emitted: usize,
    done: bool,
}

impl RocksRangeScanState {
    /// Creates the scan of a range and seeks its iterator to the first row. The seek runs on the
    /// caller's thread, as the lookup of a point read does. A scan with a limit of zero does not
    /// seek.
    ///
    /// ```text
    ///   stored order         e      d      c      b      a
    ///
    ///   forward over [b, d]         d  <-  c  <-  b          seeks back to b, then steps backward
    ///   reverse over [b, d]         d  ->  c  ->  b          seeks to d, then steps forward
    /// ```
    ///
    /// The state family stores its keys in descending order (see `state_cf_options`). So a
    /// forward scan walks RocksDB's iterator backward, from the smallest key at or above `start`.
    /// A reverse scan walks it forward, from the largest key at or below `end`, or from the first
    /// stored key when `end` is empty.
    ///
    /// Where RocksDB can express the far end of the range, the iterator carries it as a bound.
    /// A step past the last row of the range then stops at the bound, and passes no removed row
    /// beyond it:
    ///
    /// ```text
    ///   scan      far end   bound, in the iterator's order
    ///   forward   `end`     lower bound `end`, which RocksDB includes as the range does
    ///   reverse   `start`   upper bound, which RocksDB excludes. A `start` that ends in a zero
    ///                       byte has the bound `start` without that byte, since no key lies
    ///                       between the two. Any other `start` has no key right below it, and
    ///                       the scan compares each key with it.
    /// ```
    ///
    /// An empty `end` or `start` leaves that side of the range open, without a bound.
    fn new(
        snapshot: OwnedRocksSnapshot,
        start: Bytes,
        end: Bytes,
        limit: usize,
        forward: bool,
    ) -> Self {
        let mut options = ReadOptions::default();
        let mut checks_start = false;
        if forward {
            if !end.is_empty() {
                options.set_iterate_lower_bound(end.as_ref());
            }
        } else {
            match start.split_last() {
                None => {}
                Some((0, below)) => options.set_iterate_upper_bound(below),
                Some(_) => checks_start = true,
            }
        }
        let mut iterator = OwnedRocksIterator::new(snapshot, options);
        let done = limit == 0;
        if !done {
            if forward {
                iterator.iter.seek_for_prev(&start);
            } else if end.is_empty() {
                iterator.iter.seek_to_first();
            } else {
                iterator.iter.seek(&end);
            }
        }
        Self {
            iterator,
            start,
            limit,
            forward,
            checks_start,
            unread: !done,
            emitted: 0,
            done,
        }
    }

    /// Moves the iterator onto the next row of the scan, unless it stands on a row that no page
    /// has returned.
    fn advance(&mut self) {
        if std::mem::take(&mut self.unread) {
            return;
        }
        if self.forward {
            self.iterator.iter.prev();
        } else {
            self.iterator.iter.next();
        }
    }

    /// Reads one page and stops at the range or item limit. The iterator moves only when another
    /// row is wanted, so a page that fills and a scan that reaches its limit make no step past
    /// their last row. Each row is copied once.
    fn next_batch(&mut self, max_items: usize) -> Result<Vec<(Bytes, Bytes)>, String> {
        if max_items == 0 || self.done {
            return Ok(Vec::new());
        }

        let mut batch = Vec::new();
        while batch.len() < max_items && !self.done {
            self.advance();
            let iter = &self.iterator.iter;
            let Some((key, value)) = iter.item() else {
                self.done = true;
                iter.status().map_err(|e| e.to_string())?;
                break;
            };
            if self.checks_start && key < self.start.as_ref() {
                self.done = true;
                break;
            }

            self.emitted += 1;
            if self.emitted >= self.limit {
                self.done = true;
            }
            batch.push((Bytes::copy_from_slice(key), Bytes::copy_from_slice(value)));
        }
        Ok(batch)
    }
}

pub struct RocksRangeScanCursor {
    state: Option<RocksRangeScanState>,
}

impl RocksRangeScanCursor {
    /// Stores scan state in an `Option` so it can be moved into `spawn_blocking` per page.
    fn new(
        snapshot: OwnedRocksSnapshot,
        start: Bytes,
        end: Bytes,
        limit: usize,
        forward: bool,
    ) -> Self {
        Self {
            state: Some(RocksRangeScanState::new(
                snapshot, start, end, limit, forward,
            )),
        }
    }
}

impl RangeScan for RocksRangeScanCursor {
    async fn next_batch(&mut self, max_items: usize) -> Result<RangeScanBatch, String> {
        let Some(mut state) = self.state.take() else {
            return Ok(RangeScanBatch::default());
        };
        let (state, result) = tokio::task::spawn_blocking(move || {
            let result = state.next_batch(max_items);
            (state, result)
        })
        .await
        .map_err(|e| format!("range scan task failed: {e}"))?;
        self.state = Some(state);
        result.map(|rows| RangeScanBatch {
            rows,
            extra: QueryExtra::default(),
        })
    }
}

/// A key's order value, decoded as the `order_by` of its policy declares. The order values of one
/// policy all have the same variant, so they compare by value.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Order {
    U64(u64),
    I64(i64),
    Bytes(Vec<u8>),
}

/// The order value of a matched key, or `None` when the key lacks the one its policy declares.
/// An integer order value is exactly eight bytes. A policy that declares no order gives every
/// key the same empty value.
fn extract_order_value(captures: &Captures<'_>, scope: &KeysScope) -> Option<Order> {
    let Some(order_by) = &scope.order_by else {
        return Some(Order::Bytes(Vec::new()));
    };
    let raw = captures.name(&order_by.capture_group)?.as_bytes();
    Some(match order_by.encoding {
        OrderEncoding::BytesAsc => Order::Bytes(raw.to_vec()),
        OrderEncoding::U64Be => Order::U64(u64::from_be_bytes(raw.try_into().ok()?)),
        OrderEncoding::I64Be => Order::I64(i64::from_be_bytes(raw.try_into().ok()?)),
    })
}

/// Builds the grouping key that scopes retention independently within a key prune policy. A
/// policy that names no group capture gives every key the same empty grouping key.
fn extract_group_key(captures: &Captures<'_>, scope: &KeysScope) -> Option<Vec<u8>> {
    let mut group_key = Vec::new();
    for group_name in &scope.group_by.capture_groups {
        let matched = captures.name(group_name)?;
        let bytes = matched.as_bytes();
        group_key.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        group_key.extend_from_slice(bytes);
    }
    Some(group_key)
}

/// One installed prune policy, compiled once when the store installs it or loads it at open.
struct CompiledPolicy {
    prefix: Prefix,
    regex: Regex,
    scope: KeysScope,
    retain: RetainPolicy,
}

impl CompiledPolicy {
    /// Compiles `policy`, or says why the store cannot apply it.
    fn compile(policy: &PrunePolicy) -> Result<Self, String> {
        let scope = policy.scope.clone();
        let prefix =
            Prefix::new(scope.selector.prefix.clone()).map_err(|e| format!("policy: {e}"))?;
        let regex = compile_payload_regex(&scope.selector.payload_regex)
            .map_err(|e| format!("policy: {e}"))?;
        Ok(Self {
            prefix,
            regex,
            scope,
            retain: policy.retain.clone(),
        })
    }

    /// The group and the order value of `key`, or `None` when the policy does not select it.
    /// The policy selects a key under its prefix when the regex's match spans the whole payload
    /// and holds every capture the policy names, with the order value in the declared encoding.
    fn member(&self, key: &[u8]) -> Option<(Vec<u8>, Order)> {
        let payload = self.prefix.strip_slice(key)?;
        let captures = self.regex.captures(payload)?;
        if captures.get(0)?.len() != payload.len() {
            return None;
        }
        let group = extract_group_key(&captures, &self.scope)?;
        let order = extract_order_value(&captures, &self.scope)?;
        Some((group, order))
    }
}

/// Decodes a prune policy row and compiles its policies, in document order. The compiled
/// policies own every byte they use, copied out of `row`.
fn compile_policy_row(row: &[u8]) -> Result<Arc<[CompiledPolicy]>, String> {
    let document = decode_policy_document(row).map_err(|e| format!("{e:#}"))?;
    document
        .policies
        .iter()
        .map(CompiledPolicy::compile)
        .collect()
}

/// The installed prune policies, shared by the Prune call and the state family's filters.
//
// The two locks are separate so that a filter never waits for an install's write. An install
// holds `install` across a synced write, and every state compaction builds a filter first.
#[derive(Default)]
struct PrunePolicies {
    /// Held by an install from its write of the meta row to its swap, so the row and `compiled`
    /// change in the same order.
    install: Mutex<()>,
    /// The policies of the meta row, compiled. A filter takes the list when it is built and
    /// keeps that list. `open` publishes the stored policies once it has read them, so a filter
    /// built before that holds the empty list.
    compiled: Mutex<Arc<[CompiledPolicy]>>,
    /// Held by a test to stop an install right before it writes the meta row. While its flag
    /// is set, that write fails without reaching RocksDB.
    #[cfg(test)]
    write_gate: Mutex<bool>,
}

impl PrunePolicies {
    /// The compiled policies, as a filter built now takes them.
    fn current(&self) -> Arc<[CompiledPolicy]> {
        self.compiled.lock().clone()
    }

    /// Replaces the compiled policies. Filters built from now on take `compiled`.
    fn publish(&self, compiled: Arc<[CompiledPolicy]>) {
        *self.compiled.lock() = compiled;
    }
}

/// Builds the state family's compaction filters.
//
// RocksDB can call `create` from several compaction threads at once, and the binding forms a
// `&mut` to this one object for each call. So the factory holds only a handle to shared
// state. The marker makes it `!Unpin`, and the compiler does not assume a `&mut` to such a
// type to be unique, since a pinned value can hold pointers into itself.
struct PruneFilterFactory(Arc<PrunePolicies>, PhantomPinned);

impl CompactionFilterFactory for PruneFilterFactory {
    type Filter = PruneFilter;

    fn create(&mut self, _context: CompactionFilterContext) -> PruneFilter {
        PruneFilter {
            policies: self.0.current(),
            run: None,
        }
    }

    fn name(&self) -> &CStr {
        c"exoware.prune"
    }
}

/// The `KeepLatest` keys of one group that a filter was shown one after another.
struct Run {
    /// Index of the group's policy in the filter's list.
    policy: usize,
    /// The group's key, as `extract_group_key` builds it.
    group: Vec<u8>,
    /// Keys of the run that the filter kept. It stops rising at the largest value it can hold.
    kept: usize,
    /// The lowest order value among the kept keys, with its key. Two keys with one order value
    /// rank by key.
    least: Option<(Order, Box<[u8]>)>,
}

/// Applies the prune policies installed when it was built to the keys of one compaction, or of
/// one range of a compaction that RocksDB splits. For each key, RocksDB shows it the newest
/// version among the files the compaction rewrites, when that version is a value, and puts a
/// tombstone in place of a version it removes. A compaction that takes the oldest file can drop
/// the tombstone, and it keeps the tombstone while an open snapshot still shows an older version
/// of the key.
///
/// A threshold rule and `DropAll` decide from the key alone. `KeepLatest` counts. The state
/// family stores its keys in descending order (see `state_cf_options`). So the keys of a group
/// reach the filter newest first where they sort together and their key order follows their
/// order values:
///
/// ```text
///   shown, in order    b|3    b|2    b|1    a|9    a|8    a|7    a|6
///   kept before it     0      1      2      0      1      2      2
///   decision           keep   keep   remove keep   keep   remove remove
///
///   the policy keeps the latest 2, and a|9 is version 9 of group a
/// ```
///
/// A run is the keys of one group that are shown one after another. A key is removed only when
/// the run has kept at least `count` keys and the key ranks below every one of them, by order
/// value and then by key. A key of another group, of another policy or of none ends the run, and
/// a later key of the first group starts a new one. So a group whose keys do not sort together
/// can keep extra keys. The filter holds one run in memory, whatever the `count`.
//
// Every key a filter is shown was written by a client. So a filter removes no key among the
// newest `count` keys ever written to a group of a `KeepLatest` policy it holds, whichever
// documents the store held before. While a store has held one document only, a key leaves a
// group in no other way, so those keys are also the group's newest `count` live keys.
//
// A shown key can be an older copy of a key that a filter removed, when the tombstone is in a
// newer file that the compaction does not take. Under one document that is harmless, because
// `count` written keys rank above the removed key and so above every key it helps to remove.
// After a document is replaced by a different one, a key that the earlier document removed can
// still be counted when an older copy of it is shown. So such a group can keep fewer than
// `count` of the keys that remain.
//
// The filter decides from the keys its compaction shows it alone. A newer key of the group in a
// file the compaction did not take is not counted, and neither is one in another range of a
// split compaction. A key that is kept for that reason stays until a compaction shows it
// together with `count` newer keys of its group.
//
// RocksDB does not run the filter on flushes or ingested files, so a row a policy removes leaves
// only when a compaction takes the file that holds it. The filter never writes to the database
// or takes the publication lock.
//
// A removal does not advance the store's sequence, and a snapshot does not shield the version
// of a row that a compaction removes. What a query sees depends on when its read starts,
// because RocksDB fixes the files a read uses at that moment. A point read or a multi-key read
// sees all the removals of a finished compaction or none of them. A range cursor keeps the
// files it opened on for all its pages.
//
// A query that captured its snapshot before a compaction finished and starts its read afterward
// misses a row when the version that compaction removed is the one its snapshot showed. A query
// whose snapshot predates the removed version still sees the version that snapshot showed,
// until a compaction removes that one too. The `count` rows that let `KeepLatest` remove a
// version can be newer than that snapshot, so such a query can find fewer than `count` rows of
// a group.
//
// A filter keeps the policy list it was built with. RocksDB builds a filter when a compaction
// starts on a range of keys, and a compaction split into several ranges builds one filter per
// range. A request can replace the stored document while filters run, and such a filter decides
// the rest of its range under the list it holds.
//
// The removals of such a filter land when its compaction finishes, and that can be after the
// request is answered. They take only rows written before the compaction started, and they can
// take rows that the request's document keeps. So a group can hold fewer rows than a
// `KeepLatest` policy of the request keeps.
struct PruneFilter {
    /// The policies the store held when this filter was built.
    policies: Arc<[CompiledPolicy]>,
    /// The run that the key shown last belongs to, if it was a `KeepLatest` key.
    run: Option<Run>,
}

impl CompactionFilter for PruneFilter {
    fn filter(&mut self, _level: u32, key: &[u8], _value: &[u8]) -> CompactionDecision {
        // The run ends here unless this key continues it.
        let run = self.run.take();

        // Policy prefixes never nest, so at most one policy selects a key.
        let Some((index, policy)) = self
            .policies
            .iter()
            .enumerate()
            .find(|(_, policy)| policy.prefix.matches(key))
        else {
            return CompactionDecision::Keep;
        };

        // A `KeepLatest` policy with no group capture gives every key the same empty group (see
        // `extract_group_key`), and the filter counts no rows in that group. It keeps every key
        // under such a policy whether or not the policy selects it, so the regex is not run.
        if matches!(policy.retain, RetainPolicy::KeepLatest { .. })
            && policy.scope.group_by.capture_groups.is_empty()
        {
            return CompactionDecision::Keep;
        }
        let Some((group, order)) = policy.member(key) else {
            return CompactionDecision::Keep;
        };
        let removes = match policy.retain {
            RetainPolicy::DropAll => true,

            // The SDK accepts a threshold only over `u64_be` order values.
            RetainPolicy::GreaterThan { threshold } => order <= Order::U64(threshold),
            RetainPolicy::GreaterThanOrEqual { threshold } => order < Order::U64(threshold),
            RetainPolicy::KeepLatest { count } => {
                let mut run = run
                    .filter(|run| run.policy == index && run.group == group)
                    .unwrap_or(Run {
                        policy: index,
                        group,
                        kept: 0,
                        least: None,
                    });

                // The key ranks below every kept key of its run when it ranks below the least
                // of them. A removed key is not counted, so `count` kept keys rank above each
                // key the run removes.
                let below = run
                    .least
                    .as_ref()
                    .is_some_and(|(least, least_key)| (&order, key) < (least, &**least_key));
                let removes = below && run.kept >= count;
                if !removes {
                    run.kept = run.kept.saturating_add(1);
                    if below || run.least.is_none() {
                        run.least = Some((order, key.into()));
                    }
                }
                self.run = Some(run);
                removes
            }
        };
        if removes {
            CompactionDecision::Remove
        } else {
            CompactionDecision::Keep
        }
    }

    fn name(&self) -> &CStr {
        c"exoware.prune"
    }
}

/// The retention rule and the log floor in memory. They equal their meta rows once the setter
/// that wrote the rows has swapped them in.
struct LogRetention {
    /// The installed rule, if any.
    rule: Option<RetentionPolicy>,
    /// Sequence below which every batch is evicted whatever the rule says. It never falls.
    floor: u64,
}

/// Sequence frontiers shared by the store and its writer stages.
struct Frontiers {
    /// Highest sequence whose log and state rows are durably committed.
    published: AtomicU64,
    /// Serializes state ingestion, publication, and snapshot capture. A retention setter holds it
    /// from its reading of the cutoff until it has computed its reply. So the published frontier
    /// stands still while a rule is replaced, and one setter at a time writes the rule row and
    /// the log floor row.
    persist: Mutex<()>,
    /// The rule and the log floor that reads apply. Only a setter swaps the pair, after its
    /// rows are durable. The lock is held to read the pair or to swap it, never across a disk
    /// write.
    retention: Mutex<LogRetention>,
}

impl Frontiers {
    const fn new(published: u64, retention: LogRetention) -> Self {
        Self {
            published: AtomicU64::new(published),
            persist: Mutex::new(()),
            retention: Mutex::new(retention),
        }
    }

    /// The retained window of the log, as its exclusive cutoff and the published frontier. A
    /// batch below the cutoff is evicted, and a group above the frontier is not yet published.
    ///
    /// ```text
    ///   sequence        1 ........ 40 | 41 ........ 48 | 49 ........ 64 | 65
    ///   log floor 41    ------------->|                                 ^ published 64
    ///   rule floor 49   ------------------------------>|
    ///   cutoff 49                                      |<-- retained -->|
    /// ```
    ///
    /// The cutoff is the larger of the log floor and the rule's floor at the published frontier,
    /// here that of `KeepLatest` 16. It moves with the frontier and nothing is written for it. It
    /// can be above the frontier.
    fn retained(&self) -> (u64, u64) {
        // The frontier is read under the lock. A setter swaps the pair while it holds the
        // publication lock, so no cutoff under a replaced rule is above the floor that the swap
        // stored, and a batch that was evicted under that rule stays evicted.
        let retention = self.retention.lock();
        let published = self.published.load(Ordering::Acquire);
        let rule_floor = retention
            .rule
            .as_ref()
            .map_or(0, |rule| retention_floor(rule, published));
        (retention.floor.max(rule_floor), published)
    }

    /// Lowest retained sequence, or `None` when no batch is retained. Sequences start at 1, so
    /// under a cutoff of 0 the lowest is 1.
    ///
    /// The retained batches are one unbroken run, so the answer comes from the cutoff and nothing
    /// is read. A read finds the row of every sequence from the cutoff to the frontier:
    ///
    /// ```text
    ///   open        raises the log floor to the first row a read finds from the cutoff on and
    ///               stores it (see `raise_log_floor_to_first_row`), so no row above it is
    ///               missing. It takes the frontier from the newest row or the state floor,
    ///               and writes no log row
    ///   commit      gives a group the sequence after the last one and ingests its row before
    ///               it publishes the group
    ///   merge       copies every row of the files it rewrites that no range tombstone hides
    ///   eviction    drops only files whose rows are all below a cutoff it read, and no cutoff
    ///               read later is lower (see `evict_log_files`)
    /// ```
    ///
    /// RocksDB applies an ingestion, each compaction of a merge and a drop of files as one
    /// manifest edit, so a crash leaves each of them whole or undone.
    fn oldest_retained(&self) -> Option<u64> {
        let (cutoff, published) = self.retained();
        let oldest = cutoff.max(1);
        (oldest <= published).then_some(oldest)
    }
}

// Row backing is charged separately. These charges cover later coalescing,
// indexed sorting, compact payload owners, and encoded log output.
const fn writer_growth(entries: usize, encoded_len: usize) -> usize {
    let row = std::mem::size_of::<(Bytes, Bytes)>();
    let sort_row = std::mem::size_of::<usize>();
    encoded_len
        .saturating_mul(2)
        .saturating_add(entries.saturating_mul(2 * row + sort_row + 128))
}

const fn writer_memory(entries: usize, encoded_len: usize, capacity: usize) -> usize {
    WRITER_OVERHEAD
        .saturating_add(writer_growth(entries, encoded_len))
        .saturating_add(capacity.saturating_mul(std::mem::size_of::<(Bytes, Bytes)>()))
}

#[derive(Default)]
struct WriterMemory {
    growth: Option<ByteLease>,
    rows: Option<ByteLease>,
}

impl WriterMemory {
    fn reserve(&mut self, request: &RequestLease, bytes: usize) -> Result<(), PutError> {
        if let Some(growth) = &mut self.growth {
            growth.try_extend(bytes)?;
        } else {
            self.growth = Some(request.reserve_bytes(bytes)?);
        }
        Ok(())
    }
}

struct WriteLease {
    _memory: WriterMemory,
    _request: Arc<RequestLease>,
}

struct WriteRequest {
    /// The put's rows, until `prepare` moves them into the request's wave (see
    /// `coalesce_queued_write`).
    kvs: Vec<(Bytes, Bytes)>,
    encoded_len: usize,
    response: oneshot::Sender<Result<u64, IngestError>>,
    notifier: Option<Arc<dyn StreamNotifier>>,
    lease: Arc<WriteLease>,
}

/// One coalesced wave awaiting SST staging: every request shares a single sequence number,
/// whose log row carries all their rows in arrival order.
struct QueuedWave {
    sequence: u64,
    rows: Vec<(Bytes, Bytes)>,
    requests: Vec<WriteRequest>,
    _leases: Vec<Arc<WriteLease>>,
}

/// One staged commit group: every coalesced request shares a single sequence number, whose log
/// row carries all their rows in arrival order.
struct PreparedWrite {
    sequence: u64,
    /// Staged log SST (the group's encoded batch and its sentinel keys), ready for ingestion.
    log: PathBuf,
    /// Staged current-state SST (sorted by key, last write per key), ready for ingestion.
    state: PathBuf,
    /// Combined payload bytes staged, for debug logging.
    staged_bytes: usize,
    requests: Vec<WriteRequest>,
    _leases: Vec<Arc<WriteLease>>,
}

struct Writer {
    /// `None` only during `Drop`, which closes the channel first.
    sender: Option<mpsc::Sender<WriteRequest>>,
    handles: Vec<thread::JoinHandle<()>>,
    local_budget: Arc<IngestBudget>,
}

thread_local! {
    /// Whether this thread belongs to a write pipeline, of any store. `Drop for Writer` reads it.
    static ON_WRITER_THREAD: Cell<bool> = const { Cell::new(false) };
}

/// Spawns one thread of a write pipeline, named `role` under [`WRITER_THREAD_PREFIX`] and
/// marked as a writer thread.
fn spawn_writer_thread(role: &str, run: impl FnOnce() + Send + 'static) -> thread::JoinHandle<()> {
    thread::Builder::new()
        .name(format!("{WRITER_THREAD_PREFIX}{role}"))
        .spawn(move || {
            ON_WRITER_THREAD.set(true);
            run();
        })
        .unwrap_or_else(|error| panic!("failed to spawn the {role} thread: {error}"))
}

impl Writer {
    /// Starts the write pipeline the module docs describe: the `prepare` thread, the stage
    /// workers, the `commit` thread, and the log merge worker beside them.
    fn start(
        db: Arc<Database>,
        ingest_dir: PathBuf,
        frontiers: Arc<Frontiers>,
        write_pipeline: RocksWritePipelineConfig,
    ) -> Self {
        // Nothing has committed yet, so the published frontier is exactly the one `open`
        // derived, and sequence numbers continue from it.
        let next = frontiers.published.load(Ordering::Acquire);

        let (request_sender, request_receiver) = mpsc::channel();
        let max_commit_batch_bytes = write_pipeline.max_commit_batch_bytes.get();
        let stage_workers = write_pipeline.stage_workers.get();
        let max_queued_waves = write_pipeline.max_queued_waves.get();
        let log_merge_files = write_pipeline.log_merge_files.get();
        let local_budget = IngestBudget::new(BudgetConfig {
            max_bytes: write_pipeline.max_ingest_bytes.get(),
            ..BudgetConfig::default()
        });

        // Staged groups queue shallowly toward `commit`, which reorders them by sequence.
        let (staged_sender, staged_receiver) = mpsc::sync_channel(stage_workers);

        // The channel holds one wake-up, since an unread one covers every file ingested before
        // the merge worker reads it.
        let (merge_sender, merge_receiver) = mpsc::sync_channel(1);
        let merge = spawn_writer_thread("merge", {
            let db = db.clone();
            let frontiers = frontiers.clone();
            move || run_log_merge(db, frontiers, merge_receiver, log_merge_files)
        });

        let commit = spawn_writer_thread("commit", {
            let db = db.clone();
            move || {
                run_commit(
                    db,
                    frontiers,
                    staged_receiver,
                    next,
                    merge_sender,
                    log_merge_files,
                )
            }
        });

        // One shared bounded queue, so `prepare` blocks once `max_queued_waves` waves wait for
        // staging, and any idle worker takes the next wave.
        let (wave_sender, wave_receiver) = mpsc::sync_channel::<QueuedWave>(max_queued_waves);
        let wave_receiver = Arc::new(Mutex::new(wave_receiver));
        let stage_options = Arc::new(StageOptions::new());
        let mut handles = Vec::with_capacity(stage_workers + 3);
        for worker in 0..stage_workers {
            let db = db.clone();
            let ingest_dir = ingest_dir.clone();
            let stage_options = stage_options.clone();
            let staged_sender = staged_sender.clone();
            let wave_receiver = wave_receiver.clone();
            handles.push(spawn_writer_thread(&format!("stage-{worker}"), move || {
                run_stage(db, ingest_dir, stage_options, wave_receiver, staged_sender)
            }));
        }
        drop(staged_sender);
        drop(wave_receiver);

        let prepare = spawn_writer_thread("prepare", move || {
            run_prepare(next, request_receiver, wave_sender, max_commit_batch_bytes)
        });

        handles.insert(0, prepare);
        handles.push(commit);
        handles.push(merge);
        Self {
            sender: Some(request_sender),
            handles,
            local_budget,
        }
    }

    /// Enqueues one ingest request and resolves once `commit` has durably published it.
    async fn put_batch(&self, kvs: Vec<(Bytes, Bytes)>) -> Result<u64, IngestError> {
        // An empty batch would still cut a log row, but rejecting it keeps every sequence
        // backed by at least one entry. The RPC layer already requires at least one entry per
        // put.
        if kvs.is_empty() {
            return Err(IngestError::Internal {
                message: "cannot ingest an empty batch".to_string(),
            });
        }

        // Direct backend callers must also leave every committed sequence decodable.
        if kvs.len() > MAX_SEQUENCE_ENTRIES {
            return Err(PutTooLarge {
                entries: kvs.len(),
                max_entries: MAX_SEQUENCE_ENTRIES,
            }
            .into());
        }
        let encoded_len = put_encoded_len(
            kvs.iter()
                .map(|(key, value)| (key.as_ref(), value.as_ref())),
        );
        if encoded_len > MAX_REQUEST_MESSAGE_BYTES {
            return Err(IngestError::ResourceExhausted {
                message: "put exceeds the request message size limit".to_string(),
            });
        }

        let admission =
            self.local_budget
                .try_admit(0)
                .map_err(|error| IngestError::ResourceExhausted {
                    message: error.to_string(),
                })?;
        let request = admission.request_lease();
        let mut memory = WriterMemory::default();
        memory
            .reserve(&request, writer_memory(kvs.len(), encoded_len, kvs.len()))
            .map_err(|error| IngestError::ResourceExhausted {
                message: error.to_string(),
            })?;
        let mut admitted = Vec::with_capacity(kvs.len());
        for (key, value) in kvs {
            admitted.push((Bytes::copy_from_slice(&key), Bytes::copy_from_slice(&value)));
        }
        self.submit(admitted, encoded_len, None, memory, request)
            .await
    }

    async fn submit(
        &self,
        kvs: Vec<(Bytes, Bytes)>,
        encoded_len: usize,
        notifier: Option<Arc<dyn StreamNotifier>>,
        memory: WriterMemory,
        request: Arc<RequestLease>,
    ) -> Result<u64, IngestError> {
        let (response, result) = oneshot::channel();
        self.sender
            .as_ref()
            .expect("sender is None only during drop, which cannot overlap a call")
            .send(WriteRequest {
                kvs,
                encoded_len,
                response,
                notifier,
                lease: Arc::new(WriteLease {
                    _memory: memory,
                    _request: request,
                }),
            })
            .map_err(|_| IngestError::Internal {
                message: "rocks writer stopped".to_string(),
            })?;
        result.await.map_err(|_| IngestError::Internal {
            message: "rocks writer stopped before completing write".to_string(),
        })?
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        // Closing the request channel lets `prepare` drain it and close the wave channel. The
        // last stage worker to finish closes `commit`'s queue, and `commit` closes the merge
        // worker's channel as it exits.
        self.sender.take();

        // A queued request owns its notifier, and a notifier can hold the last handle to a
        // store, this one or another, so this can run on a writer thread. A writer thread joins
        // no pipeline. The threads of its own pipeline may need it to keep receiving, or to
        // close a channel, before they can exit. If it joined another store's pipeline, a
        // thread of that pipeline could be joining this thread's pipeline at the same moment,
        // and each would wait for the other. The stage workers, `commit` and the merge worker
        // each hold the database until they exit, so the database, and a directory the store
        // owns, outlive the pipeline's use of them without a join.
        if ON_WRITER_THREAD.get() {
            return;
        }

        // On any other thread, joining keeps the pipeline from outliving the last store handle.
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

/// Drains each byte-bounded wave of queued requests into a group with the next sequence number
/// and queues it for the stage workers. Exits when the request channel closes (store drop);
/// panics if every stage worker died, since that only happens on a fatal write error.
fn run_prepare(
    mut next: u64,
    receiver: mpsc::Receiver<WriteRequest>,
    waves: mpsc::SyncSender<QueuedWave>,
    max_commit_batch_bytes: usize,
) {
    let mut pending = None;
    while let Some(first) = pending.take().or_else(|| receiver.recv().ok()) {
        let (wave, carried) = coalesce_queued_write(&receiver, first, next, max_commit_batch_bytes);
        pending = carried;
        next = wave.sequence;
        if waves.send(wave).is_err() {
            panic!("rocks stage workers died");
        }
    }
}

/// Reports a stage worker panic to `commit`.
struct StageFailure<'a>(&'a mpsc::SyncSender<Option<PreparedWrite>>);

impl Drop for StageFailure<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            // The send waits for room as the send of a group does, so a full queue cannot lose
            // it. It fails only when `commit` is gone, and nothing waits for a group then.
            let _ = self.0.send(None);
        }
    }
}

/// Stages waves pulled from the queue shared with the other workers and hands each group to
/// `commit`. The lock is held only while waiting on the channel, never while staging. Exits
/// when the wave channel closes (store drop); panics if `commit` died, since that only
/// happens on a fatal write error. It holds the database, which it never reads, so that the
/// database stays open, and a directory the store owns stays in place, until it has finished
/// with the directory.
///
/// A worker that panics takes its group with it, and the other workers keep the channel to
/// `commit` open. `commit` would then wait without end for that group's sequence, with every
/// later group behind it.
fn run_stage(
    _db: Arc<Database>,
    ingest_dir: PathBuf,
    options: Arc<StageOptions>,
    receiver: Arc<Mutex<mpsc::Receiver<QueuedWave>>>,
    sender: mpsc::SyncSender<Option<PreparedWrite>>,
) {
    let _failure = StageFailure(&sender);
    loop {
        let Ok(wave) = receiver.lock().recv() else {
            break;
        };
        let group = stage_wave(&ingest_dir, &options, wave);
        if sender.send(Some(group)).is_err() {
            panic!("rocks commit worker died");
        }
    }
}

/// Commits staged groups strictly in sequence order (log ingestion, state ingestion, publish,
/// ack), buffering groups whose predecessors are still staging, until the group channel closes
/// (store drop). Any write failure panics inside `commit_group`. Wakes the merge worker after
/// every `log_merge_files` groups, since each adds one log file.
///
/// Panics when a stage worker died (see `run_stage`). The panic drops the groups that wait here
/// and closes the group channel, so their puts and every later put get an error.
fn run_commit(
    db: Arc<Database>,
    frontiers: Arc<Frontiers>,
    receiver: mpsc::Receiver<Option<PreparedWrite>>,
    mut committed: u64,
    merge: mpsc::SyncSender<()>,
    log_merge_files: usize,
) {
    let mut pending: BTreeMap<u64, PreparedWrite> = BTreeMap::new();
    let mut unmerged = 0;
    while let Ok(group) = receiver.recv() {
        let group = group.expect("rocks stage worker died");
        pending.insert(group.sequence, group);
        while let Some(group) = pending.remove(&(committed + 1)) {
            committed = group.sequence;
            commit_group(&db, &frontiers, group);
            unmerged += 1;
            if unmerged >= log_merge_files {
                unmerged = 0;

                // A full channel means a wake-up is already waiting.
                let _ = merge.try_send(());
            }
        }
    }

    // The channel closes only once every stage worker has exited, after handing over every
    // staged group, so a clean shutdown leaves nothing buffered.
    assert!(pending.is_empty(), "staged groups lost at shutdown");
}

/// A bottom-level log file as the merge planner sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct LogFile {
    /// Smallest key in the file.
    start: Vec<u8>,
    /// Largest key in the file.
    end: Vec<u8>,
    /// File size in bytes.
    size: u64,
}

/// Lists the log column family's bottom-level files in key order. Their key ranges are
/// disjoint, so the order is also sequence order.
fn bottom_log_files(db: &DB) -> Result<Vec<LogFile>, String> {
    let mut files: Vec<LogFile> = db
        .live_files()
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|file| file.column_family_name == LOG_CF && file.level == LOG_BOTTOM_LEVEL)
        .filter_map(|file| {
            Some(LogFile {
                start: file.start_key?,
                end: file.end_key?,
                size: file.size as u64,
            })
        })
        .collect();
    files.sort_unstable_by(|a, b| a.start.cmp(&b.start));
    Ok(files)
}

/// Picks the oldest run of adjacent small log files worth merging, as an index range into
/// `files` (bottom-level log files in key order), or `None` when there is nothing to do.
///
/// ```text
///   oldest                                                       newest
///   +-----+-----+-+-+-+-----+-+-----+-+-+-+-+-+-+-+-+-+-+-+-+-+ - - +-+
///   |#####|#####| | | |#####| |#####| | | | | | | | | | | | | |     | |
///   +-----+-----+-+-+-+-----+-+-----+-+-+-+-+-+-+-+-+-+-+-+-+-+ - - +-+
///               |<--->|     |-|     |<--------- newest run ---------->|
///               merged      stays   waits for `trigger` files
///               first
///
///   ##### a file of `LOG_MERGE_SMALL_BYTES` or more     | | a smaller one
/// ```
///
/// A run needs two files. The newest run needs `trigger` of them when that is more, or
/// `LOG_MERGE_PASS_FILES` when `trigger` is above that. One pass selects at most
/// `LOG_MERGE_PASS_FILES` files holding at most `LOG_MERGE_PASS_BYTES`.
fn plan_log_merge(files: &[LogFile], trigger: usize) -> Option<Range<usize>> {
    let small = |file: &LogFile| file.size < LOG_MERGE_SMALL_BYTES;
    let mut start = 0;
    while start < files.len() {
        if !small(&files[start]) {
            start += 1;
            continue;
        }
        let run = files[start..].iter().take_while(|file| small(file)).count();

        // The newest run is still growing, so it waits for `trigger` files. Its first file is
        // usually the small last output of the previous merge, and waiting spreads the cost of
        // rewriting that file over many new ones. It waits for at most `LOG_MERGE_PASS_FILES`,
        // since a pass takes no more however long the run grows. A run with a large file after it
        // cannot grow, so waiting would gain nothing and two files are enough.
        let needed = if start + run == files.len() {
            trigger.clamp(2, LOG_MERGE_PASS_FILES)
        } else {
            2
        };
        if run >= needed {
            // Two small files always fit. A later pass picks up any files beyond either bound.
            let mut bytes = 0;
            let taken = files[start..start + run]
                .iter()
                .enumerate()
                .take_while(|(index, file)| {
                    bytes += file.size;
                    *index < LOG_MERGE_PASS_FILES && bytes <= LOG_MERGE_PASS_BYTES
                })
                .count();
            return Some(start..start + taken);
        }
        start += run;
    }
    None
}

/// Merges the oldest run [`plan_log_merge`] picks by compacting its key range within the bottom
/// level, and reports whether there was a run to merge. Planning lists every family's live files
/// under the database mutex, regardless of the pass bounds. Checking the result lists them again.
//
// RocksDB swaps a compaction's output files for its inputs in one manifest edit, so a reader or
// a crash sees either the old files or the new ones, and every row stays readable by key. The
// compaction copies every row and sentinel, evicted ones included, except those under a range
// tombstone that the store already holds. Files ingested meanwhile sort above the range. They
// stay out of the compaction, unless one lands above the bottom level beside the run (see the
// module docs).
fn merge_log_run(db: &DB, trigger: usize) -> Result<bool, String> {
    let files = bottom_log_files(db)?;
    let Some(run) = plan_log_merge(&files, trigger) else {
        return Ok(false);
    };
    let log_cf = db
        .cf_handle(LOG_CF)
        .expect("log CF must exist (created on open)");
    let mut options = CompactOptions::default();

    // By default a manual compaction skips files that are already in the bottom level, and `Force`
    // makes it rewrite them. The store writes no range tombstone, and a store can hold one all the
    // same. When one overlaps the run, RocksDB first rewrites the bottom-level files under the
    // tombstone without their deleted rows, and `Force` then merges that output with the rest of
    // the run. That copies the surviving rows of those files twice and leaves the run merged after
    // one call. `ForceOptimized` copies them once and leaves that output apart from the rest of
    // the run.
    options.set_bottommost_level_compaction(BottommostLevelCompaction::Force);

    let start = &files[run.start].start;
    let end = &files[run.end - 1].end;
    db.compact_range_cf_opt(log_cf, Some(start), Some(end), &options);

    // The compaction reports no status, so its effect is read back from the file list. A range
    // that holds as many files as the run did was not merged.
    let left = bottom_log_files(db)?
        .iter()
        .filter(|file| file.start >= *start && file.end <= *end)
        .count();
    if left >= run.len() {
        return Err(format!(
            "compacting {} log files left {left} in their place",
            run.len()
        ));
    }
    Ok(true)
}

/// Runs one eviction step and returns the cutoff it used, the one that the dead log files are
/// dropped up to. `evicted` is the cutoff of the caller's last step, and the step does nothing
/// unless the cutoff is above it.
///
/// ```text
///   sequence     1 ........... 40 | 41 ........... 55 | 56 | 57 | .. | 64
///   log files    [    merged     ] [     merged      ] [  ] [  ]      [  ]
///                                         ^ cutoff 48                  ^ published 64
///
///   step     --[ read cutoff 48, published 64 ]--[ drop files ]-->
///   range        |<------- key 0 to the tail of 47 ------->|
///   result         dropped whole     stays, with rows 41 to 47
/// ```
///
/// RocksDB drops each file of levels one to the bottom whose recorded key range lies in the
/// range, end key included, without reading it. It leaves a file that the range cuts, a file in
/// level zero and a file in a running compaction. What that compaction writes in place of a dead
/// file can go in a later step, after the cutoff rises or the store reopens. A file in level
/// zero leaves only when a compaction moves it.
///
/// The cutoff is at most one above the published frontier. So the range ends below the row of a
/// group whose state is not applied yet, and `open` can replay that row.
///
/// `open` takes the frontier from the newest log row and the state floor, so one of the two has
/// to witness the published frontier whenever the store can stop:
///
/// ```text
///   cutoff at or below the frontier   the range ends below the frontier's row. No step took
///                                     that row, since no cutoff read before was higher. It
///                                     stays as the witness, and the step writes nothing.
///   cutoff one above the frontier     the range takes every published row. The step first
///                                     syncs the frontier as the state floor.
/// ```
///
/// The step never takes the publication lock, holds none of the store's locks across its sync or
/// its drop, and writes no log floor. A batch it drops stays below the cutoff after any crash
/// and any rule change:
///
/// ```text
///   after           the cutoff is at or above the one this step used, because
///   more Puts       under one rule and one log floor it only rises with the frontier
///   a rule change   the setter stores the old rule's cutoff as the log floor, reads it at this
///                   step's frontier or above, and no setter lowers the log floor
///   a reopen        a setter syncs its rows before its swap, and `open` syncs a log floor it
///                   raises before this worker starts. So the rule and the log floor are the
///                   ones this step read or later ones, and the witness puts the frontier at
///                   this step's or above
/// ```
///
/// The state floor stands in for the log rows when none is left to derive the frontier from.
/// `open` writes it before the worker starts and the worker writes it afterwards, each from a
/// frontier that only rises, so the state floor never falls.
fn evict_log_files(db: &DB, frontiers: &Frontiers, evicted: u64) -> Result<u64, String> {
    // Take the cutoff and the frontier from one reading. Only a cutoff that rose starts a step.
    let (cutoff, published) = frontiers.retained();
    let cutoff = cutoff.min(published.saturating_add(1));
    if cutoff <= evicted {
        return Ok(evicted);
    }

    // Store the state floor when the range takes the frontier's row. Every group at or below
    // `published` has its state applied.
    if cutoff > published {
        let meta_cf = db
            .cf_handle(META_CF)
            .expect("meta CF must exist (created on open)");
        let mut batch = rocksdb::WriteBatch::default();
        batch.put_cf(meta_cf, SEQ_META_KEY, published.to_le_bytes());
        write_synced_batch(db, batch)?;
    }

    // Drop the dead files, with the frontier's witness in place. The cutoff is above `evicted`,
    // so it is at least 1 and the sequence below it exists.
    let log_cf = db
        .cf_handle(LOG_CF)
        .expect("log CF must exist (created on open)");
    db.delete_file_in_range_cf(
        log_cf,
        &sequence_log_key(0)[..],
        &log_tail_sentinel(cutoff - 1)[..],
    )
    .map_err(|e| e.to_string())?;
    Ok(cutoff)
}

/// Drops the dead log files and merges runs until none is left or a merge fails, at start for
/// files an earlier process left and again on each wake-up from `commit`. Exits when the wake-up
/// channel closes (store drop). A merge in flight at that point finishes first, and a wake-up
/// still queued can start one more.
///
/// ```text
///   groups            1,024           2,048           3,072
///   commit   -----------+---------------+---------------+-------------------------------------->
///                       | wake-up       | queued        x not sent, one is queued
///                       v               +----------------------+
///          at start                                            v
///   merge  [ plan ] . . [ plan ][========== compact ==========][ plan ][ compact ][ plan ] . . .
/// ```
///
/// The ticks are at the default `log_merge_files`. A wake-up that finds one already queued is
/// not sent. The queued one is taken before the next plan, and a plan lists the files as they
/// are when it runs, so it covers the groups behind both. An eviction step runs before each plan
/// (see `evict_log_files`), so a plan lists none of the files that the step dropped.
fn run_log_merge(
    db: Arc<Database>,
    frontiers: Arc<Frontiers>,
    wake: mpsc::Receiver<()>,
    trigger: usize,
) {
    // Sequences start at 1, so nothing is below a cutoff of 1. Starting there, and not at the
    // stored log floor, makes the first step drop the files that an earlier process evicted and
    // left on disk.
    let mut evicted = 1;
    loop {
        // Take a pending wake-up before reading the file list, so the worker never sleeps on a
        // list older than a wake-up it consumed.
        if matches!(wake.try_recv(), Err(mpsc::TryRecvError::Disconnected)) {
            break;
        }

        // A failed step loses nothing. Reads take the cutoff from the rule and the log floor
        // either way, and the next wake-up retries the step.
        match evict_log_files(&db, &frontiers, evicted) {
            Ok(cutoff) => evicted = cutoff,
            Err(error) => {
                tracing::warn!(error = %error, "log eviction step failed and will be retried after more commits");
            }
        }
        match merge_log_run(&db, trigger) {
            Ok(true) => continue,
            Ok(false) => {}

            // A failed merge loses no row, and the next wake-up retries it. RocksDB records some
            // compaction failures, a corrupt block among them, as a background error. It then
            // fails the next commit's ingestion, which is fatal to the store.
            Err(error) => {
                tracing::warn!(error = %error, "log file merge failed and will be retried after more commits");
            }
        }
        if wake.recv().is_err() {
            break;
        }
    }
}

/// Coalesces one wave from requests already queued behind `first` without waiting for new
/// arrivals. Each wave shares one sequence number and preserves arrival order. The wave owns the
/// rows of its requests, and a request keeps what its reply needs.
///
/// ```text
///   wave 6   +---------+-------------------+
///            |    a    |         b         |
///            +---------+-------------------+
///                                   ^ soft cap        b crosses it and stays
///
///   wave 7   +---------------+ - - - - - - - - - +
///            |       c       |         d         :    c and d together pass the limits
///            +---------------+ - - - - - - - - - +    of one put, so d opens wave 8
/// ```
///
/// The soft cap compares `max_batch_bytes` with twice the wave's payload bytes, and it keeps
/// the crossing request so a single large request can still make progress. Before a request
/// joins a wave, the wave is checked against the entry count and encoded size of a single put,
/// so a sequence always fits one response.
fn coalesce_queued_write(
    receiver: &mpsc::Receiver<WriteRequest>,
    first: WriteRequest,
    from: u64,
    max_batch_bytes: usize,
) -> (QueuedWave, Option<WriteRequest>) {
    let sequence = from
        .checked_add(1)
        .expect("rocks sequence number overflowed");
    let mut leases = Vec::new();
    let mut requests = Vec::with_capacity(1);
    let mut rows: Vec<(Bytes, Bytes)> = Vec::with_capacity(first.kvs.len());
    let mut staged_bytes = 0usize;
    let mut encoded_bytes = 0;
    let mut request = first;
    let mut carried = None;

    loop {
        if !rows.is_empty()
            && (request.kvs.len() > MAX_SEQUENCE_ENTRIES.saturating_sub(rows.len())
                || request.encoded_len > MAX_REQUEST_MESSAGE_BYTES.saturating_sub(encoded_bytes))
        {
            carried = Some(request);
            break;
        }

        encoded_bytes += request.encoded_len;
        // Payload counted twice: once as state rows and once inside the encoded log batch.
        staged_bytes += 2 * request
            .kvs
            .iter()
            .map(|(k, v)| k.len() + v.len())
            .sum::<usize>();
        leases.push(request.lease.clone());

        // The wave takes the rows. The stage worker that drops the wave then frees them, and
        // `commit`, the one thread every group passes through, replies without freeing a row.
        rows.extend(std::mem::take(&mut request.kvs));
        requests.push(request);
        if staged_bytes >= max_batch_bytes {
            break;
        }

        match receiver.try_recv() {
            Ok(next_request) => request = next_request,
            Err(_) => break,
        }
    }

    (
        QueuedWave {
            sequence,
            requests,
            rows,
            _leases: leases,
        },
        carried,
    )
}

/// Name of the staged file of `kind` (`log` or `state`) for `sequence`. The sequence is written
/// as 20 digits, the width of the largest `u64`.
fn staged_file_name(kind: &str, sequence: u64) -> String {
    format!("{kind}-{sequence:020}.sst")
}

/// Whether `name` is one that [`staged_file_name`] gives a file.
fn is_staged_file_name(name: &str) -> bool {
    ["log", "state"].into_iter().any(|kind| {
        name.strip_prefix(kind)
            .and_then(|rest| rest.strip_prefix('-'))
            .and_then(|rest| rest.strip_suffix(".sst"))
            .and_then(|digits| digits.parse().ok())
            .is_some_and(|sequence| name == staged_file_name(kind, sequence))
    })
}

/// Options of the SST files that a store stages, one set for each family that takes them. A store
/// builds them once and its stage workers share them, so no staged file builds a table factory or
/// a filter policy of its own. No two stores share them.
struct StageOptions {
    /// Options of a staged log file (see [`log_cf_options`]).
    log: Options,
    /// Options of a staged state file (see [`state_cf_options`]).
    state: Options,
}

impl StageOptions {
    fn new() -> Self {
        Self {
            log: log_cf_options(),
            state: state_cf_options(),
        }
    }
}

/// Stages one wave's two SST files in parallel, the log SST on this thread and the sorted state
/// SST on a scoped thread. A staging failure is fatal, and the next open removes leftover files.
fn stage_wave(ingest_dir: &Path, options: &StageOptions, wave: QueuedWave) -> PreparedWrite {
    let sequence = wave.sequence;
    let rows = &wave.rows;
    let log = ingest_dir.join(staged_file_name("log", sequence));
    let state = ingest_dir.join(staged_file_name("state", sequence));
    let (log_result, state_result) = thread::scope(|scope| {
        let state_task = thread::Builder::new()
            .name(format!("{WRITER_THREAD_PREFIX}stage"))
            .spawn_scoped(scope, || {
                ON_WRITER_THREAD.set(true);
                stage_state_file(&options.state, &state, rows)
            })
            .expect("failed to spawn SST staging thread");
        let log_result = stage_log_file(&options.log, &log, sequence, rows);
        (
            log_result,
            state_task.join().expect("state staging thread panicked"),
        )
    });
    let log_bytes = log_result.unwrap_or_else(|error| panic!("failed to stage log SST: {error}"));
    let state_bytes =
        state_result.unwrap_or_else(|error| panic!("failed to stage state SST: {error}"));
    drop(wave.rows);
    PreparedWrite {
        sequence,
        requests: wave.requests,
        _leases: wave._leases,
        log,
        state,
        staged_bytes: log_bytes + state_bytes,
    }
}

/// Stages the log SST, one row mapping the group's sequence to the exact encoded batch the
/// stream service serves, bracketed by the sentinel keys. Built with [`log_cf_options`], like
/// the files the merge writes.
///
/// ```text
///   key order -->
///   +--------+---------+--------+--------+---------+--------+
///   |  head  |   row   |  tail  |  head  |   row   |  tail  |
///   |  6+01  |    7    |  7+00  |  7+01  |    8    |  8+00  |
///   +--------+---------+--------+--------+---------+--------+
///     empty    payload   empty    empty    payload   empty
///   |<------- file of 7 ------->|<------- file of 8 ------->|
///   |<---------------- or one merged file ----------------->|
///        ^                 ^
///        +-----------------+--- the blocks looked up for the first and last key of file 7
///
///   6+01 is the key of sequence 6 followed by the byte 01
/// ```
///
/// A sentinel has an empty value, and every key has its own block, so the lookups for a file's
/// first and last key land on blocks without a payload.
fn stage_log_file(
    options: &Options,
    path: &Path,
    sequence: u64,
    rows: &[(Bytes, Bytes)],
) -> Result<usize, String> {
    let payload = encode_log_value(sequence, rows);
    let mut writer = SstFileWriter::create(options);
    writer.open(path).map_err(|e| e.to_string())?;
    writer
        .put(log_head_sentinel(sequence), b"")
        .map_err(|e| e.to_string())?;
    writer
        .put(sequence_log_key(sequence), &payload)
        .map_err(|e| e.to_string())?;
    writer
        .put(log_tail_sentinel(sequence), b"")
        .map_err(|e| e.to_string())?;

    // `finish` syncs the file before it is linked into the DB.
    writer.finish().map_err(|e| e.to_string())?;
    Ok(LOG_BATCH_KEY_LEN + payload.len())
}

/// The head sentinel is the previous sequence's key with a trailing `1`, so the files of
/// consecutive sequences stay disjoint (see the figure on `stage_log_file`). Readers that iterate
/// rows skip keys of this length, and `open` seeks to the head sentinel of the cutoff and reads it
/// in place of the row.
fn log_head_sentinel(sequence: u64) -> [u8; LOG_BATCH_KEY_LEN + 1] {
    // Sequences start at 1. A wrapped subtraction here would name a key above every row.
    assert!(sequence > 0, "log sequences must start at 1");
    let mut key = [0u8; LOG_BATCH_KEY_LEN + 1];
    key[..LOG_BATCH_KEY_LEN].copy_from_slice(&sequence_log_key(sequence - 1));
    key[LOG_BATCH_KEY_LEN] = 1;
    key
}

/// The tail sentinel is this sequence's key with a trailing `0`. It sorts after the row and
/// before the next sequence's head sentinel.
fn log_tail_sentinel(sequence: u64) -> [u8; LOG_BATCH_KEY_LEN + 1] {
    let mut key = [0u8; LOG_BATCH_KEY_LEN + 1];
    key[..LOG_BATCH_KEY_LEN].copy_from_slice(&sequence_log_key(sequence));
    key
}

/// Stages the current-state SST: the group's rows sorted by key in the state family's order,
/// largest key first, with the last write per key winning (in arrival order across coalesced
/// requests). Built with [`state_cf_options`], so it is uncompressed and carries the key filter
/// that compaction writes.
fn stage_state_file(
    options: &Options,
    path: &Path,
    rows: &[(Bytes, Bytes)],
) -> Result<usize, String> {
    let mut order: Vec<usize> = (0..rows.len()).collect();

    // Arrival indices preserve the newest duplicate without a sorting workspace.
    order.sort_unstable_by(|a, b| rows[*b].0.cmp(&rows[*a].0).then_with(|| a.cmp(b)));

    // The writer requires keys that strictly advance in the family's order. Sorting by key with
    // arrival order as the tiebreak places each key's newest write last in its run, so writing
    // only the final row of every run both collapses the duplicates and keeps the write that
    // wins.
    let mut writer = SstFileWriter::create(options);
    writer.open(path).map_err(|e| e.to_string())?;
    let mut bytes = 0;
    for (index, row) in order.iter().enumerate() {
        let (key, value) = &rows[*row];
        if order
            .get(index + 1)
            .is_some_and(|next| rows[*next].0 == *key)
        {
            continue;
        }
        bytes += key.len() + value.len();
        writer
            .put(key.as_ref(), value.as_ref())
            .map_err(|e| e.to_string())?;
    }

    // `finish` syncs the file before it is linked into the DB.
    writer.finish().map_err(|e| e.to_string())?;
    Ok(bytes)
}

/// Commits one group: ingests its log row (durability), then its state file (visibility), then
/// publishes the frontier and resolves the requests. Any write failure panics. A durable log
/// row cannot be rolled back, because its sequence number must never be re-issued, so the next
/// open rolls the group forward from it.
///
/// ```text
///   commit    --[ ingest log 8 ]--[####### apply state 8, publish 8 #######]--[ reply ]-->
///   read A    ----[#]-------------------------------------------------------------------->
///                snapshot at 7
///   read B    ------------------------. . . . . . . waits . . . . . . . . .  [#]--------->
///                                                                       snapshot at 8
///   new rule  --------------[#]---------------------------------------------------------->
///                          log floor = cutoff of the old rule at 7
///
///   # holds the publication lock
/// ```
///
/// The lock is `Frontiers::persist`. A state read takes it in `OwnedRocksSnapshot::capture`. A
/// log read does not. A retention setter holds it from its cutoff until it has computed its
/// reply (`RocksStore::set_retention`). The merge worker's eviction step and key pruning never
/// take it (see `evict_log_files` and `PruneFilter`).
//
// The panic drops the group's response channels, so waiting callers observe an error even
// though the open-time repair may restore the group. This at-least-once ambiguity is accepted
// on a fatal error path.
fn commit_group(db: &DB, frontiers: &Frontiers, group: PreparedWrite) {
    assert!(!group.requests.is_empty(), "groups are never empty");
    let sequence = group.sequence;

    // The log goes first because the durable row alone defines the group (an ingested state
    // file without its log row could leave keys in the store that were never part of a
    // sequenced batch). It needs no lock against an eviction step. A step only drops files
    // whose rows are all at or below a published frontier it loaded earlier, and this sequence
    // sits above every published frontier until publish.
    ingest_staged_file(db, LOG_CF, &group.log);

    // Ingest and publish under the publication lock. A snapshot is captured under the same lock,
    // so it never holds a state row above the frontier it reports. An eviction step stores a
    // published frontier as the state floor, and the frontier moves only here, after the state
    // ingestion, so the floor covers only groups whose state is applied.
    let publish_guard = frontiers.persist.lock();
    ingest_staged_file(db, STATE_CF, &group.state);

    // Release so `current_sequence` readers only observe frontiers whose rows are readable.
    frontiers.published.store(sequence, Ordering::Release);
    drop(publish_guard);
    debug!(
        requests = group.requests.len(),
        staged_bytes = group.staged_bytes,
        sequence,
        "committed write batch"
    );
    for request in &group.requests {
        if let Some(notifier) = &request.notifier {
            notifier.advance(sequence);
        }
    }
    for request in group.requests {
        let _ = request.response.send(Ok(sequence));
    }
}

/// Moves the staged file into `cf`, by a hard link or by a copy where a link is unsupported, and
/// syncs the manifest. State reads use snapshots, and a snapshot must not see later state files.
/// Log reads use the live database, so an open snapshot need not give a disjoint log file a
/// sequence number. Failure is fatal to `commit_group`.
fn ingest_staged_file(db: &DB, cf: &str, path: &Path) {
    let handle = db.cf_handle(cf).expect("CFs exist (created on open)");
    let mut ingest_options = IngestExternalFileOptions::default();
    ingest_options.set_move_files(true);
    ingest_options.set_snapshot_consistency(cf != LOG_CF);
    db.ingest_external_file_cf_opts(handle, &ingest_options, vec![path])
        .unwrap_or_else(|error| {
            panic!(
                "failed to ingest staged SST {} into {cf}: {error}",
                path.display()
            )
        });
}

/// Writes a batch with sync enabled, so it is durable once this returns.
fn write_synced_batch(db: &DB, batch: rocksdb::WriteBatch) -> Result<(), String> {
    let mut write_options = WriteOptions::default();
    write_options.set_sync(true);
    db.write_opt(batch, &write_options)
        .map_err(|e| e.to_string())
}

/// Creates the SST staging directory and deletes files a crashed writer left behind. A leftover
/// can exist even for an ingested group. Move-ingestion links the staged file into the database,
/// or copies it where a hard link is unsupported, and unlinks the original afterward. So a crash
/// in between leaves the original behind while its rows are already visible. Deleting leftovers
/// is safe either way because the database owns its own link or copy of every ingested file.
///
/// Nothing here decides whether a group committed. The log rows on disk and the state floor do.
///
/// Only a file that carries a [`staged_file_name`] is deleted. Any other file in the directory
/// is not the store's to remove.
fn prepare_ingest_dir(store_path: &Path) -> Result<PathBuf, String> {
    let ingest_dir = store_path.join(LOG_INGEST_DIR);
    std::fs::create_dir_all(&ingest_dir)
        .map_err(|e| format!("failed to create staging directory: {e}"))?;
    for entry in std::fs::read_dir(&ingest_dir)
        .map_err(|e| format!("failed to read staging directory: {e}"))?
    {
        let entry = entry.map_err(|e| format!("failed to read staging directory: {e}"))?;
        if entry.file_name().to_str().is_some_and(is_staged_file_name) {
            std::fs::remove_file(entry.path())
                .map_err(|e| format!("failed to remove staged file: {e}"))?;
        }
    }
    Ok(ingest_dir)
}

/// Encodes a sequence number as a log-CF key that preserves numeric order in RocksDB.
const fn sequence_log_key(sequence: u64) -> [u8; LOG_BATCH_KEY_LEN] {
    sequence.to_be_bytes()
}

/// Decodes a log-CF key back into the sequence number it indexes.
fn sequence_from_log_key(key: &[u8]) -> Result<u64, String> {
    if key.len() != LOG_BATCH_KEY_LEN {
        return Err(format!("log CF key has unexpected length {}", key.len()));
    }
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&key[..8]);
    Ok(u64::from_be_bytes(raw))
}

/// The sequence that a log-CF key starts with, a row's own or the one a sentinel carries.
fn sequence_of_log_key(key: &[u8]) -> Result<u64, String> {
    sequence_from_log_key(key.get(..LOG_BATCH_KEY_LEN).unwrap_or(key))
}

/// Reads the floor row at `key`, the state floor or the log floor, defaulting to zero when the
/// row was never written. A malformed row is corruption and fails the open. Reading the state
/// floor as zero would let `open` derive a frontier below sequences the store has already issued,
/// and reading the log floor as zero would bring evicted batches back.
fn read_floor(db: &DB, key: &[u8]) -> Result<u64, String> {
    let meta_cf = db
        .cf_handle(META_CF)
        .expect("meta CF must exist (created on open)");
    match db.get_cf(meta_cf, key).map_err(|e| e.to_string())? {
        Some(bytes) => {
            let bytes: [u8; 8] = bytes.try_into().map_err(|_| {
                format!("corrupt floor meta row {:?}", String::from_utf8_lossy(key))
            })?;
            Ok(u64::from_le_bytes(bytes))
        }
        None => Ok(0),
    }
}

/// Reads the persisted retention rule. Absence of the row means no rule is installed (a cleared
/// rule deletes the row). A row that fails to decode or validate is corruption and fails the
/// open: a rule the RPC layer would reject (`keep_latest` count zero evicts like `drop_all`)
/// must not take effect just because it round-trips the codec.
fn read_retention_policy(db: &DB) -> Result<Option<RetentionPolicy>, String> {
    let meta_cf = db
        .cf_handle(META_CF)
        .expect("meta CF must exist (created on open)");
    match db
        .get_cf(meta_cf, RETENTION_META_KEY)
        .map_err(|e| e.to_string())?
    {
        Some(bytes) => {
            let policy = RetentionPolicy::decode(Copying(bytes.as_slice()))
                .map_err(|e| format!("corrupt retention rule meta row: {e}"))?;
            validate_retention_policy(&policy)
                .map_err(|e| format!("corrupt retention rule meta row: {e}"))?;
            Ok(Some(policy))
        }
        None => Ok(None),
    }
}

/// Reads the stored prune policy row and compiles its policies, or none when the row is absent.
/// A row that fails to decode or validate is corruption and fails the open.
fn read_prune_policies(db: &DB) -> Result<Arc<[CompiledPolicy]>, String> {
    let meta_cf = db
        .cf_handle(META_CF)
        .expect("meta CF must exist (created on open)");
    match db
        .get_cf(meta_cf, PRUNE_META_KEY)
        .map_err(|e| e.to_string())?
    {
        Some(row) => {
            compile_policy_row(&row).map_err(|e| format!("corrupt prune policy meta row: {e}"))
        }
        None => Ok(Arc::default()),
    }
}

/// Lowest sequence that `policy` keeps at `frontier`, the rule's own bound. The cutoff is the
/// larger of this bound and the log floor (see [`Frontiers::retained`]).
const fn retention_floor(policy: &RetentionPolicy, frontier: u64) -> u64 {
    match policy {
        RetentionPolicy::KeepLatest { count } => frontier.saturating_sub(*count).saturating_add(1),
        RetentionPolicy::GreaterThan { threshold } => threshold.saturating_add(1),
        RetentionPolicy::GreaterThanOrEqual { threshold } => *threshold,
        RetentionPolicy::DropAll => frontier.saturating_add(1),
    }
}

/// Raises the log floor to the first log row that a read finds from the cutoff on, or to one
/// above the frontier when it finds none, and stores the raised floor with a synced write. `open`
/// calls it before the writer starts.
///
/// ```text
///   sequence      1 ........... 4 | 5 ........... 8
///   log rows      under a range     [5] [6] [7] [8]
///                 tombstone
///   cutoff 0      ^ seek here       ^ first key found, the head sentinel of 5
///   log floor     0 --------------> 5
/// ```
///
/// Rows are missing at the cutoff only in a store whose log lost them to a range tombstone, below
/// a sequence that no meta row records. The tombstone can still be on disk, or a compaction can
/// have dropped it with the rows under it. The first row found is where the retained batches
/// start. In any other store the seek finds the row of the cutoff, and nothing is written.
///
/// The raised floor is durable before the first eviction step. A step can drop a file that holds
/// part of a tombstone and leave a file with rows that this part hid, and a seek then finds those
/// rows again. The stored floor keeps them evicted, so no reader, step, setter or reopened store
/// sees a floor below this one.
fn raise_log_floor_to_first_row(db: &DB, frontiers: &mut Frontiers) -> Result<(), String> {
    // No batch is retained when the cutoff is above the frontier, whatever is on disk.
    let (cutoff, published) = frontiers.retained();
    let oldest = cutoff.max(1);
    if oldest > published {
        return Ok(());
    }

    // Seek to the head sentinel of the cutoff's row. A sentinel has a block of its own, so a seek
    // that lands on one reads no payload. A seek that lands on a row without a head sentinel
    // reads the row's block. The row after a sentinel has the sequence after the one the sentinel
    // carries, and a row key carries its own.
    let log_cf = db
        .cf_handle(LOG_CF)
        .expect("log CF must exist (created on open)");
    let mut first = db.raw_iterator_cf(log_cf);
    first.seek(log_head_sentinel(oldest));
    let first = match first.key() {
        Some(key) => {
            let sentinel = u64::from(key.len() > LOG_BATCH_KEY_LEN);
            sequence_of_log_key(key)?.saturating_add(sentinel)
        }
        None => {
            first.status().map_err(|e| e.to_string())?;
            u64::MAX
        }
    };

    // A row found at the cutoff leaves the floor as it is stored. A raised floor is durable
    // before it is applied.
    if first > oldest {
        let floor = first.min(published.saturating_add(1));
        let meta_cf = db
            .cf_handle(META_CF)
            .expect("meta CF must exist (created on open)");
        let mut batch = rocksdb::WriteBatch::default();
        batch.put_cf(meta_cf, LOG_FLOOR_META_KEY, floor.to_le_bytes());
        write_synced_batch(db, batch)?;
        frontiers.retention.get_mut().floor = floor;
    }
    Ok(())
}

/// Re-applies the newest log row on disk, evicted or not, to the state column family when it is
/// above `floor`, the state floor, and stores its sequence as the state floor in the same write.
/// Returns the frontier, that sequence or else `floor`.
///
/// ```text
///   sequence           5     6     7     8
///   log rows                [6]   [7]   [8]
///
///   floor 7      ####################]   ^ re-applied       frontier 8, floor 8
///   floor 8      ##########################]   left alone   frontier 8
///
///   log rows                (none)
///   floor 8      ##########################]                frontier 8
///
///   # at or below the floor, never re-applied
/// ```
///
/// Rows are only ever ingested by sequential, atomic commits (a group's log row lands before
/// its state, and the next group's row only after that state). The newest row is therefore a
/// lower bound on the durable frontier, and at most the newest group can be missing its state.
/// Re-applying is idempotent because the row's entries are the newest writes for their keys.
///
/// A row at or below `floor` is not replayed, and its payload is not read. An eviction step
/// takes the floor from the published frontier, and this function takes it from the row whose
/// state it writes in the same batch. So the state of every group at or below the floor is
/// already applied. A crash before that batch is durable leaves the floor below the row, and
/// the next `open` repeats the repair. Ingestion is atomic, so no row is partial, and a
/// re-applied row that fails to decode is corrupt and fails the open.
///
/// Re-applying can bring back rows of the group that a compaction had removed (see
/// `PruneFilter`). A policy that is still installed can remove them again when a compaction takes
/// them, and a row that no installed policy removes stays. The stored floor keeps a later `open`
/// from bringing them back again.
fn replay_newest_log_row(db: &DB, floor: u64) -> Result<u64, String> {
    let log_cf = db
        .cf_handle(LOG_CF)
        .expect("log CF must exist (created on open)");
    let meta_cf = db
        .cf_handle(META_CF)
        .expect("meta CF must exist (created on open)");

    // Look for a key above the floor's row. The first key of a row above the floor is its head
    // sentinel, in a block of its own. Without such a key no row needs a replay, and the seek has
    // read no payload.
    //
    //   keys     ..|  row 7  |  7+00  ||  7+01  |  row 8  |  8+00  |
    //   floor 7                         ^ seek here
    let Some(above) = floor.checked_add(1) else {
        return Ok(floor);
    };
    let mut newest = db.raw_iterator_cf(log_cf);
    newest.seek(log_head_sentinel(above));
    if !newest.valid() {
        newest.status().map_err(|e| e.to_string())?;
        return Ok(floor);
    }

    // Walk back from the last key to the newest row, past the sentinels after it. Every key
    // starts with a sequence, and no row before a key has a higher one. So a key whose sequence
    // is at or below the floor ends the walk without a row to replay.
    newest.seek_to_last();
    let (sequence, value) = loop {
        let Some((key, value)) = newest.item() else {
            newest.status().map_err(|e| e.to_string())?;
            return Ok(floor);
        };
        let sequence = sequence_of_log_key(key)?;
        if sequence <= floor {
            return Ok(floor);
        }
        if key.len() == LOG_BATCH_KEY_LEN {
            break (sequence, value);
        }
        newest.prev();
    };
    let response: StreamGetResponseView<'_> = DecodeOptions::new()
        .with_max_message_size(MAX_RESPONSE_MESSAGE_BYTES)
        .with_element_memory_limit(MAX_RESPONSE_ELEMENT_MEMORY_BYTES)
        .decode_view(value)
        .map_err(|e| format!("corrupt log row for sequence {sequence}: {e}"))?;
    let mut batch = rocksdb::WriteBatch::default();
    for entry in response.entries.iter() {
        batch.put(entry.key, entry.value);
    }
    batch.put_cf(meta_cf, SEQ_META_KEY, sequence.to_le_bytes());

    // Synced: once a later commit moves the newest row past this group, a repair lost to power
    // loss would never be re-run.
    write_synced_batch(db, batch)?;
    Ok(sequence)
}

/// Application-level write pipeline options used by [`RocksStore::open`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RocksWritePipelineConfig {
    /// Soft maximum combined size (state rows plus encoded log rows) before cutting a prepared
    /// commit group.
    pub max_commit_batch_bytes: NonZeroUsize,
    /// Stage workers building wave SSTs concurrently. Each worker stages one wave at a time
    /// across two threads (log and state SSTs in parallel).
    pub stage_workers: NonZeroUsize,
    /// Coalesced waves that may queue ahead of the stage workers before `prepare` blocks. Each
    /// stage worker holds one more wave while it stages it. Groups already staged that wait in
    /// `commit` for an earlier sequence are not counted. Defaults to one queued wave per default
    /// worker.
    pub max_queued_waves: NonZeroUsize,
    /// Commit groups between wake-ups of the log merge, counted from `open`. At each wake-up, and
    /// once at `open`, the merge compacts the newest run of small log files if the run holds this
    /// many files, so a shorter run waits for a later wake-up. For that test a value of one counts
    /// as two and a value above `LOG_MERGE_PASS_FILES` as that bound, the fewest and the most
    /// files one merge takes. A smaller value leaves fewer files for every commit to pay for, and
    /// rewrites the previous merge's last, partly filled file more often. A value above the bound
    /// only leaves more files. Each wake-up also runs an eviction step, which drops log files
    /// that retention has evicted whole, so a larger value leaves them on disk for longer.
    pub log_merge_files: NonZeroUsize,
    /// Budget that the puts of [`RocksStore::put_batch`] are charged to, from admission to
    /// reply. A put is charged 16 KiB, twice its encoded size and about 330 bytes a row, which
    /// can be less than the memory that staging it holds. One that does not fit is refused as
    /// resource-exhausted. Puts that arrive through the server are charged to the server's budget
    /// instead. Defaults to the server's default budget.
    pub max_ingest_bytes: NonZeroUsize,
}

impl Default for RocksWritePipelineConfig {
    fn default() -> Self {
        Self {
            max_commit_batch_bytes: NonZeroUsize::new(DEFAULT_COMMIT_COALESCE_MAX_BATCH_BYTES)
                .expect("default commit batch byte limit must be nonzero"),
            stage_workers: NonZeroUsize::new(DEFAULT_STAGE_WORKERS)
                .expect("default stage worker count must be nonzero"),
            max_queued_waves: NonZeroUsize::new(DEFAULT_STAGE_WORKERS)
                .expect("default queued wave limit must be nonzero"),
            log_merge_files: NonZeroUsize::new(DEFAULT_LOG_MERGE_FILES)
                .expect("default log merge file count must be nonzero"),
            max_ingest_bytes: NonZeroUsize::new(BudgetConfig::default().max_bytes)
                .expect("default ingest budget must be nonzero"),
        }
    }
}

/// The RocksDB settings a deployment chooses, used by [`RocksStore::open`]. The store sets every
/// other RocksDB option itself (see `db_options`), so no setting here changes what a reopened
/// store recovers. RocksDB counts open files and jobs in a signed 32-bit integer, and the open
/// fails for a setting of either above that range.
///
/// A successful open also sizes the bottom-priority pool of the process-wide default environment
/// to `BOTTOM_POOL_THREADS` threads, whatever its size was. Every database on that environment
/// in the process then shares those threads for its last-level compactions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RocksEngineConfig {
    /// RocksDB's `max_open_files`, from which it sizes the cache of open table files. RocksDB
    /// keeps the value between 20 and the open-file limit of the process, and gives the cache
    /// ten files fewer, so this is not an exact cap on open files. It can be lower than the
    /// number of SST files. RocksDB closes the files read least recently, and the log files are
    /// rarely read back. Below the number of state files that reads probe, those reads reopen
    /// tables. Defaults to `None`, as in RocksDB, and every file then stays open.
    pub max_open_files: Option<NonZeroU32>,
    /// Budget for the flushes and compactions that RocksDB starts by itself, its
    /// `max_background_jobs`. RocksDB derives from this number how many compactions run at once.
    /// At two there is one slot, and a long last-level compaction of the state family then holds
    /// it while level-zero files pile up and ingestion slows. Compactions in the bottom-priority
    /// pool count against the same limit. Defaults to eight.
    ///
    /// RocksDB allows one flush and one compaction under any budget. A log merge is a manual
    /// compaction. RocksDB starts it without a free slot and counts it against the budget while
    /// it runs.
    ///
    /// With more than one compaction at once, or with `max_subcompactions` above one, several
    /// compaction filters run at once. Each counts only the rows of its own compaction or range,
    /// so a group whose rows two of them share can keep extra rows (see `PruneFilter`).
    pub max_background_jobs: NonZeroU32,
    /// Most ranges RocksDB splits one compaction into, each on a thread of its own, its
    /// `max_subcompactions`. Defaults to one, as in RocksDB, and no compaction is split.
    pub max_subcompactions: NonZeroU32,
    /// Bytes RocksDB writes to an SST file of its own, such as a compaction's output, between
    /// its requests that the operating system start writing them to disk, its `bytes_per_sync`.
    /// The requests spread the writeback of a file over the time it is written. They are hints,
    /// and the sync at the end of the file can still have any amount left to write. The files a
    /// commit stages make no such request. Defaults to zero, as in RocksDB, and no request is
    /// made.
    pub bytes_per_sync: u64,
    /// Bytes a compaction reads ahead in each of its input files, its
    /// `compaction_readahead_size`. Defaults to 2 MiB, RocksDB's default.
    pub compaction_readahead_size: usize,
}

impl Default for RocksEngineConfig {
    fn default() -> Self {
        Self {
            max_open_files: None,
            max_background_jobs: NonZeroU32::new(DEFAULT_BACKGROUND_JOBS)
                .expect("default background job count must be nonzero"),
            max_subcompactions: NonZeroU32::MIN,
            bytes_per_sync: 0,
            compaction_readahead_size: DEFAULT_COMPACTION_READAHEAD_BYTES,
        }
    }
}

/// RocksDB settings and application-level write pipeline options used by [`RocksStore::open`].
#[derive(Default)]
pub struct RocksConfig {
    /// The RocksDB settings a deployment chooses.
    pub engine: RocksEngineConfig,
    /// Options for the application-level ingest write pipeline.
    pub write_pipeline: RocksWritePipelineConfig,
    /// Options that `open` builds the database's options on, in place of RocksDB's defaults. A
    /// test turns on RocksDB's statistics or moves the WAL through them. The store's own options
    /// are set over them (see `db_options`).
    #[cfg(test)]
    pub(crate) base: Options,
}

/// Database-wide options, built on `base`. `open` reads the store's meta rows back from the WAL,
/// where they stay until a flush, so the options that recovery and the WAL depend on are set
/// here whatever RocksDB's defaults are. Without the retention rule or the log floor a reopened
/// store would serve batches it had evicted, and without the state floor it could start at a
/// frontier below sequences it has issued.
///
/// Fails for a setting that RocksDB's `int` cannot hold.
fn db_options(mut base: Options, engine: &RocksEngineConfig) -> Result<Options, String> {
    // Recovery replays the WAL, and it flushes what it replayed before the store serves. A row
    // that an earlier process wrote and did not sync is then durable before a read applies it.
    // The binding has no setter for either option, so RocksDB parses them.
    let mut opts = base
        .get_options_from_string("best_efforts_recovery=false;avoid_flush_during_recovery=false")
        .expect("RocksDB must know its recovery options");

    // The replay stops at the first record a crash left incomplete and keeps every record
    // before it. A synced write is whole on disk before the store replies to its request.
    opts.set_wal_recovery_mode(DBRecoveryMode::PointInTime);

    // RocksDB records a failed write to the WAL as a background error, unless the failure is a
    // busy or an incomplete write, and fails later writes while that error stands. Without the
    // option it clears the file's error and goes on appending, so a row could be acknowledged
    // behind a damaged record.
    opts.set_paranoid_checks(true);
    opts.create_if_missing(true);
    opts.create_missing_column_families(true);

    // The deployment's settings. RocksDB takes -1 files as no limit.
    let int = |name: &str, count: NonZeroU32| {
        i32::try_from(count.get())
            .map_err(|_| format!("{name} must be at most {}, got {count}", i32::MAX))
    };
    opts.set_max_open_files(match engine.max_open_files {
        Some(files) => int("max_open_files", files)?,
        None => -1,
    });
    opts.set_max_background_jobs(int("max_background_jobs", engine.max_background_jobs)?);
    opts.set_max_subcompactions(engine.max_subcompactions.get());
    opts.set_bytes_per_sync(engine.bytes_per_sync);
    opts.set_compaction_readahead_size(engine.compaction_readahead_size);
    Ok(opts)
}

/// Options for the state column family. Ingested state SSTs can overlap one another, so compaction
/// has to merge them. Universal compaction merges whole sorted runs, and compression stays off to
/// match the staged files. A ribbon filter lets a point read skip the runs that lack its key in
/// fewer bytes than a bloom filter.
///
/// RocksDB delays or stops every write that goes through its WAL, in any column family, while one
/// family holds as many sorted runs as its level-zero slowdown or stop trigger. It applies neither
/// trigger to an ingestion, so neither bounds the state family's backlog. A stopped write would
/// only hold back the ingestions that queue behind it:
///
/// ```text
///   RocksDB's write queue, under a stop trigger in reach
///
///   [ setter's meta write ] <-- [ log ingestion ] <-- [ state ingestion ] <-- ...
///     waits until compactions     each waits for the one before it,
///     shrink the backlog          and the setter holds the publication lock
/// ```
///
/// So both triggers are out of reach, at the value RocksDB itself gives a family under FIFO
/// compaction, and the state family's sorted runs stop and delay no write. The count at which
/// RocksDB adds compaction threads stays at twice the compaction trigger, since the slowdown
/// trigger only caps it.
///
/// The family stores its keys in descending order, under RocksDB's own reverse comparator. A
/// compaction then shows its filter the keys of a group newest first, where the group's keys sort
/// together and their key order follows their order values (see `PruneFilter`). The comparator is
/// part of the stored format, and RocksDB refuses to open a family under another one.
fn state_cf_options() -> Options {
    // The comparator comes first, because the options that carry it are a copy that RocksDB
    // makes of the defaults. Every other option is set on that copy.
    let mut opts = Options::default()
        .get_options_from_string(format!("comparator={STATE_COMPARATOR}"))
        .expect("RocksDB must know its reverse comparator");
    opts.set_compression_type(DBCompressionType::None);
    opts.set_bottommost_compression_type(DBCompressionType::None);
    opts.set_compaction_style(DBCompactionStyle::Universal);
    opts.set_level_zero_file_num_compaction_trigger(16);
    opts.set_level_zero_slowdown_writes_trigger(i32::MAX);
    opts.set_level_zero_stop_writes_trigger(i32::MAX);
    opts.set_target_file_size_base(STATE_TARGET_FILE_BYTES);
    let mut table = BlockBasedOptions::default();
    table.set_ribbon_filter(10.0);
    opts.set_block_based_table_factory(&table);
    opts
}

/// Turns a failed open into the store's error. RocksDB refuses a column family whose stored keys
/// were ordered by another comparator than the one it is opened with. A directory whose state
/// family holds keys in another order cannot be read in place, and its state has to be rebuilt.
/// Every other error is passed on as RocksDB gave it.
fn state_order_error(path: &Path, error: rocksdb::Error) -> String {
    // RocksDB names the comparator that the open asked for and then the one the family was
    // written under. Only the state family asks for the reverse comparator.
    let refused =
        format!("Invalid argument: {STATE_COMPARATOR}: does not match existing comparator ");
    if error.as_ref().starts_with(&refused) {
        return format!(
            "the store at {} keeps its state in another key order and must be rebuilt: {error}",
            path.display()
        );
    }
    error.to_string()
}

/// Options for the log column family and for the log files staged for ingestion into it. Log rows
/// have increasing keys and land in the bottom level. A file whose first key equals the recorded
/// upper bound of a file below it, which only a range tombstone leaves, lands in a level above
/// the bottom and can join a merge of the run listed before it. The merge cuts its output at
/// about `LOG_MERGE_TARGET_BYTES`.
fn log_cf_options() -> Options {
    let mut opts = Options::default();
    opts.set_compression_type(DBCompressionType::None);
    opts.set_bottommost_compression_type(DBCompressionType::None);
    opts.set_target_file_size_base(LOG_MERGE_TARGET_BYTES);

    // Every key gets its own block. Ingestion reads a staged file's first and last data blocks
    // to learn its key range. `open` reads the block of the first key at the cutoff and of the
    // first key above the state floor's row, in a merged file as in a staged one. Those keys are
    // sentinels with empty values, so none of these reads loads a payload. In return the index
    // holds an entry per key, and RocksDB keeps a file's index in memory while the file is open.
    let mut table = BlockBasedOptions::default();
    table.set_block_size(1);
    opts.set_block_based_table_factory(&table);
    opts
}

/// Minimal RocksDB-backed store for the simulator: batch writes plus a global sequence u64
/// plus a per-sequence log.
#[derive(Clone)]
pub struct RocksStore {
    /// Declared before `db` so the last store drop joins the writer threads before it releases
    /// its database handle. A last drop on a writer thread, of this store or another, joins
    /// nothing (see `Drop for Writer`). The stage workers, `commit` and the merge worker hold
    /// the database themselves, so neither the database nor a directory the store owns goes
    /// away under the pipeline in either case.
    writer: Arc<Writer>,
    db: Arc<Database>,
    frontiers: Arc<Frontiers>,
    /// The prune policies that the state family's compaction filters apply.
    prune: Arc<PrunePolicies>,
}

impl RocksStore {
    /// Open the store with default options, unless `config` overrides the RocksDB settings or
    /// the write-pipeline options. The database and its column families run options tuned to the
    /// store's write path (see `db_options`, `state_cf_options` and `log_cf_options`).
    ///
    /// Re-derives the durable frontier from the log rows on disk and the state-floor meta row,
    /// and re-applies the newest log row to the state column family when it is above that floor,
    /// so the current state is complete below the durable sequence even after a crash
    /// mid-commit. Restores the retention rule and the log floor, so every batch that the store
    /// evicted before stays evicted.
    ///
    /// The caller keeps the directory at `path` alive until every handle to the store (clones,
    /// open cursors, in-flight operations) has dropped and the database has closed. If a put's
    /// notifier owns a handle, the last handle can drop on a writer thread, of this store or
    /// another, and the store can keep using the directory after that drop returns, so the
    /// caller cannot tell from its handles when the directory is free.
    /// [`RocksStore::open_owned`] hands that ordering to the store instead.
    pub fn open(path: &Path, config: Option<RocksConfig>) -> Result<Self, String> {
        Self::open_database(path, config, None)
    }

    /// Open a store that owns its data directory: `directory` is dropped strictly after the
    /// database has fully closed. Every store clone, open cursor and in-flight operation, and
    /// every writer thread that uses the database or its directory, keeps the database open,
    /// and the last of them releases the directory wherever it drops, so a directory whose
    /// drop has effects (for example `tempfile::TempDir`, which deletes it) can never be torn
    /// down under a live database.
    pub fn open_owned<D>(directory: D, config: Option<RocksConfig>) -> Result<Self, String>
    where
        D: AsRef<Path> + Send + Sync + 'static,
    {
        let path = directory.as_ref().to_path_buf();
        Self::open_database(&path, config, Some(Box::new(directory)))
    }

    /// Shared open path: see [`RocksStore::open`] for the recovery contract and
    /// [`RocksStore::open_owned`] for the directory-ownership contract.
    fn open_database(
        path: &Path,
        config: Option<RocksConfig>,
        closer: Option<Closer>,
    ) -> Result<Self, String> {
        let RocksConfig {
            engine,
            write_pipeline,
            #[cfg(test)]
            base,
        } = config.unwrap_or_default();
        #[cfg(not(test))]
        let base = Options::default();
        let db_options = db_options(base, &engine)?;

        // The filter factory has to be in the options before the database opens, but the
        // policies are stored inside the database. So the factory starts with an empty cell,
        // and the stored policies go into it once they are read below. A filter built before
        // that has no policy and keeps every key of its compaction.
        let prune = Arc::new(PrunePolicies::default());
        let mut state_options = state_cf_options();
        state_options
            .set_compaction_filter_factory(PruneFilterFactory(prune.clone(), PhantomPinned));
        let cf_state = ColumnFamilyDescriptor::new(STATE_CF, state_options);
        let cf_meta = ColumnFamilyDescriptor::new(META_CF, Options::default());
        let cf_log = ColumnFamilyDescriptor::new(LOG_CF, log_cf_options());
        let db = DB::open_cf_descriptors(&db_options, path, vec![cf_state, cf_meta, cf_log])
            .map_err(|e| state_order_error(path, e))?;

        let db = Arc::new(Database {
            db,
            _closer: closer,
        });

        let ingest_dir = prepare_ingest_dir(path)?;

        // Commits do not write the state-floor meta row. The log rows are the durable record.
        let seq = replay_newest_log_row(&db, read_floor(&db, SEQ_META_KEY)?)?;

        // Restore the rule and the log floor. Every read computes the cutoff from them and the
        // frontier, which is at or above the one before, so every batch that the store evicted
        // before stays evicted.
        let retention = LogRetention {
            rule: read_retention_policy(&db)?,
            floor: read_floor(&db, LOG_FLOOR_META_KEY)?,
        };

        // Restore the prune policies so compactions keep applying them after a reopen.
        prune.publish(read_prune_policies(&db)?);

        // Start the retained batches at the first row a read finds, before any thread can read
        // the cutoff or drop a file.
        let mut frontiers = Frontiers::new(seq, retention);
        raise_log_floor_to_first_row(&db, &mut frontiers)?;
        let frontiers = Arc::new(frontiers);

        // The pool belongs to the process-wide default environment. It is sized after every step
        // of the open that returns an error, so an open that returns one leaves it alone. It is
        // sized before the writer starts, so a merge at open on that environment already finds
        // its threads.
        let mut env = rocksdb::Env::new().map_err(|e| e.to_string())?;
        env.set_bottom_priority_background_threads(BOTTOM_POOL_THREADS);

        let writer = Arc::new(Writer::start(
            db.clone(),
            ingest_dir,
            frontiers.clone(),
            write_pipeline,
        ));
        Ok(Self {
            db,
            frontiers,
            writer,
            prune,
        })
    }

    /// Returns the log column-family handle created during open.
    fn log_cf(&self) -> &ColumnFamily {
        self.db
            .cf_handle(LOG_CF)
            .expect("log CF must exist (created on open)")
    }

    /// Returns the meta column-family handle created during open.
    fn meta_cf(&self) -> &ColumnFamily {
        self.db
            .cf_handle(META_CF)
            .expect("meta CF must exist (created on open)")
    }

    /// Reads the current value for one default-column-family key.
    #[cfg(test)]
    fn get_raw(&self, key: &[u8]) -> Result<Option<Vec<u8>>, rocksdb::Error> {
        self.db.get(key)
    }

    /// Replaces the installed policies with those of `document`. Once this returns `Ok`, the
    /// document is durable and every compaction filter built from then on applies it. A filter
    /// built earlier keeps the list it was built with. A compaction split into several ranges
    /// builds one filter per range, so one that is already running can still build a filter that
    /// applies the document. The rows a policy removes leave when a compaction takes the files
    /// that hold them.
    //
    // A prune document covers keys only. Sequence-log retention is set through
    // `log.retention.v1.SetRetention` (see the `Retention` impl).
    fn install_prune_policies(&self, document: PrunePolicyDocument) -> Result<(), String> {
        // The store applies what it stores. The policies are compiled from the bytes of the row
        // before the row is written, as `open` compiles them from the stored row, so they hold
        // no buffer of the request. A filter can drop the last handle to a compiled list on a
        // compaction thread, and it then frees only memory the store allocated.
        let row = encode_policy_document(&document).map_err(|e| e.to_string())?;
        let compiled = compile_policy_row(&row)?;

        // The row is durable before the swap, so no compaction applies a policy that a crash
        // could forget.
        let _install = self.prune.install.lock();
        self.write_prune_row(row)?;
        self.prune.publish(compiled);
        Ok(())
    }

    /// Writes the prune policy row with one synced put, so the row is durable once this returns
    /// `Ok`.
    //
    // A single put reports a value that RocksDB refuses to store. A put into a write batch
    // does not report that through the binding.
    fn write_prune_row(&self, row: Vec<u8>) -> Result<(), String> {
        #[cfg(test)]
        if *self.prune.write_gate.lock() {
            return Err("the write of the prune policy row failed".to_string());
        }
        let mut synced = WriteOptions::default();
        synced.set_sync(true);
        self.db
            .put_cf_opt(self.meta_cf(), PRUNE_META_KEY, row, &synced)
            .map_err(|e| e.to_string())
    }

    /// Installs (`Some`) or clears (`None`) the retention rule and returns the oldest retained
    /// sequence under it. Once this returns `Ok`, the rule is durable and every read that starts
    /// from then on applies it, until another setter replaces it. A rule that the SDK's
    /// validation rejects is refused before anything is written.
    ///
    /// ```text
    ///   setter  --[ old rule's cutoff ]--[ write rule row, log floor row ]--[ swap ]--[ reply ]-->
    ///   commit  --. . . . . . . . . . . . . . .  waits to publish . . . . . . . . . . . . . . .-->
    /// ```
    ///
    /// The log floor rises to the cutoff under the rule that is being replaced, in the batch that
    /// stores the new rule. So a batch that the old rule evicted stays evicted under a rule that
    /// would keep it, and after the rule is cleared. A commit that is ready to publish and
    /// another setter both wait until this call has computed its reply. So the cutoff of the old
    /// rule cannot move after it is stored, and the reply is the oldest sequence retained under
    /// the rule that this call installed.
    ///
    /// Nothing is deleted here. The merge worker drops the files below the cutoff later (see
    /// `evict_log_files`).
    fn set_retention(&self, policy: Option<RetentionPolicy>) -> Result<Option<u64>, String> {
        if let Some(policy) = &policy {
            validate_retention_policy(policy).map_err(|e| e.to_string())?;
        }

        // No group is published and no other setter runs from here to the reply. A reader under
        // the old rule then never sees a cutoff above the log floor stored here, and the log
        // floor row never falls.
        let _publication = self.frontiers.persist.lock();
        let (cutoff, _) = self.frontiers.retained();

        // The rows are durable before the swap, so no read applies a rule that a crash could
        // forget.
        let mut batch = rocksdb::WriteBatch::default();
        match &policy {
            Some(policy) => batch.put_cf(self.meta_cf(), RETENTION_META_KEY, policy.encode()),
            None => batch.delete_cf(self.meta_cf(), RETENTION_META_KEY),
        }
        batch.put_cf(self.meta_cf(), LOG_FLOOR_META_KEY, cutoff.to_le_bytes());
        write_synced_batch(&self.db, batch)?;
        *self.frontiers.retention.lock() = LogRetention {
            rule: policy,
            floor: cutoff,
        };

        // The window stands still under the lock, so the reply is the oldest sequence under the
        // rule that the swap installed.
        Ok(self.frontiers.oldest_retained())
    }

    /// Flushes the state column family and then compacts the files that RocksDB picks for the
    /// manual compaction, every file the family has at that moment. It returns when RocksDB is
    /// done, and a failed compaction goes unreported. With `max_subcompactions` above one RocksDB
    /// can split the compaction into ranges, and a group that a split cuts can keep extra rows
    /// (see `PruneFilter`). It lets a test prune at a known point.
    #[doc(hidden)]
    pub fn compact_state(&self) {
        self.db.compact_range(None::<&[u8]>, None::<&[u8]>);
    }

    /// Commits a batch and returns its sequence number. Queued batches may share a sequence.
    pub async fn put_batch(&self, kvs: Vec<(Bytes, Bytes)>) -> Result<u64, IngestError> {
        // Dedicated writer threads keep blocking storage writes off Tokio workers.
        self.writer.put_batch(kvs).await
    }
}

impl Sequence for RocksStore {
    fn current_sequence(&self) -> u64 {
        self.frontiers.published.load(Ordering::Acquire)
    }
}

struct AdmittedBatch {
    kvs: Vec<(Bytes, Bytes)>,
    memory: WriterMemory,
    request: Arc<RequestLease>,
}

impl AdmittedBatch {
    fn append(
        &mut self,
        chunk: &exoware_server::ingest::PutChunk,
        encoded_len: usize,
    ) -> Result<(), PutError> {
        let count = chunk.entries().len();
        let overhead = if self.memory.growth.is_none() {
            WRITER_OVERHEAD
        } else {
            0
        };
        self.memory
            .reserve(&self.request, writer_growth(count, encoded_len) + overhead)?;
        let required = self.kvs.len() + count;
        if required > self.kvs.capacity() {
            let capacity = required.max(self.kvs.capacity().saturating_mul(2));
            let rows = self
                .request
                .reserve_bytes(capacity * std::mem::size_of::<(Bytes, Bytes)>())?;
            let mut next = Vec::with_capacity(capacity);
            next.append(&mut self.kvs);

            // Keep the old backing charged until assignment destroys it.
            self.kvs = next;
            self.memory.rows = Some(rows);
        }
        self.kvs.extend(
            chunk
                .entries()
                .map(|(key, value)| (Bytes::copy_from_slice(key), Bytes::copy_from_slice(value))),
        );
        Ok(())
    }
}

impl Ingest for RocksStore {
    async fn put(&self, input: &mut PutInput) -> Result<u64, PutError> {
        let mut batch = Some(AdmittedBatch {
            kvs: Vec::new(),
            memory: WriterMemory::default(),
            request: input.request_lease(),
        });
        let mut encoded_len = 0usize;
        while let Some(chunk) = input.next_batch(DecodeBuffers::default()).await? {
            let Some(prepared) = batch.as_mut() else {
                continue;
            };
            let entries = chunk.entries();
            let count = entries.len();
            let chunk_len = put_encoded_len(entries);
            let rejection = if count > MAX_SEQUENCE_ENTRIES.saturating_sub(prepared.kvs.len()) {
                Some(IngestError::PutTooLarge(PutTooLarge {
                    entries: prepared.kvs.len() + count,
                    max_entries: MAX_SEQUENCE_ENTRIES,
                }))
            } else if chunk_len > MAX_REQUEST_MESSAGE_BYTES.saturating_sub(encoded_len) {
                Some(IngestError::ResourceExhausted {
                    message: "put exceeds the request message size limit".to_string(),
                })
            } else {
                None
            };
            if let Some(error) = rejection {
                input.reject(error.into());
                drop(batch.take());
                continue;
            }
            if let Err(error) = prepared.append(&chunk, chunk_len) {
                input.reject(error);
                drop(batch.take());
                continue;
            }
            encoded_len += chunk_len;
        }
        input.finish().await?;
        input.check_deadline()?;
        let batch = batch.expect("finalization rejects a failed writer reservation");
        let notifier = input.notifier();
        let sequence = self
            .writer
            .submit(
                batch.kvs,
                encoded_len,
                notifier,
                batch.memory,
                batch.request,
            )
            .await?;
        Ok(sequence)
    }
}

impl Query for RocksStore {
    type RangeScan = RocksRangeScanCursor;

    async fn get(&self, key: Bytes) -> Result<QueryResult<Option<Bytes>>, String> {
        let snapshot = OwnedRocksSnapshot::capture(self.db.clone(), &self.frontiers);
        let value = snapshot
            .snapshot
            .get(key)
            .map_err(|e| e.to_string())?
            .map(Bytes::from);
        Ok(QueryResult {
            value,
            sequence_number: snapshot.sequence_number,
            extra: QueryExtra::default(),
        })
    }

    async fn range_scan(
        &self,
        start: Bytes,
        end: Bytes,
        limit: usize,
        forward: bool,
    ) -> Result<RangeScanResult<Self::RangeScan>, String> {
        let snapshot = OwnedRocksSnapshot::capture(self.db.clone(), &self.frontiers);
        let sequence_number = snapshot.sequence_number;
        Ok(RangeScanResult {
            scan: RocksRangeScanCursor::new(snapshot, start, end, limit, forward),
            sequence_number,
        })
    }

    async fn get_many(
        &self,
        keys: Vec<Bytes>,
    ) -> Result<QueryResult<Vec<(Bytes, Option<Bytes>)>>, String> {
        let snapshot = OwnedRocksSnapshot::capture(self.db.clone(), &self.frontiers);
        let values = snapshot.multi_get(&keys)?;
        Ok(QueryResult {
            value: keys.into_iter().zip(values).collect(),
            sequence_number: snapshot.sequence_number,
            extra: QueryExtra::default(),
        })
    }
}

// Installing policies issues a synced write, so it runs on the blocking pool instead of occupying
// a Tokio worker.
impl Prune for RocksStore {
    async fn apply_prune_policies(&self, document: PrunePolicyDocument) -> Result<(), String> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.install_prune_policies(document))
            .await
            .map_err(|e| format!("prune task failed: {e}"))?
    }
}

// Log batches are loaded from the log column family on demand: no cache, one read per request.
// A batch is evicted by its number alone. Its row can still be on disk, and no read that starts
// after the eviction returns it.
impl Log for RocksStore {
    async fn get_batch(&self, sequence_number: u64) -> Result<Option<LogBatch>, String> {
        // Serve only retained, published batches. A row below the cutoff is evicted whether or
        // not its file is dropped yet, and a row above the visible frontier is still being
        // committed and must not be observable early.
        let (cutoff, published) = self.frontiers.retained();
        if sequence_number < cutoff || sequence_number > published {
            return Ok(None);
        }

        // The read runs on the blocking pool so this future yields. An inline read
        // holds a Tokio worker for the whole RocksDB lookup, which serializes the
        // subscribe lookahead and stalls unrelated tasks on cold reads.
        let store = self.clone();
        let value = tokio::task::spawn_blocking(move || {
            store
                .db
                .get_cf(store.log_cf(), sequence_log_key(sequence_number))
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("log read task failed: {e}"))??;

        let Some(value) = value else {
            return Ok(None);
        };
        Ok(Some(LogBatch::from_response_bytes(sequence_number, value)))
    }

    async fn oldest_retained_batch(&self) -> Result<Option<u64>, String> {
        Ok(self.frontiers.oldest_retained())
    }
}

// A setter persists the rule with a synced write, so it runs on the blocking pool instead of
// occupying a Tokio worker. The rule needs no work from the ingest path. Every read computes the
// cutoff from the rule, the log floor and the published frontier (see `Frontiers::retained`), so a
// batch is evicted the moment a Put that moves the cutoff past it is published.
impl Retention for RocksStore {
    async fn set_retention(&self, policy: Option<RetentionPolicy>) -> Result<Option<u64>, String> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.set_retention(policy))
            .await
            .map_err(|e| format!("retention task failed: {e}"))?
    }
}

/// Encodes the batch payload served for one sequence's key/value rows.
fn encode_log_value(sequence: u64, kvs: &[(Bytes, Bytes)]) -> Vec<u8> {
    let sequence_len = if sequence == 0 {
        0
    } else {
        1 + buffa::encoding::varint_len(sequence)
    };
    let encoded_len = put_encoded_len(
        kvs.iter()
            .map(|(key, value)| (key.as_ref(), value.as_ref())),
    );
    let mut payload = Vec::with_capacity(sequence_len + encoded_len);
    if sequence != 0 {
        buffa::types::put_uint64_field(1, sequence, &mut payload);
    }
    let mut cache = buffa::SizeCache::new();
    for (key, value) in kvs {
        let entry = EntryView {
            key,
            value,
            ..Default::default()
        };
        let size = entry.compute_size(&mut cache);
        buffa::types::put_len_delimited_header(2, u64::from(size), &mut payload);
        entry.write_to(&mut cache, &mut payload);
    }
    payload
}

#[cfg(test)]
mod tests {
    use super::*;
    use buffa::encoding::varint_len;
    use exoware_sdk::{
        kv_codec::Utf8,
        limits::{put_entry_encoded_len, MAX_VALUE_LEN},
        log::ingest::v1::PutRequest,
        prune_policy::{GroupBy, OrderBy, PRUNE_POLICY_DOCUMENT_VERSION},
        selector::Selector,
    };
    use exoware_server::{Ingest, Log, Sequence};
    use rocksdb::{Direction, IteratorMode};
    use std::collections::BTreeSet;
    use tempfile::tempdir;

    fn wire_request(key: &[u8], value: &[u8]) -> Bytes {
        Bytes::from(
            PutRequest {
                kvs: vec![Entry {
                    key: key.to_vec(),
                    value: Bytes::copy_from_slice(value),
                    ..Default::default()
                }],
                ..Default::default()
            }
            .encode_to_vec(),
        )
    }

    #[tokio::test]
    async fn fragmented_small_put_pays_writer_overhead_once() {
        let entry = wire_request(b"k", b"v");
        assert_eq!(entry.len(), 8);
        let wire = Bytes::from(entry.repeat(128));
        assert_eq!(wire.len(), 1024);
        for frames in [1, 128] {
            let dir = tempdir().unwrap();
            let store = RocksStore::open(dir.path(), None).unwrap();
            let budget = IngestBudget::new(BudgetConfig {
                max_requests: 1,
                max_bytes: 1024 * 1024,
            });
            let admission = budget.try_admit(wire.len()).unwrap();
            let fragments: Vec<_> = (0..frames)
                .map(|frame| {
                    let start = frame * wire.len() / frames;
                    let end = (frame + 1) * wire.len() / frames;
                    Ok::<_, std::io::Error>(wire.slice(start..end))
                })
                .collect();
            let mut input = PutInput::new(
                exoware_server::ingest::box_body(axum::body::Body::from_stream(
                    futures::stream::iter(fragments),
                )),
                exoware_server::ingest::PutMetadata::default(),
                exoware_server::ingest::PutLimits::default(),
                tokio::time::Instant::now() + std::time::Duration::from_secs(5),
                admission,
            );
            assert_eq!(store.put(&mut input).await.unwrap(), 1, "{frames} frames");
            assert_eq!(store.db.get(b"k").unwrap().unwrap(), b"v");
            let rows = store.get_batch(1).await.unwrap().unwrap();
            let response = rows.decode_response().unwrap();
            assert_eq!(response.entries.len(), 128);
            drop(input);

            // The receipt confirms publication before the writer drops its admission leases.
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while budget.usage() != (0, 0) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(budget.usage(), (0, 0));
        }
    }

    #[tokio::test]
    async fn writer_admission_is_held_until_the_rows_are_freed() {
        struct PausedOwner {
            started: Option<oneshot::Sender<()>>,
            release: mpsc::Receiver<()>,
        }

        impl AsRef<[u8]> for PausedOwner {
            fn as_ref(&self) -> &[u8] {
                b"v"
            }
        }

        impl Drop for PausedOwner {
            fn drop(&mut self) {
                let _ = self.started.take().unwrap().send(());
                let _ = self.release.recv();
            }
        }

        let dir = tempdir().unwrap();
        let store = RocksStore::open(dir.path(), None).unwrap();
        let budget = IngestBudget::new(BudgetConfig {
            max_requests: 1,
            max_bytes: 1024 * 1024,
        });
        let admission = budget.try_admit(0).unwrap();
        let request = admission.request_lease();
        let encoded_len = put_encoded_len((0..128).map(|_| (b"k".as_slice(), b"v".as_slice())));
        let reserved_bytes = writer_memory(128, encoded_len, 128);
        let mut memory = WriterMemory::default();
        memory.reserve(&request, reserved_bytes).unwrap();
        drop(admission);

        // The stage worker frees a group's rows before it hands the group to `commit`. Pausing
        // the final payload drop holds the put there, staged and not yet committed.
        let (started, dropping) = oneshot::channel();
        let (release, resume) = mpsc::channel();
        let value = Bytes::from_owner(PausedOwner {
            started: Some(started),
            release: resume,
        });
        let put = tokio::spawn({
            let store = store.clone();
            let kvs = vec![(Bytes::from_static(b"k"), value); 128];
            async move {
                store
                    .writer
                    .submit(kvs, encoded_len, None, memory, request)
                    .await
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), dropping)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(budget.usage(), (1, reserved_bytes));
        assert!(budget.try_admit(0).is_err());
        assert_eq!(store.current_sequence(), 0);

        // Once the rows are freed the put commits and replies, and only then gives up its
        // admission.
        release.send(()).unwrap();
        let sequence = tokio::time::timeout(std::time::Duration::from_secs(5), put)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(sequence, 1);
        assert_eq!(store.current_sequence(), sequence);
        assert_eq!(store.db.get(b"k").unwrap().unwrap(), b"v");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while budget.usage() != (0, 0) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(budget.try_admit(0).is_ok());
    }

    #[tokio::test]
    async fn row_growth_reserves_old_and_new_backing_before_allocation() {
        let budget = IngestBudget::new(BudgetConfig {
            max_requests: 1,
            max_bytes: 1024 * 1024,
        });
        let wire = wire_request(b"k", b"v");
        let admission = budget.try_admit(2 * wire.len()).unwrap();
        let mut input = PutInput::new(
            exoware_server::ingest::box_body(axum::body::Body::from(wire.repeat(2))),
            exoware_server::ingest::PutMetadata::default(),
            exoware_server::ingest::PutLimits::default(),
            tokio::time::Instant::now() + std::time::Duration::from_secs(5),
            admission,
        );
        let mut batch = AdmittedBatch {
            kvs: Vec::new(),
            memory: WriterMemory::default(),
            request: input.request_lease(),
        };
        let chunk = input
            .next_batch(DecodeBuffers::new(1024, 1))
            .await
            .unwrap()
            .unwrap();
        batch.append(&chunk, wire.len()).unwrap();
        assert_eq!(batch.kvs.capacity(), 1);
        drop(chunk);
        let chunk = input
            .next_batch(DecodeBuffers::new(1024, 1))
            .await
            .unwrap()
            .unwrap();
        let old_allocation = batch.kvs.as_ptr();
        let row_bytes = std::mem::size_of::<(Bytes, Bytes)>();
        let available = writer_growth(1, wire.len()) + row_bytes;
        let pressure = batch
            .request
            .reserve_bytes(1024 * 1024 - budget.usage().1 - available)
            .unwrap();

        // A capacity delta would fit. The simultaneous replacement allocation does not.
        assert!(batch.append(&chunk, wire.len()).is_err());
        assert_eq!(batch.kvs.as_ptr(), old_allocation);
        assert_eq!(batch.kvs.len(), 1);
        assert_eq!(batch.kvs.capacity(), 1);
        drop(pressure);
        drop(chunk);
        drop(batch);
        drop(input);
        assert_eq!(budget.usage(), (0, 0));
    }

    #[test]
    fn writer_reservation_growth_is_failure_atomic() {
        let budget = IngestBudget::new(BudgetConfig {
            max_requests: 1,
            max_bytes: 32,
        });
        let admission = budget.try_admit(0).unwrap();
        let request = admission.request_lease();
        let mut memory = WriterMemory::default();
        memory.reserve(&request, 8).unwrap();
        memory.reserve(&request, 16).unwrap();
        assert_eq!(memory.growth.as_ref().unwrap().bytes(), 24);
        assert!(memory.reserve(&request, 9).is_err());
        assert_eq!(memory.growth.as_ref().unwrap().bytes(), 24);
        assert_eq!(budget.usage(), (1, 24));
        memory.reserve(&request, 8).unwrap();
        assert_eq!(budget.usage(), (1, 32));
        drop(memory);
        assert_eq!(budget.usage(), (1, 0));
        drop(request);
        drop(admission);
        assert_eq!(budget.usage(), (0, 0));
    }

    #[tokio::test]
    async fn cancelling_streamed_put_before_eof_never_enqueues() {
        struct SeenBatch(Arc<tokio::sync::Notify>);

        impl exoware_server::ingest::IngestObserver for SeenBatch {
            fn observe(&self, event: exoware_server::ingest::IngestEvent) {
                if matches!(event, exoware_server::ingest::IngestEvent::Batch { .. }) {
                    self.0.notify_one();
                }
            }
        }

        let dir = tempdir().unwrap();
        let store = RocksStore::open(dir.path(), None).unwrap();
        let budget = IngestBudget::new(BudgetConfig {
            max_requests: 1,
            max_bytes: 1024 * 1024,
        });
        let admission = budget.try_admit(1024).unwrap();
        let (sender, receiver) = tokio::sync::mpsc::channel::<Bytes>(1);
        sender
            .send(wire_request(b"before-eof", b"value"))
            .await
            .unwrap();
        let stream = futures::stream::unfold(receiver, |mut receiver| async {
            receiver
                .recv()
                .await
                .map(|bytes| (Ok::<_, std::io::Error>(bytes), receiver))
        });
        let seen = Arc::new(tokio::sync::Notify::new());
        let mut input = PutInput::new(
            exoware_server::ingest::box_body(axum::body::Body::from_stream(stream)),
            exoware_server::ingest::PutMetadata::default(),
            exoware_server::ingest::PutLimits::default(),
            tokio::time::Instant::now() + std::time::Duration::from_secs(5),
            admission,
        )
        .with_observer(Arc::new(SeenBatch(seen.clone())));
        let put_store = store.clone();
        let task = tokio::spawn(async move { put_store.put(&mut input).await });
        tokio::time::timeout(std::time::Duration::from_secs(5), seen.notified())
            .await
            .unwrap();
        assert_eq!(store.current_sequence(), 0);
        assert_eq!(budget.usage().0, 1);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while budget.usage() != (0, 0) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(store.current_sequence(), 0);
        assert!(store.db.get(b"before-eof").unwrap().is_none());
        drop(sender);
    }

    #[tokio::test]
    async fn malformed_suffix_releases_streamed_batch_without_publication() {
        let dir = tempdir().unwrap();
        let store = RocksStore::open(dir.path(), None).unwrap();
        let budget = IngestBudget::new(BudgetConfig {
            max_requests: 1,
            max_bytes: 1024 * 1024,
        });
        let wire = wire_request(b"late-error", b"value");
        let admission = budget.try_admit(wire.len() + 1).unwrap();
        let stream = futures::stream::iter([
            Ok::<_, std::io::Error>(wire),
            Ok(Bytes::from_static(&[0x80])),
        ]);
        let mut input = PutInput::new(
            exoware_server::ingest::box_body(axum::body::Body::from_stream(stream)),
            exoware_server::ingest::PutMetadata::default(),
            exoware_server::ingest::PutLimits::default(),
            tokio::time::Instant::now() + std::time::Duration::from_secs(5),
            admission,
        );
        assert!(store.put(&mut input).await.is_err());
        assert_eq!(store.current_sequence(), 0);
        assert!(store.db.get(b"late-error").unwrap().is_none());
        drop(input);
        assert_eq!(budget.usage(), (0, 0));
    }

    #[tokio::test]
    async fn writer_reservation_failure_does_not_hide_malformed_tail() {
        struct ExhaustWriter {
            budget: Arc<IngestBudget>,
            request: Arc<RequestLease>,
            pressure: Mutex<Option<ByteLease>>,
            rejected: Arc<std::sync::atomic::AtomicBool>,
        }

        impl exoware_server::ingest::IngestObserver for ExhaustWriter {
            fn observe(&self, event: exoware_server::ingest::IngestEvent) {
                match event {
                    exoware_server::ingest::IngestEvent::Batch { .. } => {
                        let available = 1024 * 1024 - self.budget.usage().1;
                        *self.pressure.lock() =
                            Some(self.request.reserve_bytes(available - 1024).unwrap());
                    }
                    exoware_server::ingest::IngestEvent::Rejected => {
                        self.rejected.store(true, Ordering::Release);
                        self.pressure.lock().take();
                    }
                    _ => {}
                }
            }
        }

        let dir = tempdir().unwrap();
        let store = RocksStore::open(dir.path(), None).unwrap();
        let budget = IngestBudget::new(BudgetConfig {
            max_requests: 1,
            max_bytes: 1024 * 1024,
        });
        let wire = wire_request(b"capacity", b"value");
        let admission = budget.try_admit(wire.len() + 1).unwrap();
        let rejected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observer = Arc::new(ExhaustWriter {
            budget: budget.clone(),
            request: admission.request_lease(),
            pressure: Mutex::new(None),
            rejected: rejected.clone(),
        });
        let stream = futures::stream::iter([
            Ok::<_, std::io::Error>(wire),
            Ok(Bytes::from_static(&[0x80])),
        ]);
        let mut input = PutInput::new(
            exoware_server::ingest::box_body(axum::body::Body::from_stream(stream)),
            exoware_server::ingest::PutMetadata::default(),
            exoware_server::ingest::PutLimits::default(),
            tokio::time::Instant::now() + std::time::Duration::from_secs(5),
            admission,
        )
        .with_observer(observer);
        let error = store.put(&mut input).await.unwrap_err().into_connect();
        assert!(rejected.load(Ordering::Acquire));
        assert_eq!(error.code, connectrpc::ErrorCode::InvalidArgument);
        assert!(error
            .message
            .as_deref()
            .unwrap()
            .contains("unexpected end of buffer"));
        assert_eq!(store.current_sequence(), 0);
        drop(input);
        assert_eq!(budget.usage(), (0, 0));
    }

    // Keep publication blocked while cancelling an accepted request.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn cancelled_streamed_put_after_enqueue_keeps_writer_and_notifier_alive() {
        let dir = tempdir().unwrap();
        let store = RocksStore::open(dir.path(), None).unwrap();
        let budget = IngestBudget::new(BudgetConfig {
            max_requests: 1,
            max_bytes: 1024 * 1024,
        });
        let wire = wire_request(b"accepted", b"durable");
        let admission = budget.try_admit(wire.len()).unwrap();
        let hub = Arc::new(exoware_server::StreamHub::new(0));
        let notification = hub.subscribe();
        let notified = notification.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let mut input = PutInput::new(
            exoware_server::ingest::box_body(axum::body::Body::from(wire)),
            exoware_server::ingest::PutMetadata::default(),
            exoware_server::ingest::PutLimits::default(),
            tokio::time::Instant::now() + std::time::Duration::from_secs(5),
            admission,
        )
        .with_notifier(Some(hub.clone()));
        let publish_guard = store.frontiers.persist.lock();
        let put_store = store.clone();
        let task = tokio::spawn(async move { put_store.put(&mut input).await });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while store
                .db
                .get_cf(store.log_cf(), sequence_log_key(1))
                .unwrap()
                .is_none()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(store.current_sequence(), 0);
        assert_eq!(hub.current_sequence(), 0);
        assert_eq!(budget.usage().0, 1);
        assert!(budget.usage().1 > 0);
        assert!(budget.try_admit(0).is_err());
        drop(publish_guard);
        tokio::time::timeout(std::time::Duration::from_secs(5), &mut notified)
            .await
            .unwrap();
        assert_eq!(store.current_sequence(), 1);
        assert_eq!(hub.current_sequence(), 1);
        assert_eq!(store.db.get(b"accepted").unwrap().unwrap(), b"durable");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while budget.usage() != (0, 0) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn stage_workers_hold_the_database() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");

        // The store's own handle, `commit`, the merge worker, and each stage worker.
        let stage_workers = RocksWritePipelineConfig::default().stage_workers.get();
        assert_eq!(Arc::strong_count(&store.db), 3 + stage_workers);
    }

    /// A notifier that owns a handle to a store and reports the thread that drops it.
    struct OwnsStore {
        store: Option<RocksStore>,
        hub: Arc<exoware_server::StreamHub>,
        dropped_on: mpsc::Sender<Option<String>>,
    }

    impl StreamNotifier for OwnsStore {
        fn subscribe(&self) -> exoware_server::StreamNotification {
            self.hub.subscribe()
        }

        fn current_sequence(&self) -> u64 {
            self.hub.current_sequence()
        }

        fn advance(&self, sequence: u64) {
            self.hub.advance(sequence);
        }
    }

    impl Drop for OwnsStore {
        fn drop(&mut self) {
            drop(self.store.take());
            let thread = thread::current().name().map(str::to_string);
            let _ = self.dropped_on.send(thread);
        }
    }

    /// Stands for a store's data directory. When the store releases it, it reopens the store,
    /// which succeeds only if the database has closed.
    struct ReopensOnRelease {
        path: PathBuf,
        reopened: mpsc::Sender<Result<RocksStore, String>>,
    }

    impl AsRef<Path> for ReopensOnRelease {
        fn as_ref(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for ReopensOnRelease {
        fn drop(&mut self) {
            let _ = self.reopened.send(RocksStore::open(&self.path, None));
        }
    }

    /// Starts the first put on `store`, carrying `notifier`, and returns its task once the put's
    /// log row is ingested. The caller holds the publication lock, so `commit` cannot publish
    /// the put yet.
    async fn queue_first_put(
        store: &RocksStore,
        notifier: Arc<dyn StreamNotifier>,
    ) -> tokio::task::JoinHandle<Result<u64, PutError>> {
        let budget = IngestBudget::new(BudgetConfig {
            max_requests: 1,
            max_bytes: 1024 * 1024,
        });
        let wire = wire_request(b"accepted", b"durable");
        let admission = budget.try_admit(wire.len()).unwrap();
        let mut input = PutInput::new(
            exoware_server::ingest::box_body(axum::body::Body::from(wire)),
            exoware_server::ingest::PutMetadata::default(),
            exoware_server::ingest::PutLimits::default(),
            tokio::time::Instant::now() + std::time::Duration::from_secs(5),
            admission,
        )
        .with_notifier(Some(notifier));
        let put_store = store.clone();
        let task = tokio::spawn(async move { put_store.put(&mut input).await });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while store
                .db
                .get_cf(store.log_cf(), sequence_log_key(1))
                .unwrap()
                .is_none()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        task
    }

    // Keep publication blocked while cancelling an accepted request.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn store_closes_when_its_commit_thread_drops_the_last_handle() {
        // One stage worker and one request per wave, so that staged groups queue up for
        // `commit` one at a time.
        let dir = tempdir().unwrap();
        let (reopened_sender, reopened) = mpsc::channel();
        let directory = ReopensOnRelease {
            path: dir.path().to_path_buf(),
            reopened: reopened_sender,
        };
        let mut config = RocksConfig::default();
        config.write_pipeline.stage_workers = NonZeroUsize::new(1).unwrap();
        config.write_pipeline.max_commit_batch_bytes = NonZeroUsize::new(1).unwrap();
        let store = RocksStore::open_owned(directory, Some(config)).unwrap();

        // A put whose notifier owns a handle to the store is queued.
        let frontiers = store.frontiers.clone();
        let publish_guard = frontiers.persist.lock();
        let hub = Arc::new(exoware_server::StreamHub::new(0));
        let (dropped_on, dropped) = mpsc::channel();
        let notifier = Arc::new(OwnsStore {
            store: Some(store.clone()),
            hub: hub.clone(),
            dropped_on,
        });
        let task = queue_first_put(&store, notifier).await;

        // Six more requests queue behind it, with no caller waiting for them. `commit`'s queue
        // holds one staged group, so the stage worker has to wait for `commit` to take that one
        // before it can hand over the next.
        let queued: Vec<Bytes> = (0..6u8).map(|n| Bytes::from(vec![b'q', n])).collect();
        for key in &queued {
            let rows = vec![(key.clone(), Bytes::from_static(b"queued"))];
            store
                .writer
                .sender
                .as_ref()
                .unwrap()
                .send(write_request_with_kvs(rows))
                .unwrap();
        }

        // The caller goes away, and the first request's notifier holds the only handle left.
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        drop(store);

        // `commit` publishes the first request and drops it, and with it the notifier and the
        // last handle.
        drop(publish_guard);
        let thread = dropped
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the last handle must drop");
        assert_eq!(thread, Some(format!("{WRITER_THREAD_PREFIX}commit")));

        // The pipeline commits the requests still queued and the database closes. Only then
        // does the store release its directory, whose drop reopens the store.
        let store = reopened
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the store must release its directory")
            .expect("the database must close before the store releases its directory");
        assert_eq!(hub.current_sequence(), 1);
        assert_eq!(store.db.get(b"accepted").unwrap().unwrap(), b"durable");
        for key in &queued {
            assert_eq!(store.db.get(key).unwrap().unwrap(), b"queued");
        }
    }

    // Keep publication blocked while cancelling accepted requests.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn stores_close_when_their_commit_threads_drop_each_others_last_handle() {
        let dirs = [tempdir().unwrap(), tempdir().unwrap()];
        let (reopened_sender, reopened) = mpsc::channel();
        let [a, b] = dirs.each_ref().map(|dir| {
            let directory = ReopensOnRelease {
                path: dir.path().to_path_buf(),
                reopened: reopened_sender.clone(),
            };
            RocksStore::open_owned(directory, None).unwrap()
        });
        drop(reopened_sender);

        // A put is queued on each store, and its notifier owns a handle to the other store.
        let frontiers = [a.frontiers.clone(), b.frontiers.clone()];
        let publish_guards = frontiers
            .each_ref()
            .map(|frontiers| frontiers.persist.lock());
        let (dropped_on, dropped) = mpsc::channel();
        let mut tasks = Vec::new();
        for (store, other) in [(&a, &b), (&b, &a)] {
            let notifier = Arc::new(OwnsStore {
                store: Some(other.clone()),
                hub: Arc::new(exoware_server::StreamHub::new(0)),
                dropped_on: dropped_on.clone(),
            });
            tasks.push(queue_first_put(store, notifier).await);
        }
        drop(dropped_on);

        // The callers go away, and each queued request's notifier holds the other store's last
        // handle.
        for task in tasks {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }
        drop(a);
        drop(b);

        // Each `commit` publishes its request and drops it, and with it the notifier and the
        // other store's last handle.
        drop(publish_guards);
        for _ in 0..2 {
            let thread = dropped
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("each last handle must drop");
            assert_eq!(thread, Some(format!("{WRITER_THREAD_PREFIX}commit")));
        }

        // Each database closes, and only then does its store release its directory, whose drop
        // reopens that store.
        for _ in 0..2 {
            let store = reopened
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("each store must release its directory")
                .expect("each database must close before its store releases its directory");
            assert_eq!(store.db.get(b"accepted").unwrap().unwrap(), b"durable");
        }
    }

    #[test]
    fn drop_waits_on_a_caller_thread_named_like_a_writer_thread() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");

        // A request is queued and `commit` waits for the publication lock, so the pipeline
        // cannot finish yet.
        let frontiers = store.frontiers.clone();
        let publish_guard = frontiers.persist.lock();
        let sender = store.writer.sender.as_ref().expect("request sender");
        sender
            .send(write_request(b"queued"))
            .expect("queue request");
        wait_until(
            || {
                store
                    .db
                    .get_cf(store.log_cf(), sequence_log_key(1))
                    .expect("get")
                    .is_some()
            },
            "the request's log row must be ingested",
        );

        // A caller's thread carries the name prefix of the writer threads. It drops the last
        // handle and reopens the store at once. While `commit` is held up, that reopen can
        // succeed only if the drop waits for the database to close.
        let path = dir.path().to_path_buf();
        let (reopened_sender, reopened) = mpsc::channel();
        let caller = thread::Builder::new()
            .name(format!("{WRITER_THREAD_PREFIX}caller"))
            .spawn(move || {
                drop(store);
                let sequence = RocksStore::open(&path, None).map(|store| store.current_sequence());
                let _ = reopened_sender.send(sequence);
            })
            .expect("spawn caller thread");

        // The drop cannot return while `commit` waits, so nothing is reopened yet.
        assert!(
            reopened
                .recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "the drop must wait for the pipeline"
        );
        drop(publish_guard);
        let sequence = reopened
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the caller must reopen the store")
            .expect("the database must close before the drop returns");
        assert_eq!(sequence, 1);
        caller.join().expect("the caller thread must not panic");
    }

    fn last_handle_drops_during_shutdown(position: usize, role: &str) {
        struct StopCommit;

        impl StreamNotifier for StopCommit {
            fn subscribe(&self) -> exoware_server::StreamNotification {
                unreachable!()
            }

            fn current_sequence(&self) -> u64 {
                unreachable!()
            }

            fn advance(&self, _: u64) {
                panic!("stop the commit worker after publication");
            }
        }

        // Each bounded queue holds one wave and each wave holds one Put.
        let dir = tempdir().expect("tempdir");
        let (released, reopened) = mpsc::channel();
        let directory = ReopensOnRelease {
            path: dir.path().to_path_buf(),
            reopened: released,
        };
        let mut config = RocksConfig::default();
        let one = NonZeroUsize::new(1).unwrap();
        config.write_pipeline.stage_workers = one;
        config.write_pipeline.max_queued_waves = one;
        config.write_pipeline.max_commit_batch_bytes = one;
        let store = RocksStore::open_owned(directory, Some(config)).expect("open db");
        let frontiers = store.frontiers.clone();
        let guard = frontiers.persist.lock();

        // Keep commit at publication until the worker stages the third Put.
        //
        //   commit <- queue <- stage <- queue <- prepare / inbox
        //      1        2        3        4            5, 6
        let (dropped_on, dropped) = mpsc::channel();
        for n in 1..=6 {
            let mut request = write_request(b"queued");
            if n == 1 {
                request.notifier = Some(Arc::new(StopCommit));
            } else if n == position {
                request.notifier = Some(Arc::new(OwnsStore {
                    store: Some(store.clone()),
                    hub: Arc::new(exoware_server::StreamHub::new(0)),
                    dropped_on: dropped_on.clone(),
                }));
            }
            store.writer.sender.as_ref().unwrap().send(request).unwrap();
        }
        let third = dir
            .path()
            .join(LOG_INGEST_DIR)
            .join(staged_file_name("state", 3));
        wait_until(|| third.exists(), "the third Put must reach staging");

        // The first notifier panics at publication. The closed channels release the others.
        drop(store);
        drop(guard);
        let timeout = std::time::Duration::from_secs(30);
        assert_eq!(
            dropped
                .recv_timeout(timeout)
                .expect("the last handle must drop"),
            Some(format!("{WRITER_THREAD_PREFIX}{role}"))
        );
        let store = reopened
            .recv_timeout(timeout)
            .expect("the directory must be released")
            .expect("the database must close before directory release");
        assert_eq!(store.current_sequence(), 1);
    }

    #[test]
    fn stage_can_drop_the_last_store_handle() {
        last_handle_drops_during_shutdown(3, "stage-0");
    }

    #[test]
    fn prepare_can_drop_the_last_store_handle() {
        last_handle_drops_during_shutdown(6, "prepare");
    }

    #[test]
    fn only_pipeline_threads_carry_the_writer_mark() {
        let (sender, marked) = mpsc::channel();

        // A thread spawned for a pipeline carries the mark.
        let report = sender.clone();
        spawn_writer_thread("probe", move || {
            report.send(ON_WRITER_THREAD.get()).expect("report mark");
        })
        .join()
        .expect("the pipeline thread must not panic");
        assert!(marked.recv().expect("receive mark"));

        // A caller's thread does not, though it carries the name prefix of the writer threads.
        thread::Builder::new()
            .name(format!("{WRITER_THREAD_PREFIX}caller"))
            .spawn(move || {
                sender.send(ON_WRITER_THREAD.get()).expect("report mark");
            })
            .expect("spawn caller thread")
            .join()
            .expect("the caller thread must not panic");
        assert!(!marked.recv().expect("receive mark"));
    }

    // Keep publication blocked while cancelling an accepted request.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn cancelled_writer_wait_keeps_admission_and_notifies_after_publication() {
        struct CheckedNotifier {
            hub: exoware_server::StreamHub,
            db: Arc<Database>,
            frontiers: Arc<Frontiers>,
            budget: Arc<IngestBudget>,
        }

        impl StreamNotifier for CheckedNotifier {
            fn subscribe(&self) -> exoware_server::StreamNotification {
                self.hub.subscribe()
            }

            fn current_sequence(&self) -> u64 {
                self.hub.current_sequence()
            }

            fn advance(&self, sequence: u64) {
                assert_eq!(self.frontiers.published.load(Ordering::Acquire), sequence);
                assert_eq!(self.db.get(b"cancelled").unwrap().unwrap(), b"durable");

                // The group is published and has no reply yet, and its admission is whole.
                assert_eq!(self.budget.usage(), (1, writer_memory(1, 32, 1)));
                self.hub.advance(sequence);
            }
        }

        struct CheckedOwner {
            budget: Arc<IngestBudget>,
            dropped: Arc<std::sync::atomic::AtomicBool>,
        }

        impl AsRef<[u8]> for CheckedOwner {
            fn as_ref(&self) -> &[u8] {
                b"durable"
            }
        }

        impl Drop for CheckedOwner {
            fn drop(&mut self) {
                let (requests, bytes) = self.budget.usage();
                assert_eq!(requests, 1);
                assert!(bytes > 0);
                self.dropped.store(true, Ordering::Release);
            }
        }

        let dir = tempdir().unwrap();
        let store = RocksStore::open(dir.path(), None).unwrap();
        let budget = IngestBudget::new(BudgetConfig {
            max_requests: 1,
            max_bytes: 1024 * 1024,
        });
        let admission = budget.try_admit(0).unwrap();
        let request = admission.request_lease();
        let mut memory = WriterMemory::default();
        memory.reserve(&request, writer_memory(1, 32, 1)).unwrap();
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let value = Bytes::from_owner(CheckedOwner {
            budget: budget.clone(),
            dropped: dropped.clone(),
        });
        let notifier = Arc::new(CheckedNotifier {
            hub: exoware_server::StreamHub::new(0),
            db: store.db.clone(),
            frontiers: store.frontiers.clone(),
            budget: budget.clone(),
        });
        let notification = notifier.subscribe();
        let notified = notification.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let publish_guard = store.frontiers.persist.lock();
        let mut write = Box::pin(store.writer.submit(
            vec![(Bytes::from_static(b"cancelled"), value)],
            32,
            Some(notifier.clone()),
            memory,
            request,
        ));
        assert!(futures::poll!(&mut write).is_pending());
        drop(admission);
        drop(write);

        assert_eq!(budget.usage().0, 1);
        assert!(budget.try_admit(0).is_err());
        assert_eq!(notifier.current_sequence(), 0);
        drop(publish_guard);
        tokio::time::timeout(std::time::Duration::from_secs(5), &mut notified)
            .await
            .unwrap();
        assert_eq!(notifier.current_sequence(), 1);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while budget.usage() != (0, 0) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(dropped.load(Ordering::Acquire));
    }

    fn write_request(key: &'static [u8]) -> WriteRequest {
        write_request_with_kvs(vec![(
            Bytes::from_static(key),
            Bytes::from_static(b"value"),
        )])
    }

    fn write_request_with_kvs(kvs: Vec<(Bytes, Bytes)>) -> WriteRequest {
        let (response, _result) = oneshot::channel();
        let encoded_len = put_encoded_len(
            kvs.iter()
                .map(|(key, value)| (key.as_ref(), value.as_ref())),
        );
        let bytes = writer_memory(kvs.len(), encoded_len, kvs.capacity());
        let budget = IngestBudget::new(BudgetConfig {
            max_requests: 1,
            max_bytes: bytes,
        });
        let admission = budget.try_admit(0).unwrap();
        let request = admission.request_lease();
        let mut memory = WriterMemory::default();
        memory.reserve(&request, bytes).unwrap();
        WriteRequest {
            kvs,
            encoded_len,
            response,
            notifier: None,
            lease: Arc::new(WriteLease {
                _memory: memory,
                _request: request,
            }),
        }
    }

    fn response_entries(response: StreamGetResponse) -> Vec<(Bytes, Bytes)> {
        response
            .entries
            .into_iter()
            .map(|entry| (Bytes::from(entry.key), entry.value))
            .collect()
    }

    fn batch_entries(batch: LogBatch) -> Vec<(Bytes, Bytes)> {
        response_entries(batch.decode_response().expect("decode batch response"))
    }

    fn encoded_log_entry(sequence: u64, key: &'static [u8], value: &'static [u8]) -> Vec<u8> {
        StreamGetResponse {
            sequence_number: sequence,
            entries: vec![Entry {
                key: key.to_vec(),
                value: Bytes::from_static(value),
                ..Default::default()
            }],
            ..Default::default()
        }
        .encode_to_vec()
    }

    /// Commits one group through the commit stage, returning the published frontier afterwards.
    fn commit_and_apply(store: &RocksStore, group: PreparedWrite) -> u64 {
        commit_group(&store.db, &store.frontiers, group);
        store.frontiers.published.load(Ordering::Acquire)
    }

    /// Writes one log row directly, without sentinels, bypassing the write pipeline.
    fn seed_log_row(store: &RocksStore, sequence: u64, payload: &[u8]) {
        store
            .db
            .put_cf(store.log_cf(), sequence_log_key(sequence), payload)
            .expect("seed log row");
    }

    /// Stages one commit group carrying `kvs` under the sequence after `from`.
    fn prepared_write(store: &RocksStore, from: u64, kvs: Vec<(Bytes, Bytes)>) -> PreparedWrite {
        let (_sender, receiver) = mpsc::channel::<WriteRequest>();
        let ingest_dir = store.db.path().join(LOG_INGEST_DIR);
        let (wave, _) = coalesce_queued_write(
            &receiver,
            write_request_with_kvs(kvs),
            from,
            DEFAULT_COMMIT_COALESCE_MAX_BATCH_BYTES,
        );
        stage_wave(&ingest_dir, &StageOptions::new(), wave)
    }

    #[test]
    fn snapshot_capture_waits_for_state_publication() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let group = prepared_write(
            &store,
            0,
            vec![(Bytes::from_static(b"a"), Bytes::from_static(b"value"))],
        );
        ingest_staged_file(&store.db, LOG_CF, &group.log);
        let guard = store.frontiers.persist.lock();
        ingest_staged_file(&store.db, STATE_CF, &group.state);
        assert_eq!(store.current_sequence(), 0);
        assert_eq!(
            store.db.get(b"a").expect("visible state"),
            Some(b"value".to_vec())
        );
        let reader = store.clone();
        let (started_tx, started_rx) = mpsc::channel();
        let (result_tx, result_rx) = mpsc::channel();
        let task = thread::spawn(move || {
            started_tx.send(()).expect("started");
            let snapshot = OwnedRocksSnapshot::capture(reader.db.clone(), &reader.frontiers);
            result_tx
                .send((
                    snapshot.sequence_number,
                    snapshot.snapshot.get(b"a").expect("snapshot get"),
                ))
                .expect("result");
        });
        started_rx.recv().expect("reader started");
        assert!(matches!(
            result_rx.recv_timeout(std::time::Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        store.frontiers.published.store(1, Ordering::Release);
        drop(guard);
        assert_eq!(
            result_rx.recv().expect("published snapshot"),
            (1, Some(b"value".to_vec()))
        );
        task.join().expect("reader");
    }

    #[test]
    fn snapshot_multi_get_survives_commit_and_misses_pruned_rows() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let rows = vec![
            (Bytes::from_static(b"a"), Bytes::from_static(b"old")),
            (Bytes::from_static(b"b"), Bytes::from_static(b"old")),
        ];
        commit_and_apply(&store, prepared_write(&store, 0, rows));
        let snapshot = OwnedRocksSnapshot::capture(store.db.clone(), &store.frontiers);
        commit_and_apply(
            &store,
            prepared_write(
                &store,
                1,
                vec![(Bytes::from_static(b"a"), Bytes::from_static(b"new"))],
            ),
        );
        assert_eq!(snapshot.sequence_number, 1);
        let read = |snapshot: &OwnedRocksSnapshot| {
            snapshot
                .multi_get(&[Bytes::from_static(b"a"), Bytes::from_static(b"b")])
                .expect("the snapshot must read its keys")
        };
        let old = Some(Bytes::from_static(b"old"));
        assert_eq!(read(&snapshot), [old.clone(), old.clone()]);

        // A policy removes `b` and a compaction applies it. The snapshot keeps the value of
        // `a` that the commit replaced, and it does not shield `b` from the removal.
        install(&store, vec![drop_key(b"b")]);
        store.compact_state();
        assert_eq!(read(&snapshot), [old, None]);
        let latest = OwnedRocksSnapshot::capture(store.db.clone(), &store.frontiers);
        assert_eq!(latest.sequence_number, 2);
        assert_eq!(read(&latest), [Some(Bytes::from_static(b"new")), None]);
    }

    #[test]
    fn owned_directory_outlives_every_database_holder() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().to_path_buf();
        let store = RocksStore::open_owned(dir, None).expect("open owned store");

        // A cursor keeps the database, and therefore the owned directory, alive after every
        // store handle is gone.
        let cursor = RocksRangeScanCursor::new(
            OwnedRocksSnapshot::capture(store.db.clone(), &store.frontiers),
            Bytes::new(),
            Bytes::new(),
            usize::MAX,
            true,
        );
        drop(store);
        assert!(
            path.exists(),
            "directory must survive while a cursor still holds the database"
        );

        drop(cursor);
        assert!(
            !path.exists(),
            "directory must be deleted once the last database holder drops"
        );
    }

    /// A drop-order canary: reopening the path only succeeds once the previous database
    /// instance has released its `LOCK` file.
    struct ReopenOnDrop {
        path: PathBuf,
    }

    impl Drop for ReopenOnDrop {
        fn drop(&mut self) {
            DB::open(&Options::default(), &self.path)
                .expect("closer must drop only after the database has closed");
        }
    }

    #[test]
    fn closer_drops_only_after_database_closes() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("db");
        let mut options = Options::default();
        options.create_if_missing(true);
        let db = DB::open(&options, &path).expect("open db");

        // Struct fields drop in declaration order, so `db` drops (and releases its `LOCK`
        // file) before the canary closer runs. If the order ever flipped, the reopen inside
        // the closer would fail against the still-held lock.
        drop(Database {
            db,
            _closer: Some(Box::new(ReopenOnDrop { path })),
        });
    }

    #[test]
    fn rocks_config_default_pins_commit_batch_cap() {
        assert_eq!(
            RocksConfig::default()
                .write_pipeline
                .max_commit_batch_bytes
                .get(),
            16 * 1024 * 1024
        );
    }

    #[tokio::test]
    async fn direct_put_is_refused_above_the_configured_ingest_budget() {
        let row = || vec![(Bytes::from_static(b"key"), Bytes::from_static(b"value"))];
        let charge = writer_memory(1, put_encoded_len([(&b"key"[..], &b"value"[..])]), 1);
        for (max_ingest_bytes, admitted) in [(charge - 1, false), (charge, true)] {
            let dir = tempdir().expect("tempdir");
            let mut config = RocksConfig::default();
            config.write_pipeline.max_ingest_bytes =
                NonZeroUsize::new(max_ingest_bytes).expect("nonzero");
            let store = RocksStore::open(dir.path(), Some(config)).expect("open db");
            let result = store.put_batch(row()).await;
            if admitted {
                assert_eq!(result.expect("the put fits the budget"), 1);
            } else {
                assert!(matches!(result, Err(IngestError::ResourceExhausted { .. })));
                assert_eq!(store.current_sequence(), 0);
            }
        }
    }

    #[test]
    fn coalesce_queued_write_collects_all_pending_below_byte_cap() {
        let dir = tempdir().expect("tempdir");
        let (sender, receiver) = mpsc::channel();
        sender.send(write_request(b"a")).expect("send");
        sender.send(write_request(b"b")).expect("send");
        sender.send(write_request(b"c")).expect("send");
        drop(sender);

        let first = receiver.recv().expect("first request");
        let (wave, carried) =
            coalesce_queued_write(&receiver, first, 0, DEFAULT_COMMIT_COALESCE_MAX_BATCH_BYTES);
        assert_eq!(wave.sequence, 1);
        assert_eq!(wave.requests.len(), 3);
        assert!(carried.is_none());
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
        let group = stage_wave(dir.path(), &StageOptions::new(), wave);
        assert_eq!(group.sequence, 1);
        assert_eq!(group.requests.len(), 3);
        assert!(group.log.exists());
        assert!(group.state.exists());
        assert!(group.staged_bytes > 0);
    }

    #[test]
    fn coalesce_queued_write_stops_after_soft_byte_cap() {
        let (sender, receiver) = mpsc::channel();
        sender.send(write_request(b"a")).expect("send");
        sender.send(write_request(b"b")).expect("send");
        sender.send(write_request(b"c")).expect("send");
        drop(sender);

        let first = receiver.recv().expect("first request");
        let (wave, carried) = coalesce_queued_write(&receiver, first, 0, 1);

        assert_eq!(wave.requests.len(), 1);
        assert_eq!(wave.rows.len(), 1);
        assert_eq!(wave.rows[0].0.as_ref(), b"a");
        assert!(wave.requests[0].kvs.is_empty());
        assert!(carried.is_none());
        assert_eq!(
            receiver
                .try_recv()
                .expect("next wave should keep queued request")
                .kvs[0]
                .0
                .as_ref(),
            b"b"
        );
    }

    #[test]
    fn coalescing_makes_progress_with_an_oversized_first_request() {
        for oversized_rows in [true, false] {
            let kvs = if oversized_rows {
                vec![(Bytes::from_static(b"a"), Bytes::new()); MAX_SEQUENCE_ENTRIES + 1]
            } else {
                vec![
                    (
                        Bytes::from_static(b"a"),
                        Bytes::from(vec![1; MAX_VALUE_LEN])
                    );
                    8
                ]
            };
            let first = write_request_with_kvs(kvs);
            let first_len = first.kvs.len();
            let (sender, receiver) = mpsc::channel();
            sender.send(write_request(b"next")).unwrap();
            drop(sender);

            let (wave, carried) = coalesce_queued_write(&receiver, first, 0, usize::MAX);
            assert_eq!(wave.sequence, 1);
            assert_eq!(wave.rows.len(), first_len);
            assert_eq!(wave.requests.len(), 1);
            let next = carried.unwrap();
            assert_eq!(next.kvs[0].0.as_ref(), b"next");

            let (wave, carried) = coalesce_queued_write(&receiver, next, wave.sequence, usize::MAX);
            assert_eq!(wave.sequence, 2);
            assert_eq!(wave.rows.len(), 1);
            assert_eq!(wave.requests.len(), 1);
            assert!(carried.is_none());
            assert!(matches!(
                receiver.try_recv(),
                Err(mpsc::TryRecvError::Disconnected)
            ));
        }
    }

    #[test]
    fn coalescing_preserves_whole_puts_at_and_across_entry_cap() {
        for second_len in [1, 2] {
            let (sender, receiver) = mpsc::channel();
            let first = write_request_with_kvs(vec![
                (Bytes::from_static(b"a"), Bytes::new());
                MAX_SEQUENCE_ENTRIES - 1
            ]);
            let second = write_request_with_kvs(vec![
                (
                    Bytes::from_static(b"b"),
                    Bytes::from_static(b"value")
                );
                second_len
            ]);
            sender.send(first).expect("send first");
            sender.send(second).expect("send second");
            sender.send(write_request(b"c")).expect("send third");
            drop(sender);

            let (waves, prepared) = mpsc::sync_channel(3);
            run_prepare(0, receiver, waves, DEFAULT_COMMIT_COALESCE_MAX_BATCH_BYTES);
            let first = prepared.recv().expect("first wave");
            let second = prepared.recv().expect("second wave");
            assert_eq!((first.sequence, second.sequence), (1, 2));
            assert_eq!(
                first.rows.len(),
                MAX_SEQUENCE_ENTRIES - usize::from(second_len == 2)
            );
            assert_eq!(second.rows.len(), if second_len == 1 { 1 } else { 3 });
            assert_eq!(first.rows[0].0.as_ref(), b"a");
            assert_eq!(second.rows.last().expect("last row").0.as_ref(), b"c");
            // The second put joins the first wave only when it fits whole, and its rows follow
            // the first put's.
            assert_eq!(
                (first.requests.len(), second.requests.len()),
                if second_len == 1 { (2, 1) } else { (1, 2) }
            );
            assert_eq!(
                first.rows.last().expect("last row").0.as_ref(),
                if second_len == 1 { b"b" } else { b"a" }
            );
            assert_eq!(
                second.rows[0].0.as_ref(),
                if second_len == 1 { b"c" } else { b"b" }
            );
            assert!(prepared.recv().is_err());
        }
    }

    #[test]
    fn coalescing_bounds_encoded_responses_above_soft_byte_cap() {
        let value = Bytes::from(vec![0; MAX_VALUE_LEN]);
        let (sender, receiver) = mpsc::channel();
        for key in [b"a", b"b", b"c"] {
            let request = write_request_with_kvs(vec![(Bytes::from_static(key), value.clone()); 3]);
            sender.send(request).expect("send request");
        }
        drop(sender);

        let (waves, prepared) = mpsc::sync_channel(3);
        run_prepare(0, receiver, waves, usize::MAX);
        let first = prepared.recv().expect("first wave");
        let second = prepared.recv().expect("second wave");
        assert_eq!((first.sequence, second.sequence), (1, 2));
        assert_eq!((first.requests.len(), second.requests.len()), (2, 1));
        assert!(
            put_encoded_len(
                first
                    .rows
                    .iter()
                    .map(|(key, value)| (key.as_ref(), value.as_ref()))
            ) <= MAX_REQUEST_MESSAGE_BYTES
        );
        assert_eq!(second.rows[0].0.as_ref(), b"c");
        assert!(prepared.recv().is_err());
    }

    #[test]
    fn coalescing_accepts_full_request_before_carrying_next() {
        let value = Bytes::from(vec![1; MAX_VALUE_LEN]);
        let overhead = 8 * put_entry_encoded_len(&[0], &value) - MAX_REQUEST_MESSAGE_BYTES;
        let kvs = (0..8)
            .map(|index| {
                let value = if index == 7 {
                    value.slice(..MAX_VALUE_LEN - overhead)
                } else {
                    value.clone()
                };
                (Bytes::from(vec![index]), value)
            })
            .collect();
        let first = write_request_with_kvs(kvs);
        assert_eq!(first.encoded_len, MAX_REQUEST_MESSAGE_BYTES);
        let (sender, receiver) = mpsc::channel();
        sender.send(first).unwrap();
        sender.send(write_request(b"next")).unwrap();
        drop(sender);
        let (waves, prepared) = mpsc::sync_channel(3);
        run_prepare(u64::MAX - 2, receiver, waves, usize::MAX);
        let first = prepared.recv().unwrap();
        let second = prepared.recv().unwrap();
        assert_eq!((first.sequence, second.sequence), (u64::MAX - 1, u64::MAX));
        assert_eq!((first.rows.len(), second.rows.len()), (8, 1));
        assert_eq!((first.requests.len(), second.requests.len()), (1, 1));
        assert!(
            put_encoded_len(
                first
                    .rows
                    .iter()
                    .map(|(key, value)| (key.as_ref(), value.as_ref()))
            ) + 1
                + varint_len(first.sequence)
                <= MAX_RESPONSE_MESSAGE_BYTES
        );
        assert_eq!(second.rows[0].0.as_ref(), b"next");
        assert!(prepared.recv().is_err());
    }

    #[test]
    fn put_size_matches_protobuf_framing() {
        assert_eq!(
            put_encoded_len(std::iter::empty()),
            PutRequest::default().encode_to_vec().len()
        );
        let mut kvs: Vec<_> = [0, 1, 127, 128, 16_383, 16_384]
            .into_iter()
            .map(|len| (Bytes::from(vec![1; len]), Bytes::from(vec![2; len])))
            .collect();
        kvs.extend([
            (Bytes::new(), Bytes::from_static(b"value")),
            (Bytes::from_static(b"key"), Bytes::new()),
        ]);
        let request = PutRequest {
            kvs: kvs
                .iter()
                .map(|(key, value)| Entry {
                    key: key.to_vec(),
                    value: value.clone(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let encoded_len = put_encoded_len(
            kvs.iter()
                .map(|(key, value)| (key.as_ref(), value.as_ref())),
        );
        assert_eq!(encoded_len, request.encode_to_vec().len());
        for sequence in [0, 1, 127, 128, u64::MAX] {
            let response = StreamGetResponse {
                sequence_number: sequence,
                entries: request.kvs.clone(),
                ..Default::default()
            };
            assert_eq!(encode_log_value(sequence, &kvs), response.encode_to_vec());
        }
    }

    #[tokio::test]
    async fn direct_oversized_puts_are_rejected_before_publication() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let entries = MAX_SEQUENCE_ENTRIES + 1;
        let error = store
            .put_batch(vec![(Bytes::new(), Bytes::new()); entries])
            .await
            .expect_err("reject oversized entry count");
        assert_eq!(
            error,
            IngestError::PutTooLarge(PutTooLarge {
                entries,
                max_entries: MAX_SEQUENCE_ENTRIES,
            })
        );

        let value = Bytes::from(vec![0; MAX_VALUE_LEN]);
        let kvs = vec![(Bytes::new(), value); 8];
        let error = store
            .put_batch(kvs)
            .await
            .expect_err("reject oversized encoded bytes");
        assert!(matches!(error, IngestError::ResourceExhausted { .. }));
        assert_eq!(store.current_sequence(), 0);
        assert_eq!(
            store
                .put_batch(vec![(Bytes::from_static(b"k"), Bytes::new())])
                .await
                .unwrap(),
            1
        );
    }

    #[test]
    fn reopen_decodes_sequence_above_default_element_budget() {
        let dir = tempdir().expect("tempdir");
        let entries = 32 * 1024 * 1024 / std::mem::size_of::<EntryView<'_>>() + 1;
        let kvs = vec![(Bytes::from_static(b"a"), Bytes::from_static(b"value")); entries];
        let payload = encode_log_value(1, &kvs);
        drop(kvs);
        assert!(DecodeOptions::new()
            .decode_view::<StreamGetResponseView<'_>>(&payload)
            .is_err());
        {
            let store = RocksStore::open(dir.path(), None).expect("open db");
            seed_log_row(&store, 1, &payload);
        }

        let store = RocksStore::open(dir.path(), None).expect("reopen large log row");
        assert_eq!(store.current_sequence(), 1);
        assert_eq!(
            store.get_raw(b"a").expect("get replayed value"),
            Some(b"value".to_vec())
        );
    }

    /// A missing staged file makes ingestion fail, which is fatal: the group cannot be rolled
    /// back once any of it is durable, and the next open repairs whatever the dead writer left.
    #[test]
    #[should_panic(expected = "failed to ingest staged SST")]
    fn write_errors_are_fatal() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");

        let group = prepared_write(
            &store,
            0,
            vec![(Bytes::from_static(b"a"), Bytes::from_static(b"1"))],
        );
        std::fs::remove_file(&group.state).expect("sabotage staged state file");
        commit_and_apply(&store, group);
    }

    /// A stage worker that fails leaves no put waiting.
    #[tokio::test]
    async fn a_failed_stage_worker_fails_the_puts_behind_it() {
        let dir = tempdir().expect("tempdir");

        // A second worker outlives the failed one and keeps the channel to `commit` open.
        let mut config = RocksConfig::default();
        config.write_pipeline.stage_workers = NonZeroUsize::new(2).expect("two workers");
        let store = RocksStore::open(dir.path(), Some(config)).expect("open db");

        // A directory in the place of the first group's log file makes its staging fail.
        let blocked = dir
            .path()
            .join(LOG_INGEST_DIR)
            .join(staged_file_name("log", 1));
        std::fs::create_dir(&blocked).expect("block the staged log file");

        // The other worker can stage the second group, and the first never reaches `commit`.
        for sequence in 1..=2 {
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                store.put_batch(small_batch(sequence)),
            )
            .await
            .expect("a put of a failed group or behind one must not wait")
            .expect_err("no group from the failed one on commits");
        }
        assert_eq!(store.current_sequence(), 0);
    }

    /// `commit` panics when a stage worker dies, whether or not it holds a group, and that fails
    /// the groups it holds.
    #[test]
    fn commit_fails_the_groups_it_holds_when_a_stage_worker_dies() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        for holds_a_group in [false, true] {
            let (staged, groups) = mpsc::sync_channel(2);
            let (merge, _wake) = mpsc::sync_channel(1);
            let commit = thread::spawn({
                let (db, frontiers) = (store.db.clone(), store.frontiers.clone());
                move || run_commit(db, frontiers, groups, 0, merge, 1)
            });

            // Group 2 waits in `commit` for group 1, which its stage worker took with it.
            let reply = holds_a_group.then(|| {
                let mut group = prepared_write(&store, 1, small_batch(2));
                let (response, reply) = oneshot::channel();
                group.requests[0].response = response;
                staged.send(Some(group)).expect("commit takes the group");
                reply
            });
            staged.send(None).expect("commit takes the report");

            // The queue is still open, as it is while another worker lives.
            wait_until(|| commit.is_finished(), "commit must stop on the report");
            assert!(commit.join().is_err(), "commit must panic on the report");
            if let Some(mut reply) = reply {
                assert!(matches!(
                    reply.try_recv(),
                    Err(oneshot::error::TryRecvError::Closed)
                ));
            }
        }
    }

    /// The guard of a stage worker sends its `None` only from a panic, and then it waits for room
    /// in the queue. A worker that exits as the store closes sends nothing, so `commit` still
    /// takes the groups of the other workers.
    #[test]
    fn stage_failure_is_sent_only_from_a_panic() {
        let (sender, receiver) = mpsc::sync_channel(1);
        drop(StageFailure(&sender));
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));

        // This channel has no room, and it takes a message only from a sender that waits.
        let (sender, receiver) = mpsc::sync_channel(0);
        thread::scope(|scope| {
            // A failed wait drops the receiver, so the worker's send ends and the scope can end.
            let receiver = receiver;
            let worker = scope.spawn(|| {
                let _failure = StageFailure(&sender);
                panic!("a stage worker dies");
            });
            wait_until(
                || matches!(receiver.try_recv(), Ok(None)),
                "the guard must wait until its message is taken",
            );
            assert!(worker.join().is_err());
        });
    }

    /// One multi-megabyte batch, sized to exercise multi-block ingested log rows.
    fn large_batch(tag: u8) -> Vec<(Bytes, Bytes)> {
        (0..1040)
            .map(|i| {
                let mut key = vec![tag];
                key.extend_from_slice(&(i as u64).to_be_bytes());
                (Bytes::from(key), Bytes::from(vec![tag; 4096]))
            })
            .collect()
    }

    #[tokio::test]
    async fn batches_commit_through_ingestion_and_survive_reopen() {
        let dir = tempdir().expect("tempdir");
        let (first, second) = {
            let store = RocksStore::open(dir.path(), None).expect("open db");
            let first = store.put_batch(large_batch(1)).await.expect("put");
            let second = store.put_batch(large_batch(2)).await.expect("put");
            assert_eq!(store.current_sequence(), second);

            let batch = store
                .get_batch(first)
                .await
                .expect("get batch")
                .expect("batch retained");
            assert_eq!(batch_entries(batch), large_batch(1));
            (first, second)
        };

        let store = RocksStore::open(dir.path(), None).expect("reopen db");
        assert_eq!(store.current_sequence(), second);
        for (sequence, tag) in [(first, 1u8), (second, 2u8)] {
            let batch = store
                .get_batch(sequence)
                .await
                .expect("get batch")
                .expect("batch retained");
            assert_eq!(batch_entries(batch), large_batch(tag));
        }
        assert_eq!(
            store.get_raw(&[1u8, 0, 0, 0, 0, 0, 0, 0, 0]).expect("get"),
            Some(vec![1u8; 4096])
        );

        // Retention evicts batches by number. The merge worker frees the space later.
        store
            .set_retention(Some(RetentionPolicy::KeepLatest { count: 1 }))
            .expect("set retention");
        assert!(store.get_batch(first).await.expect("get").is_none());
        assert!(store.get_batch(second).await.expect("get").is_some());
        assert_eq!(
            store.oldest_retained_batch().await.expect("oldest"),
            Some(second)
        );
    }

    #[tokio::test]
    async fn reopen_enforces_restored_retention_rule() {
        let dir = tempdir().expect("tempdir");
        let (first, second, third) = {
            let store = RocksStore::open(dir.path(), None).expect("open db");
            let first = store.put_batch(large_batch(1)).await.expect("put");
            let second = store.put_batch(large_batch(2)).await.expect("put");
            let third = store.put_batch(large_batch(3)).await.expect("put");

            // One merged file holds the three rows. The cutoff of the rule falls inside it, so
            // no eviction step drops it, and the store closes with the evicted rows on disk.
            merge_log_rows(&store, first, third);
            assert_eq!(log_files(&store).len(), 1);
            store
                .set_retention(Some(RetentionPolicy::KeepLatest { count: 1 }))
                .expect("set retention");
            (first, second, third)
        };

        // The reopened store computes the cutoff from the stored rule before it serves. The
        // evicted rows are on disk, and no read returns them.
        let store = RocksStore::open(dir.path(), None).expect("reopen db");
        for evicted in [first, second] {
            assert_eq!(log_file_keys_present(&store, evicted), [true; 3]);
            assert!(store.get_batch(evicted).await.expect("get").is_none());
        }
        assert_eq!(
            store.oldest_retained_batch().await.expect("oldest"),
            Some(third)
        );

        // The rule is installed, so the next group moves the cutoff.
        let fourth = store.put_batch(large_batch(4)).await.expect("put");
        assert!(store.get_batch(third).await.expect("get").is_none());
        assert_eq!(
            store.oldest_retained_batch().await.expect("oldest"),
            Some(fourth)
        );
    }

    #[tokio::test]
    async fn reopen_rejects_invalid_persisted_retention_rule() {
        let dir = tempdir().expect("tempdir");
        {
            let store = RocksStore::open(dir.path(), None).expect("open db");

            // A count of zero evicts like `DropAll`. The setter refuses such a rule, so the row
            // is written directly.
            store
                .db
                .put_cf(
                    store.meta_cf(),
                    RETENTION_META_KEY,
                    RetentionPolicy::KeepLatest { count: 0 }.encode(),
                )
                .expect("seed rule row");
        }

        let Err(error) = RocksStore::open(dir.path(), None) else {
            panic!("invalid rule must fail open");
        };
        assert!(error.contains("keep_latest count must be > 0"), "{error}");
    }

    #[tokio::test]
    async fn open_removes_only_staged_files_from_the_staging_directory() {
        // Each open places RocksDB's WAL in the staging directory.
        let dir = tempdir().expect("tempdir");
        let ingest_dir = dir.path().join(LOG_INGEST_DIR);
        let open = || {
            let mut config = RocksConfig::default();
            config.base.set_wal_dir(&ingest_dir);
            RocksStore::open(dir.path(), Some(config)).expect("open db")
        };

        // A retention rule evicts the first two of three groups, and only the WAL holds the rule
        // when the store closes. A fourth group is staged and never committed, as a crash would
        // leave it.
        let leftovers = {
            let store = open();
            for sequence in 1..=3 {
                store.put_batch(small_batch(sequence)).await.expect("put");
            }
            store
                .set_retention(Some(RetentionPolicy::KeepLatest { count: 1 }))
                .expect("set retention");
            assert_eq!(
                store.oldest_retained_batch().await.expect("oldest"),
                Some(3)
            );
            let group = prepared_write(&store, 3, small_batch(4));
            [group.log, group.state]
        };
        for path in &leftovers {
            assert!(path.exists(), "{} must be staged", path.display());
        }

        // Two more files have names that only resemble a staged one.
        let others = ["state-backup.sst", "log-4.sst"].map(|name| ingest_dir.join(name));
        for path in &others {
            std::fs::write(path, b"").expect("write file");
        }

        // The reopened store has the rule, so the evicted groups stay evicted. The staged
        // leftovers are gone, and the other files are not.
        let store = open();
        assert_eq!(
            store.oldest_retained_batch().await.expect("oldest"),
            Some(3)
        );
        assert!(store.get_batch(2).await.expect("get").is_none());
        for path in &leftovers {
            assert!(!path.exists(), "open must remove {}", path.display());
        }
        for path in &others {
            assert!(path.exists(), "open must keep {}", path.display());
        }

        // The rule is installed, so the next group moves the cutoff.
        store.put_batch(small_batch(4)).await.expect("put");
        assert_eq!(
            store.oldest_retained_batch().await.expect("oldest"),
            Some(4)
        );
    }

    /// A policy under `prefix` over keys laid out as a group, two zero bytes and a big-endian
    /// version. It groups keys by the group and orders them by the version.
    fn versioned_policy(prefix: &[u8], retain: RetainPolicy) -> PrunePolicy {
        PrunePolicy {
            scope: KeysScope {
                selector: Selector {
                    prefix: Bytes::copy_from_slice(prefix),
                    payload_regex: Utf8::from(
                        "(?s-u)^(?P<group>[^\\x00]*)\\x00\\x00(?P<version>.{8})$",
                    ),
                },
                group_by: GroupBy {
                    capture_groups: vec![Utf8::from("group")],
                },
                order_by: Some(OrderBy {
                    capture_group: Utf8::from("version"),
                    encoding: OrderEncoding::U64Be,
                }),
            },
            retain,
        }
    }

    /// The key of `version` of `group` for [`versioned_policy`].
    fn versioned_key(prefix: &[u8], group: &[u8], version: u64) -> Vec<u8> {
        [prefix, group, &[0, 0], &version.to_be_bytes()].concat()
    }

    /// Installs `policies` as a Prune request does.
    fn install(store: &RocksStore, policies: Vec<PrunePolicy>) {
        store
            .install_prune_policies(PrunePolicyDocument {
                version: PRUNE_POLICY_DOCUMENT_VERSION,
                policies,
            })
            .expect("install policies");
    }

    /// A policy that removes the one row keyed `key`.
    fn drop_key(key: &'static [u8]) -> PrunePolicy {
        PrunePolicy {
            scope: KeysScope {
                selector: Selector {
                    prefix: Bytes::from_static(key),
                    payload_regex: Utf8::from("(?s-u)^$"),
                },
                group_by: GroupBy::default(),
                order_by: None,
            },
            retain: RetainPolicy::DropAll,
        }
    }

    /// A filter over the policies in `shared`, built as RocksDB builds one for a compaction.
    fn filter_over(shared: &Arc<PrunePolicies>) -> PruneFilter {
        PruneFilterFactory(shared.clone(), PhantomPinned).create(CompactionFilterContext {
            is_full_compaction: false,
            is_manual_compaction: false,
        })
    }

    /// A filter over `policies` with no database behind it.
    fn filter_of(policies: Vec<PrunePolicy>) -> PruneFilter {
        let row = encode_policy_document(&PrunePolicyDocument {
            version: PRUNE_POLICY_DOCUMENT_VERSION,
            policies,
        })
        .expect("encode");
        let shared = Arc::new(PrunePolicies::default());
        shared.publish(compile_policy_row(&row).expect("compile"));
        filter_over(&shared)
    }

    /// Whether `filter` removes `key`.
    fn removes(filter: &mut PruneFilter, key: &[u8]) -> bool {
        matches!(filter.filter(0, key, b""), CompactionDecision::Remove)
    }

    /// Shows `filter` the `keys` largest first, the order in which the state family stores them
    /// and a compaction shows them. Returns the keys it removes, smallest first.
    fn removed(filter: &mut PruneFilter, keys: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut shown = keys.to_vec();
        shown.sort_unstable_by(|a, b| b.cmp(a));
        shown.retain(|key| removes(filter, key));
        shown.reverse();
        shown
    }

    /// The policies of the stored document, in document order.
    fn stored_policies(store: &RocksStore) -> Vec<PrunePolicy> {
        let row = store
            .db
            .get_cf(store.meta_cf(), PRUNE_META_KEY)
            .expect("read row")
            .expect("a policy row must be stored");
        decode_policy_document(&row).expect("decode row").policies
    }

    /// The prefixes of the policies in the stored document, in document order.
    fn stored_prefixes(store: &RocksStore) -> Vec<Vec<u8>> {
        stored_policies(store)
            .iter()
            .map(|policy| policy.scope.selector.prefix.to_vec())
            .collect()
    }

    /// Waits until `ready` holds, and panics with `what` if thirty seconds pass first.
    fn wait_until(ready: impl Fn() -> bool, what: &str) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !ready() {
            assert!(std::time::Instant::now() < deadline, "{what}");
            thread::yield_now();
        }
    }

    #[test]
    fn prune_request_replaces_every_installed_policy() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        install(
            &store,
            vec![
                versioned_policy(&[1], RetainPolicy::DropAll),
                versioned_policy(&[2], RetainPolicy::DropAll),
            ],
        );
        assert_eq!(stored_prefixes(&store), [[1], [2]]);

        // The second request names another prefix. Its document replaces the first request's in
        // the row, and a filter built afterward applies only its policy.
        install(&store, vec![versioned_policy(&[3], RetainPolicy::DropAll)]);
        assert_eq!(stored_prefixes(&store), [[3]]);
        let mut filter = filter_over(&store.prune);
        assert!(!removes(&mut filter, &versioned_key(&[1], b"row", 1)));
        assert!(!removes(&mut filter, &versioned_key(&[2], b"row", 1)));
        assert!(removes(&mut filter, &versioned_key(&[3], b"row", 1)));
    }

    #[test]
    fn only_the_last_prune_request_decides_after_reopen() {
        let dir = tempdir().expect("tempdir");
        {
            let store = RocksStore::open(dir.path(), None).expect("open db");
            install(&store, vec![versioned_policy(&[1], RetainPolicy::DropAll)]);
            install(&store, vec![versioned_policy(&[2], RetainPolicy::DropAll)]);
        }

        // The stored document is the second request's, so only its policy decides after a
        // reopen.
        let store = RocksStore::open(dir.path(), None).expect("reopen db");
        assert_eq!(stored_prefixes(&store), [[2]]);
        let mut filter = filter_over(&store.prune);
        assert!(!removes(&mut filter, &versioned_key(&[1], b"row", 1)));
        assert!(removes(&mut filter, &versioned_key(&[2], b"row", 1)));
    }

    #[test]
    fn prune_install_syncs_the_wal() {
        let dir = tempdir().expect("tempdir");
        let mut config = RocksConfig::default();
        config.base.enable_statistics();

        // The clone shares the database's statistics.
        let statistics = config.base.clone();
        let store = RocksStore::open(dir.path(), Some(config)).expect("open db");
        let synced = || statistics.get_ticker_count(rocksdb::statistics::Ticker::WalFileSynced);

        // An install writes only the meta row, so a rise in the counter comes from that row.
        let before = synced();
        install(&store, vec![versioned_policy(&[1], RetainPolicy::DropAll)]);
        assert!(
            synced() > before,
            "the policy row must be synced before the request is answered"
        );
    }

    #[test]
    fn prune_install_holds_its_lock_until_the_swap() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        install(&store, vec![versioned_policy(&[1], RetainPolicy::DropAll)]);
        thread::scope(|scope| {
            // The test holds the write gate, so a second install stops right before its write,
            // as it would while RocksDB stalls writes. It has taken the install lock by then.
            let gate = store.prune.write_gate.lock();
            let second = scope
                .spawn(|| install(&store, vec![versioned_policy(&[2], RetainPolicy::DropAll)]));
            wait_until(
                || store.prune.install.is_locked(),
                "the second install must take its lock before its write",
            );
            assert_eq!(stored_prefixes(&store), [[1]]);

            // The test holds the lock on the compiled list and opens the gate, so the install
            // writes its row and then waits at the swap. It still holds the install lock, so no
            // third install can write its row and swap ahead of it.
            let compiled = store.prune.compiled.lock();
            drop(gate);
            wait_until(
                || stored_prefixes(&store) == [[2]],
                "the second install must write its row",
            );
            assert!(store.prune.install.is_locked());
            drop(compiled);
            second.join().expect("the second install must not panic");
        });
        assert_eq!(stored_prefixes(&store), [[2]]);
        let mut filter = filter_over(&store.prune);
        assert!(!removes(&mut filter, &versioned_key(&[1], b"row", 1)));
        assert!(removes(&mut filter, &versioned_key(&[2], b"row", 1)));
    }

    #[test]
    fn prune_install_that_fails_its_write_changes_nothing() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let document = |prefix: &[u8]| PrunePolicyDocument {
            version: PRUNE_POLICY_DOCUMENT_VERSION,
            policies: vec![versioned_policy(prefix, RetainPolicy::DropAll)],
        };
        store
            .install_prune_policies(document(&[1]))
            .expect("install policies");
        let compiled = store.prune.current();

        // The write of the second request's row fails. The request gets the error, and the
        // row and the compiled list stay as the first request left them.
        *store.prune.write_gate.lock() = true;
        let error = store
            .install_prune_policies(document(&[2]))
            .expect_err("an install whose write fails must return an error");
        assert_eq!(error, "the write of the prune policy row failed");
        assert_eq!(stored_prefixes(&store), [[1]]);
        assert!(
            Arc::ptr_eq(&store.prune.current(), &compiled),
            "a failed install must leave the compiled list as it was"
        );

        // The failed install released its lock, and the request succeeds when it is sent again.
        *store.prune.write_gate.lock() = false;
        store
            .install_prune_policies(document(&[2]))
            .expect("install policies");
        assert_eq!(stored_prefixes(&store), [[2]]);
    }

    #[test]
    fn prune_install_keeps_none_of_the_requests_buffers() {
        /// A one-byte prefix in a buffer that reports when it is freed.
        struct Reporting(Arc<std::sync::atomic::AtomicBool>);

        impl AsRef<[u8]> for Reporting {
            fn as_ref(&self) -> &[u8] {
                &[1]
            }
        }

        impl Drop for Reporting {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let freed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut policy = versioned_policy(&[1], RetainPolicy::DropAll);
        policy.scope.selector.prefix = Bytes::from_owner(Reporting(freed.clone()));
        install(&store, vec![policy]);

        // The policies the store applies are compiled from the bytes it stores. So the request's
        // buffer is freed when the install returns, on the thread that ran it, and no filter
        // frees it later on a compaction thread.
        assert!(
            freed.load(Ordering::Acquire),
            "an install must not keep a buffer of its request"
        );
        let mut filter = filter_over(&store.prune);
        assert!(removes(&mut filter, &versioned_key(&[1], b"row", 1)));
    }

    // A value this long needs a 64-bit address space.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn prune_row_write_reports_a_value_rocksdb_refuses() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        install(&store, vec![versioned_policy(&[1], RetainPolicy::DropAll)]);

        // The value is one byte longer than the longest that RocksDB stores. RocksDB refuses it
        // by its length, so its zeroed pages are never read or written.
        let refused = vec![0u8; u32::MAX as usize + 1];
        let error = store
            .write_prune_row(refused)
            .expect_err("RocksDB must refuse the value");
        assert!(error.contains("value is too large"), "{error}");
        assert_eq!(stored_prefixes(&store), [[1]]);
    }

    #[test]
    fn filter_does_not_wait_for_an_install_that_waits_on_its_write() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        install(&store, vec![versioned_policy(&[1], RetainPolicy::DropAll)]);
        let keys = [
            versioned_key(&[1], b"row", 1),
            versioned_key(&[2], b"row", 1),
        ];

        // The test holds the write gate, so a second install stops right before its write with
        // the install lock held, as it would while its write waits for the disk.
        let gate = store.prune.write_gate.lock();
        thread::scope(|scope| {
            let second = scope
                .spawn(|| install(&store, vec![versioned_policy(&[2], RetainPolicy::DropAll)]));
            wait_until(
                || store.prune.install.is_locked(),
                "the second install must reach its write",
            );

            // A filter is built meanwhile, as a compaction that starts then builds one. It does
            // not wait for the install, and it decides under the first request's list.
            let (sender, decided) = mpsc::channel();
            let (prune, keys) = (&store.prune, &keys);
            scope.spawn(move || {
                let mut filter = filter_over(prune);
                sender
                    .send(removed(&mut filter, keys))
                    .expect("the test must still wait for the decisions");
            });
            let gone = decided
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("a filter must not wait for an install");
            assert_eq!(gone, [keys[0].clone()]);
            assert_eq!(stored_prefixes(&store), [[1]]);
            drop(gate);
            second.join().expect("the second install must not panic");
        });

        // The install has finished, and a filter decides under its list.
        let mut filter = filter_over(&store.prune);
        assert_eq!(removed(&mut filter, &keys), [keys[1].clone()]);
    }

    #[test]
    fn prune_rules_decide_from_one_key() {
        let filter = |policy| filter_of(vec![policy]);
        let key = |version| versioned_key(&[1], b"row", version);

        let mut drop_all = filter(versioned_policy(&[1], RetainPolicy::DropAll));
        assert!(removes(&mut drop_all, &key(1)));

        // A key outside the prefix stays, and so does a key under it whose payload the regex
        // rejects.
        assert!(!removes(&mut drop_all, &versioned_key(&[2], b"row", 1)));
        assert!(!removes(&mut drop_all, &[1, b'r', 0, 0, 9]));

        let mut greater_than = filter(versioned_policy(
            &[1],
            RetainPolicy::GreaterThan { threshold: 4 },
        ));
        assert!(removes(&mut greater_than, &key(3)));
        assert!(removes(&mut greater_than, &key(4)));
        assert!(!removes(&mut greater_than, &key(5)));

        let mut at_least = filter(versioned_policy(
            &[1],
            RetainPolicy::GreaterThanOrEqual { threshold: 4 },
        ));
        assert!(removes(&mut at_least, &key(3)));
        assert!(!removes(&mut at_least, &key(4)));
        assert!(!removes(&mut at_least, &key(5)));

        // A key is left alone when its group capture took no part in the match, and when its
        // order capture is not the eight bytes of the declared encoding.
        let mut loose = versioned_policy(&[1], RetainPolicy::GreaterThanOrEqual { threshold: 1 });
        loose.scope.selector.payload_regex =
            Utf8::from("(?s-u)^(?:(?P<group>a)|b)(?P<version>.*)$");
        let mut loose = filter(loose);
        assert!(!removes(&mut loose, &[1, b'b', 0, 0, 0, 0, 0, 0, 0, 0]));
        assert!(!removes(&mut loose, &[1, b'a', 9, 9, 9]));
        assert!(removes(&mut loose, &[1, b'a', 0, 0, 0, 0, 0, 0, 0, 0]));
        assert!(!removes(&mut loose, &[1, b'a', 0, 0, 0, 0, 0, 0, 0, 1]));

        // A `KeepLatest` policy keeps the first key of a group that a filter is shown, whatever
        // its order value, since the filter has counted none above it.
        let mut keep_latest = filter(versioned_policy(
            &[1],
            RetainPolicy::KeepLatest { count: 1 },
        ));
        assert!(!removes(&mut keep_latest, &key(1)));
    }

    #[test]
    fn policy_selects_a_key_only_when_its_regex_matches_the_whole_payload() {
        // The regex has no anchors, so it also matches inside a longer payload.
        let mut policy = versioned_policy(&[1], RetainPolicy::DropAll);
        policy.scope.selector.payload_regex =
            Utf8::from("(?s-u)(?P<group>[a-z]+)\\x00\\x00(?P<version>.{8})");
        let mut filter = filter_of(vec![policy]);
        let whole = versioned_key(&[1], b"row", 1);
        assert!(removes(&mut filter, &whole));

        // A match of part of the payload selects nothing, whether the bytes it leaves out come
        // before it or after it.
        let byte_before = [&[1, b'-'][..], &whole[1..]].concat();
        let byte_after = [&whole[..], b"-"].concat();
        assert!(!removes(&mut filter, &byte_before));
        assert!(!removes(&mut filter, &byte_after));
    }

    #[test]
    fn policy_does_not_select_a_key_without_the_order_value_it_declares() {
        // The order capture takes any number of bytes, and it takes no part in the match of a
        // payload that ends in a dash.
        let filter = |encoding: Option<OrderEncoding>| {
            let mut policy = versioned_policy(&[1], RetainPolicy::DropAll);
            policy.scope.selector.payload_regex =
                Utf8::from("(?s-u)^(?P<group>[a-z])(?:-|(?P<version>.*))$");
            policy.scope.order_by = encoding.map(|encoding| OrderBy {
                capture_group: Utf8::from("version"),
                encoding,
            });
            filter_of(vec![policy])
        };
        let eight_bytes = [1, b'a', 0, 0, 0, 0, 0, 0, 0, 9];
        let three_bytes = [1, b'a', 9, 9, 9];
        let no_capture = [1, b'a', b'-'];

        // An integer order value is exactly eight bytes. A key with any other capture, or with
        // none, is not selected, so even a rule that drops every selected key keeps it.
        for encoding in [OrderEncoding::U64Be, OrderEncoding::I64Be] {
            let mut filter = filter(Some(encoding));
            assert!(removes(&mut filter, &eight_bytes));
            assert!(!removes(&mut filter, &three_bytes));
            assert!(!removes(&mut filter, &no_capture));
        }

        // A byte order value has any length, and the capture still has to take part.
        let mut bytes = filter(Some(OrderEncoding::BytesAsc));
        assert!(removes(&mut bytes, &eight_bytes));
        assert!(removes(&mut bytes, &three_bytes));
        assert!(!removes(&mut bytes, &no_capture));

        // A policy that declares no order selects every key its regex matches.
        let mut unordered = filter(None);
        assert!(removes(&mut unordered, &eight_bytes));
        assert!(removes(&mut unordered, &three_bytes));
        assert!(removes(&mut unordered, &no_capture));
    }

    #[test]
    fn keep_latest_without_a_group_capture_keeps_every_key() {
        let mut policy = versioned_policy(&[1], RetainPolicy::KeepLatest { count: 1 });
        policy.scope.group_by = GroupBy::default();
        let keys: Vec<Vec<u8>> = (1..=3)
            .map(|version| versioned_key(&[1], b"row", version))
            .collect();

        // With no group capture every key has the same empty group, and the filter does not
        // count rows in it. It keeps every key under the policy.
        let mut filter = filter_of(vec![policy]);
        assert!(removed(&mut filter, &keys).is_empty());
        assert!(filter.run.is_none());
    }

    #[test]
    fn reopen_rejects_corrupt_prune_policies() {
        // A row that does not decode.
        let dir = tempdir().expect("tempdir");
        {
            let store = RocksStore::open(dir.path(), None).expect("open db");
            store
                .db
                .put_cf(store.meta_cf(), PRUNE_META_KEY, [0xFF; 3])
                .expect("write row");
        }
        let Err(error) = RocksStore::open(dir.path(), None) else {
            panic!("an undecodable document must fail open");
        };
        assert!(error.contains("corrupt prune policy meta row"), "{error}");

        // A valid document with a byte after it.
        let dir = tempdir().expect("tempdir");
        {
            let store = RocksStore::open(dir.path(), None).expect("open db");
            let document = PrunePolicyDocument {
                version: PRUNE_POLICY_DOCUMENT_VERSION,
                policies: vec![versioned_policy(&[1], RetainPolicy::DropAll)],
            };
            let mut row = document.encode().to_vec();
            row.push(0);
            store
                .db
                .put_cf(store.meta_cf(), PRUNE_META_KEY, row)
                .expect("write row");
        }
        let Err(error) = RocksStore::open(dir.path(), None) else {
            panic!("a document with trailing bytes must fail open");
        };
        assert!(error.contains("corrupt prune policy meta row"), "{error}");

        // A row that decodes to a document the SDK rejects.
        let dir = tempdir().expect("tempdir");
        {
            let store = RocksStore::open(dir.path(), None).expect("open db");
            let document = PrunePolicyDocument {
                version: PRUNE_POLICY_DOCUMENT_VERSION,
                policies: vec![versioned_policy(
                    &[1],
                    RetainPolicy::KeepLatest { count: 0 },
                )],
            };
            store
                .db
                .put_cf(store.meta_cf(), PRUNE_META_KEY, document.encode())
                .expect("write row");
        }
        let Err(error) = RocksStore::open(dir.path(), None) else {
            panic!("an invalid document must fail open");
        };
        assert!(error.contains("keep_latest count must be > 0"), "{error}");
    }

    #[test]
    fn keep_latest_accepts_a_count_above_any_group() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");

        // The store accepts a count of `usize::MAX` and stores it as sent.
        let policy = versioned_policy(&[1], RetainPolicy::KeepLatest { count: usize::MAX });
        install(&store, vec![policy.clone()]);
        assert_eq!(stored_policies(&store), [policy]);

        // Group a has five versions and group b has three. No group has that many rows, so
        // nothing is removed, and the filter holds one run whatever the count.
        let keys: Vec<Vec<u8>> = [(b"a", 1..=5), (b"b", 1..=3)]
            .into_iter()
            .flat_map(|(group, versions)| {
                versions.map(|version| versioned_key(&[1], group, version))
            })
            .collect();
        let mut filter = filter_over(&store.prune);
        assert!(removed(&mut filter, &keys).is_empty());
        assert_eq!(filter.run.as_ref().map(|run| run.kept), Some(5));
    }

    #[test]
    fn keep_latest_removes_all_but_the_latest_count_of_each_group() {
        let key = |group: &[u8], version| versioned_key(&[1], group, version);

        // The one version of group b is higher than every version of group a.
        let keys: Vec<Vec<u8>> = [(b"a", 1..=4), (b"b", 9..=9), (b"c", 1..=2)]
            .into_iter()
            .flat_map(|(group, versions)| versions.map(move |version| key(group, version)))
            .collect();

        // Shown every key, the filter removes all but the latest `count` of each group.
        for (count, expected) in [
            (
                1,
                vec![key(b"a", 1), key(b"a", 2), key(b"a", 3), key(b"c", 1)],
            ),
            (2, vec![key(b"a", 1), key(b"a", 2)]),
            (3, vec![key(b"a", 1)]),
            (4, vec![]),
        ] {
            let mut filter = filter_of(vec![versioned_policy(
                &[1],
                RetainPolicy::KeepLatest { count },
            )]);
            assert_eq!(removed(&mut filter, &keys), expected, "keep latest {count}");
        }
    }

    #[test]
    fn keep_latest_counts_only_the_keys_a_compaction_shows() {
        let key = |version| versioned_key(&[1], b"a", version);
        let policy = || versioned_policy(&[1], RetainPolicy::KeepLatest { count: 2 });

        // Versions 4 and 5 are in a file the compaction did not take. The filter does not count
        // them, so it keeps versions 2 and 3, the latest two it is shown.
        let mut filter = filter_of(vec![policy()]);
        assert_eq!(removed(&mut filter, &[key(1), key(2), key(3)]), [key(1)]);

        // A compaction that takes every file shows all five and leaves versions 4 and 5.
        let mut filter = filter_of(vec![policy()]);
        let all: Vec<Vec<u8>> = (1..=5).map(key).collect();
        assert_eq!(removed(&mut filter, &all), all[..3]);
    }

    #[test]
    fn keep_latest_removes_every_key_past_a_large_count() {
        // The filter keeps one run in memory. A count of 4,096 over 5,000 versions removes the
        // oldest 904.
        let keys: Vec<Vec<u8>> = (1..=5000)
            .map(|version| versioned_key(&[1], b"row", version))
            .collect();
        let mut filter = filter_of(vec![versioned_policy(
            &[1],
            RetainPolicy::KeepLatest { count: 4096 },
        )]);
        assert_eq!(removed(&mut filter, &keys), keys[..904]);
    }

    #[test]
    fn keep_latest_breaks_ties_by_key_order() {
        // Two rows of one group share an order value. The later key counts as the newer.
        let policy = |count| {
            let mut policy = versioned_policy(&[1], RetainPolicy::KeepLatest { count });
            policy.scope.selector.payload_regex =
                Utf8::from("(?s-u)^(?P<group>[a-z])(?P<version>.{8})[xyz]$");
            policy
        };
        let key = |last: u8| [&[1, b'a'][..], &7u64.to_be_bytes(), &[last]].concat();
        let mut filter = filter_of(vec![policy(1)]);
        assert_eq!(removed(&mut filter, &[key(b'x'), key(b'y')]), [key(b'x')]);

        // With a third row of the same order value and a count of two, the first row has two
        // newer rows and the second has one.
        let mut filter = filter_of(vec![policy(2)]);
        assert_eq!(
            removed(&mut filter, &[key(b'x'), key(b'y'), key(b'z')]),
            [key(b'x')]
        );
    }

    #[test]
    fn keep_latest_counts_each_policy_under_its_own_rule() {
        // Both prefixes hold three versions of a group of the same name. The keys of the second
        // policy are shown first, and the first key of the first policy ends their run. So no
        // key counts under the other policy. The filter keeps two rows under the first policy
        // and one under the second.
        let keys: Vec<Vec<u8>> = [1, 2]
            .into_iter()
            .flat_map(|prefix| (1..=3).map(move |version| versioned_key(&[prefix], b"a", version)))
            .collect();
        let mut filter = filter_of(vec![
            versioned_policy(&[1], RetainPolicy::KeepLatest { count: 2 }),
            versioned_policy(&[2], RetainPolicy::KeepLatest { count: 1 }),
        ]);
        assert_eq!(
            removed(&mut filter, &keys),
            [keys[0].clone(), keys[3].clone(), keys[4].clone()]
        );
    }

    #[test]
    fn keep_latest_compares_i64_order_values_as_signed() {
        let mut policy = versioned_policy(&[1], RetainPolicy::KeepLatest { count: 1 });
        policy.scope.order_by = Some(OrderBy {
            capture_group: Utf8::from("version"),
            encoding: OrderEncoding::I64Be,
        });

        // The bytes of a negative version sort after those of a positive one, so the filter is
        // shown the versions as -1, -2, 5.
        let key = |version: i64| [&[1, b'a', 0, 0][..], &version.to_be_bytes()].concat();
        let keys = [key(5), key(-2), key(-1)];

        // Version -1 is shown first and kept. Version -2 is older and removed. Version 5 is
        // newer than the kept -1, so it is kept as well, and it is the newest of the group.
        let mut filter = filter_of(vec![policy]);
        assert_eq!(removed(&mut filter, &keys), [key(-2)]);
    }

    #[test]
    fn keep_latest_compares_byte_order_values_bytewise() {
        let mut policy = versioned_policy(&[1], RetainPolicy::KeepLatest { count: 1 });
        policy.scope.selector.payload_regex =
            Utf8::from("(?s-u)^(?P<group>[a-z])[xyz](?P<version>.*)$");
        policy.scope.order_by = Some(OrderBy {
            capture_group: Utf8::from("version"),
            encoding: OrderEncoding::BytesAsc,
        });

        // A tag sorts the keys of the group before their order values do. The filter is shown
        // the order values b, ab and then a, and b sorts after the longer ab.
        let key = |tag: u8, order: &[u8]| [&[1, b'a', tag][..], order].concat();
        let keys = [key(b'x', b"a"), key(b'y', b"ab"), key(b'z', b"b")];
        let mut filter = filter_of(vec![policy.clone()]);
        assert_eq!(removed(&mut filter, &keys), keys[..2]);

        // Shown ab first and then b, the filter keeps both, since b is the newer.
        let keys = [key(b'y', b"b"), key(b'z', b"ab")];
        let mut filter = filter_of(vec![policy]);
        assert!(removed(&mut filter, &keys).is_empty());
    }

    #[test]
    fn keep_latest_keeps_groups_apart_whose_captures_join_to_the_same_bytes() {
        let mut policy = versioned_policy(&[1], RetainPolicy::KeepLatest { count: 1 });
        policy.scope.selector.payload_regex =
            Utf8::from("(?s-u)^(?P<first>[a-z]*)/(?P<second>[a-z]*)(?P<version>.{8})$");
        policy.scope.group_by.capture_groups = vec![Utf8::from("first"), Utf8::from("second")];

        // The captures of group (a, bc) and of group (ab, c) both join to abc.
        let key = |group: &[u8], version: u64| [&[1][..], group, &version.to_be_bytes()].concat();
        let keys = [key(b"a/bc", 1), key(b"a/bc", 2), key(b"ab/c", 2)];

        // The row of group (ab, c) is shown first. Version 2 of group (a, bc) has the same
        // version and the smaller key, and it is kept as the newest of its own group.
        let mut filter = filter_of(vec![policy]);
        assert_eq!(removed(&mut filter, &keys), [key(b"a/bc", 1)]);
    }

    #[test]
    fn keep_latest_keeps_extra_keys_when_a_group_does_not_sort_together() {
        // The version comes first in the key, so the versions of one group are apart. Each key
        // is shown after a key of another group or after none, so nothing is removed.
        let mut policy = versioned_policy(&[1], RetainPolicy::KeepLatest { count: 1 });
        policy.scope.selector.payload_regex =
            Utf8::from("(?s-u)^(?P<version>.{8})(?P<group>[a-z])$");
        let key = |version: u64, group: u8| [&[1][..], &version.to_be_bytes(), &[group]].concat();
        let keys = [key(1, b'a'), key(1, b'b'), key(2, b'a'), key(2, b'b')];
        let mut filter = filter_of(vec![policy]);
        assert!(removed(&mut filter, &keys).is_empty());
    }

    #[test]
    fn keep_latest_keeps_the_newest_when_order_runs_against_key_order() {
        // A tag sorts the keys of a group before their versions do.
        let policy = |count| {
            let mut policy = versioned_policy(&[1], RetainPolicy::KeepLatest { count });
            policy.scope.selector.payload_regex =
                Utf8::from("(?s-u)^(?P<group>[a-z])[xyz](?P<version>.{8})$");
            policy
        };
        let key = |tag: u8, version: u64| [&[1, b'a', tag][..], &version.to_be_bytes()].concat();

        // The filter is shown the versions as 1, 9, 5. It keeps 1, the first shown. Neither 9
        // nor 5 is older than every kept version, so both stay, and the newest stays with them.
        let rising = [key(b'x', 5), key(b'y', 9), key(b'z', 1)];
        let mut filter = filter_of(vec![policy(1)]);
        assert!(removed(&mut filter, &rising).is_empty());

        // Shown as 9, 1, 5, the filter keeps 9 and removes both versions that are older.
        let falling = [key(b'x', 5), key(b'y', 1), key(b'z', 9)];
        let mut filter = filter_of(vec![policy(1)]);
        assert_eq!(removed(&mut filter, &falling), falling[..2]);

        // With a count of two it keeps 9 and 1. Version 5 is newer than the kept 1, so the run
        // has not kept two versions above it, and it stays.
        let mut filter = filter_of(vec![policy(2)]);
        assert!(removed(&mut filter, &falling).is_empty());
    }

    /// Writes a row under each of `keys` in one batch.
    fn put_keys(store: &RocksStore, keys: &[Vec<u8>]) {
        let mut batch = rocksdb::WriteBatch::default();
        for key in keys {
            batch.put(key, b"row");
        }
        store.db.write(batch).expect("write");
    }

    #[test]
    fn a_full_compaction_prunes_past_keys_of_no_policy() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        install(
            &store,
            vec![
                versioned_policy(&[1], RetainPolicy::KeepLatest { count: 1 }),
                versioned_policy(&[3], RetainPolicy::KeepLatest { count: 1 }),
            ],
        );

        // A thousand keys of no policy lie between the versions under the two policies.
        let keys: Vec<Vec<u8>> = (1..=100)
            .map(|version| versioned_key(&[1], b"row", version))
            .chain((0..1000u32).map(|n| [&[2][..], &n.to_be_bytes()].concat()))
            .chain((1..=2000).map(|version| versioned_key(&[3], b"row", version)))
            .collect();
        put_keys(&store, &keys);

        // One compaction of every file leaves the newest version under each policy and every
        // key of no policy.
        store.compact_state();
        let live = |prefix: u8| {
            keys.iter()
                .filter(|key| key[0] == prefix && store.get_raw(key).expect("get").is_some())
                .count()
        };
        assert_eq!((live(1), live(2), live(3)), (1, 1000, 1));
    }

    #[test]
    fn filter_keeps_the_policies_it_was_built_with() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        install(
            &store,
            vec![
                versioned_policy(&[1], RetainPolicy::DropAll),
                versioned_policy(&[2], RetainPolicy::KeepLatest { count: 1 }),
            ],
        );
        let dropped: Vec<Vec<u8>> = (1..=2)
            .map(|version| versioned_key(&[1], b"row", version))
            .collect();
        let versions: Vec<Vec<u8>> = (1..=2)
            .map(|version| versioned_key(&[2], b"row", version))
            .collect();

        // The filter is in the middle of a compaction when a request replaces both policies
        // with one that keeps every row.
        let mut filter = filter_over(&store.prune);
        assert!(removes(&mut filter, &dropped[0]));
        install(
            &store,
            vec![versioned_policy(
                &[1],
                RetainPolicy::GreaterThanOrEqual { threshold: 0 },
            )],
        );

        // The filter decides the rest of its compaction under the list it was built with, and
        // that includes the rows it counts after the request.
        assert!(removes(&mut filter, &dropped[1]));
        assert_eq!(removed(&mut filter, &versions), versions[..1]);

        // A filter built after the request decides under the request's list.
        let mut filter = filter_over(&store.prune);
        assert!(removed(&mut filter, &dropped).is_empty());
        assert!(removed(&mut filter, &versions).is_empty());
    }

    /// Live SST files of the state column family as (name, level), sorted by name.
    fn state_file_names(store: &RocksStore) -> Vec<(String, i32)> {
        let mut files: Vec<_> = store
            .db
            .live_files()
            .expect("live files")
            .into_iter()
            .filter(|file| file.column_family_name == STATE_CF)
            .map(|file| (file.name, file.level))
            .collect();
        files.sort();
        files
    }

    /// Rows holding `version` of each group in `groups`, keyed for [`versioned_policy`] under
    /// the prefix `[1]`, with values of `value_len` bytes.
    fn version_rows(
        groups: std::ops::Range<u64>,
        version: u64,
        value_len: usize,
    ) -> Vec<(Bytes, Bytes)> {
        groups
            .map(|group| {
                (
                    Bytes::from(versioned_key(
                        &[1],
                        format!("g{group:03}").as_bytes(),
                        version,
                    )),
                    Bytes::from(vec![7; value_len]),
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn keep_latest_does_not_count_keys_in_a_file_the_compaction_skips() {
        // Fifteen files above the oldest one make sixteen sorted runs. At sixteen the state
        // family starts a compaction by itself.
        const OLD_VERSIONS: u64 = 15;
        const NEWEST: u64 = 100;
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        install(
            &store,
            vec![versioned_policy(
                &[1],
                RetainPolicy::KeepLatest { count: 1 },
            )],
        );

        // The newest version of every group is ingested first, as one large file.
        store
            .put_batch(version_rows(0..64, NEWEST, 4096))
            .await
            .expect("put");
        let oldest_file = state_file_names(&store);
        assert_eq!(oldest_file.len(), 1);

        // Older versions of a few groups follow as small files that overlap it. RocksDB
        // compacts the small files together and leaves the large one alone.
        for version in 1..=OLD_VERSIONS {
            store
                .put_batch(version_rows(1..6, version, 8))
                .await
                .expect("put");
        }
        store
            .db
            .wait_for_compact(&rocksdb::WaitForCompactOptions::default())
            .expect("wait for compaction");
        let files = state_file_names(&store);
        assert_eq!(files.len(), 2, "{files:?}");
        assert!(files.contains(&oldest_file[0]), "{files:?}");

        // The newest version of each group sits in the file the compaction skipped, so the
        // filter did not count it. Of the versions it was shown it kept the latest and removed
        // the rest.
        let live = |key: &Bytes| store.get_raw(key).expect("get").is_some();
        for version in 1..=OLD_VERSIONS {
            for (key, _) in version_rows(1..6, version, 8) {
                assert_eq!(live(&key), version == OLD_VERSIONS, "version {version}");
            }
        }
        assert!(version_rows(0..64, NEWEST, 4096)
            .iter()
            .all(|(key, _)| live(key)));

        // A compaction of every file shows the filter both versions of a group together, and
        // only the newest is left.
        store.compact_state();
        for (key, _) in version_rows(1..6, OLD_VERSIONS, 8) {
            assert!(!live(&key));
        }
        for (key, value) in version_rows(0..64, NEWEST, 4096) {
            assert_eq!(
                store.get_raw(&key).expect("get").as_deref(),
                Some(&value[..])
            );
        }
    }

    /// A compaction can be shown an older copy of a key that a filter removed in newer files.
    /// Under one document the filter counts the copy and the group keeps its newest live row.
    #[test]
    fn keep_latest_counts_a_dead_copy_of_a_key_without_harm() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        install(
            &store,
            vec![versioned_policy(
                &[1],
                RetainPolicy::KeepLatest { count: 1 },
            )],
        );
        let version = |version: u64| Bytes::from(versioned_key(&[1], b"a", version));
        let row = Bytes::from_static(b"row");

        // Every file holds the anchor key, so it overlaps every other file and makes a sorted
        // run of its own. Its filler row is under no policy and sets the size of the file.
        let mut sequence = 0u64;
        let mut commit = |versions: &[u64], filler: usize| {
            let mut rows = vec![
                (Bytes::from_static(&[0]), row.clone()),
                (
                    Bytes::from([&[2][..], &sequence.to_be_bytes()].concat()),
                    Bytes::from(vec![7; filler]),
                ),
            ];
            rows.extend(versions.iter().map(|at| (version(*at), row.clone())));
            commit_and_apply(&store, prepared_write(&store, sequence, rows));
            sequence += 1;
        };
        let wait = || {
            store
                .db
                .wait_for_compact(&rocksdb::WaitForCompactOptions::default())
                .expect("wait for compaction")
        };
        let live = |at: u64| store.get_raw(&version(at)).expect("get").is_some();

        // The two oldest files are large and alike. The older holds version 0, and the newer
        // holds versions 3 and 5.
        commit(&[0], 1 << 20);
        commit(&[3, 5], 1 << 20);
        let old_files = state_file_names(&store);
        assert_eq!(old_files.len(), 2);

        // Fourteen small files follow, sixteen sorted runs in all. Each writes version 5 again,
        // as a client that repeats a Put does, and the last brings version 7. RocksDB compacts
        // the small files together and shows its filter version 7 and the newest of their
        // copies of version 5. The filter keeps 7 and removes 5. The tombstone hides every copy
        // of version 5, the one in the large file included.
        for file in 0..14 {
            commit(if file == 13 { &[5, 7] } else { &[5] }, 4096);
        }
        wait();
        let files = state_file_names(&store);
        assert_eq!(files.len(), 3, "{files:?}");
        assert!(old_files.iter().all(|old| files.contains(old)), "{files:?}");
        assert_eq!([0, 3, 5, 7].map(live), [true, true, false, true]);
        let tombstone_file: Vec<_> = files
            .into_iter()
            .filter(|file| !old_files.contains(file))
            .collect();

        // Thirteen more files, each smaller than the one before it, make sixteen sorted runs
        // again. RocksDB merges runs of about one size, so it passes every file down to the one
        // with the tombstone and compacts the two large files.
        for file in (0..13).rev() {
            commit(&[], (1024 * 4u64.pow(file) / 3u64.pow(file)) as usize);
        }
        wait();
        let files = state_file_names(&store);
        assert_eq!(files.len(), 15, "{files:?}");
        assert!(files.contains(&tombstone_file[0]), "{files:?}");
        assert!(
            !old_files.iter().any(|old| files.contains(old)),
            "{files:?}"
        );

        // That compaction was shown the dead copy of version 5, then versions 3 and 0. It
        // counted the copy and removed both, the only way a count of one removes version 3
        // here. Version 7 ranks above all three, so the group still has its newest live row.
        assert_eq!([0, 3, 5, 7].map(live), [false, false, false, true]);

        // A compaction of every file leaves the same row.
        store.compact_state();
        assert_eq!([0, 3, 5, 7].map(live), [false, false, false, true]);
    }

    #[test]
    fn keep_latest_keeps_count_rows_while_many_files_compact() {
        const COUNT: usize = 3;
        const GROUPS: usize = 8;
        for seed in [1u64, 2, 3] {
            let dir = tempdir().expect("tempdir");

            // Four background jobs let RocksDB run several compactions at once. Whether two
            // run at once is up to RocksDB.
            let mut config = RocksConfig::default();
            config.engine.max_background_jobs = NonZeroU32::new(4).expect("nonzero");
            let store = RocksStore::open(dir.path(), Some(config)).expect("open db");
            install(
                &store,
                vec![versioned_policy(
                    &[1],
                    RetainPolicy::KeepLatest { count: COUNT },
                )],
            );
            let key = |group: usize, version: u64| {
                Bytes::from(versioned_key(&[1], &[b'a' + group as u8], version))
            };
            let row = Bytes::from_static(b"row");
            let mut state = seed;
            let mut random = |below: u64| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state % below
            };

            // The first commit's file spans every key, so each later file overlaps it.
            let mut sequence = 0;
            let mut commit = |rows: Vec<(Bytes, Bytes)>| {
                commit_and_apply(&store, prepared_write(&store, sequence, rows));
                sequence += 1;
            };
            commit(vec![
                (Bytes::from_static(&[0]), row.clone()),
                (Bytes::from_static(&[255]), row.clone()),
            ]);

            // Every version ever written, by group, and how many of them are gone.
            let mut written = vec![BTreeSet::new(); GROUPS];
            let mut pruned = 0;
            let anchor = Bytes::from_static(&[0, 1]);
            for _ in 0..3 {
                // Thirty-two files arrive, twice as many as start a compaction. Each file
                // rewrites one key, so it overlaps every other file and makes a sorted run of its
                // own. It adds up to three versions, most of them the newest of their group, and
                // some a version written before.
                for _ in 0..32 {
                    let mut rows = BTreeMap::from([(anchor.clone(), row.clone())]);
                    for _ in 0..3 {
                        let group = random(GROUPS as u64) as usize;
                        let newest = written[group].last().copied().unwrap_or(0);
                        let version = if random(4) == 0 {
                            1 + random(newest + 1)
                        } else {
                            newest + 1
                        };
                        written[group].insert(version);
                        rows.insert(key(group, version), row.clone());
                    }
                    commit(rows.into_iter().collect());
                }
                store
                    .db
                    .wait_for_compact(&rocksdb::WaitForCompactOptions::default())
                    .expect("wait for compaction");

                // The compactions removed rows, and the latest `COUNT` versions of every group are
                // still there.
                let live = |group: usize, version: &u64| {
                    store.get_raw(&key(group, *version)).expect("get").is_some()
                };
                let mut gone = 0;
                for (group, versions) in written.iter().enumerate() {
                    gone += versions
                        .iter()
                        .filter(|version| !live(group, version))
                        .count();
                    for version in versions.iter().rev().take(COUNT) {
                        assert!(
                            live(group, version),
                            "seed {seed}: group {group} must keep {version} of {versions:?}"
                        );
                    }
                }
                assert!(gone > pruned, "seed {seed}: the compactions must prune");
                pruned = gone;
            }

            // A compaction of every file leaves exactly the latest `COUNT` versions of each
            // group.
            store.compact_state();
            for (group, versions) in written.iter().enumerate() {
                let live: Vec<u64> = versions
                    .iter()
                    .copied()
                    .filter(|version| store.get_raw(&key(group, *version)).expect("get").is_some())
                    .collect();
                let latest: Vec<u64> = versions.iter().rev().take(COUNT).rev().copied().collect();
                assert_eq!(live, latest, "seed {seed}: group {group}");
            }
        }
    }

    /// Readability of each key of `sequence`'s log file in file order (head sentinel, row,
    /// tail sentinel).
    fn log_file_keys_present(store: &RocksStore, sequence: u64) -> [bool; 3] {
        let present = |key: &[u8]| {
            store
                .db
                .get_cf(store.log_cf(), key)
                .expect("get log key")
                .is_some()
        };
        [
            present(&log_head_sentinel(sequence)),
            present(&sequence_log_key(sequence)),
            present(&log_tail_sentinel(sequence)),
        ]
    }

    /// Live SST files of the log column family as (name, level), sorted by name.
    fn log_files(store: &RocksStore) -> Vec<(String, i32)> {
        let mut files: Vec<_> = store
            .db
            .live_files()
            .expect("live files")
            .into_iter()
            .filter(|file| file.column_family_name == LOG_CF)
            .map(|file| (file.name, file.level))
            .collect();
        files.sort();
        files
    }

    /// Every key and value of the log column family from `start` on, as the files hold them.
    fn log_rows_from(store: &RocksStore, start: &[u8]) -> Vec<(Bytes, Bytes)> {
        store
            .db
            .iterator_cf(
                store.log_cf(),
                IteratorMode::From(start, Direction::Forward),
            )
            .map(|item| {
                let (key, value) = item.expect("log row");
                (Bytes::from(key), Bytes::from(value))
            })
            .collect()
    }

    /// Runs one eviction step as the merge worker's first, waits until at most `left` log files
    /// are live, and returns the step's cutoff.
    ///
    /// The store's own worker can be in its first step at that moment. RocksDB lets the second
    /// caller skip a file that the first is dropping, so the files can still be listed when this
    /// step returns.
    async fn evict(store: &RocksStore, left: usize) -> u64 {
        let cutoff = evict_log_files(&store.db, &store.frontiers, 1).expect("eviction step");
        wait_for_log_files(store, left).await;
        cutoff
    }

    /// Compacts the log files of sequences `first..=last` into one, as a merge of that run does.
    fn merge_log_rows(store: &RocksStore, first: u64, last: u64) {
        let mut options = CompactOptions::default();
        options.set_bottommost_level_compaction(BottommostLevelCompaction::Force);
        store.db.compact_range_cf_opt(
            store.log_cf(),
            Some(log_head_sentinel(first)),
            Some(log_tail_sentinel(last)),
            &options,
        );
    }

    /// Deletes the log rows below `cutoff` with a range tombstone and stores the published
    /// frontier as the state floor, in one unsynced batch. The store writes no range tombstone,
    /// and a store that holds one has it from a batch like this.
    fn seed_range_tombstone(store: &RocksStore, cutoff: u64) {
        let mut batch = rocksdb::WriteBatch::default();
        batch.put_cf(
            store.meta_cf(),
            SEQ_META_KEY,
            store.current_sequence().to_le_bytes(),
        );
        batch.delete_range_cf(
            store.log_cf(),
            &sequence_log_key(0)[..],
            &log_head_sentinel(cutoff)[..],
        );
        store.db.write(batch).expect("seed range tombstone");
    }

    /// An eviction step drops the files below the cutoff. The oldest retained file is outside
    /// the dropped range, so it keeps its name and is not rewritten.
    #[tokio::test]
    async fn eviction_step_drops_dead_files_and_leaves_the_oldest_retained_file() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        for tag in 1..=3u8 {
            store.put_batch(large_batch(tag)).await.expect("put");
        }
        let before = log_files(&store);
        assert_eq!(before.len(), 3);

        // Cutoff 3 evicts sequences 1 and 2. The dropped range ends at the tail sentinel of
        // sequence 2, below the head sentinel that starts the file of sequence 3.
        store
            .set_retention(Some(RetentionPolicy::KeepLatest { count: 1 }))
            .expect("set retention");
        assert_eq!(evict(&store, 1).await, 3);
        let after = log_files(&store);
        assert_eq!(after.len(), 1, "only the retained file remains");
        assert!(
            before.contains(&after[0]),
            "the retained log file must survive the step unchanged"
        );
        assert_eq!(log_file_keys_present(&store, 2), [false; 3]);
        assert_eq!(log_file_keys_present(&store, 3), [true; 3]);
    }

    /// An eviction step drops a merged file once every row in it is below the cutoff. Until then
    /// the file stays as it is, and every row in it reads back byte for byte.
    #[tokio::test]
    async fn eviction_step_keeps_a_file_that_the_cutoff_falls_inside() {
        let dir = tempdir().expect("tempdir");

        // The default trigger is far above sixteen files, so the merge worker merges nothing and
        // the test runs each merge itself. A step of the worker drops no file that the steps of
        // the test leave.
        let store = RocksStore::open(dir.path(), None).expect("open db");
        for sequence in 1..=14 {
            store.put_batch(small_batch(sequence)).await.expect("put");
        }

        // Two merged files hold sequences 1 to 8 and 9 to 12, and sequences 13 and 14 have a
        // file each.
        merge_log_rows(&store, 1, 8);
        merge_log_rows(&store, 9, 12);
        let files = log_files(&store);
        assert_eq!(files.len(), 4);

        // The cutoff, sequence 11, falls inside the second merged file.
        store
            .set_retention(Some(RetentionPolicy::KeepLatest { count: 4 }))
            .expect("set retention");
        let rows = log_rows_from(&store, &log_head_sentinel(9));
        assert_eq!(rows.len(), 3 * 6, "six sequences with their sentinels");

        // The step drops the first merged file whole. The other files keep their names, and
        // every key and value in them is as it was, the evicted rows 9 and 10 included.
        assert_eq!(evict(&store, 3).await, 11);
        let left = log_files(&store);
        assert_eq!(left.len(), 3);
        assert!(
            left.iter().all(|file| files.contains(file)),
            "the step must rewrite no file: {files:?} then {left:?}"
        );
        assert_eq!(log_rows_from(&store, &sequence_log_key(0)), rows);

        // Reads answer by the cutoff, whatever is on disk.
        assert_eq!(
            store.oldest_retained_batch().await.expect("oldest"),
            Some(11)
        );
        assert!(store.get_batch(10).await.expect("get").is_none());
        for sequence in 11..=14 {
            let batch = store
                .get_batch(sequence)
                .await
                .expect("get batch")
                .unwrap_or_else(|| panic!("batch {sequence} must be retained"));
            assert_eq!(batch_entries(batch), small_batch(sequence));
        }

        // Two more groups move the cutoff to 13, past the last row of the second merged file,
        // and the next step drops that file.
        for sequence in 15..=16 {
            store.put_batch(small_batch(sequence)).await.expect("put");
        }
        assert_eq!(evict(&store, 4).await, 13);
        assert_eq!(log_files(&store).len(), 4);
        assert_eq!(log_file_keys_present(&store, 12), [false; 3]);
        assert_eq!(log_file_keys_present(&store, 13), [true; 3]);
    }

    /// Opens a store that merges its log files every `log_merge_files` commit groups.
    fn open_merging(path: &Path, log_merge_files: usize) -> RocksStore {
        RocksStore::open(
            path,
            Some(RocksConfig {
                write_pipeline: RocksWritePipelineConfig {
                    log_merge_files: NonZeroUsize::new(log_merge_files).expect("nonzero"),
                    ..Default::default()
                },
                ..Default::default()
            }),
        )
        .expect("open db")
    }

    /// Waits for the merge worker to leave at most `at_most` log files.
    async fn wait_for_log_files(store: &RocksStore, at_most: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            while log_files(store).len() > at_most {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "the merge worker must leave at most {at_most} log files: {:?}",
                log_files(store)
            )
        });
    }

    /// The rows of the small batch committed as `sequence`.
    fn small_batch(sequence: u64) -> Vec<(Bytes, Bytes)> {
        let mut key = b"merge-".to_vec();
        key.extend_from_slice(&sequence.to_be_bytes());
        vec![(
            Bytes::from(key),
            Bytes::from(sequence.to_le_bytes().to_vec()),
        )]
    }

    /// Asserts that sequences `1..=newest` are all in the log with their sentinels and in the
    /// state, exactly as [`small_batch`] wrote them.
    async fn assert_small_batches(store: &RocksStore, newest: u64) {
        assert_eq!(store.current_sequence(), newest);
        assert_eq!(
            store.oldest_retained_batch().await.expect("oldest"),
            Some(1)
        );
        for sequence in 1..=newest {
            let batch = store
                .get_batch(sequence)
                .await
                .expect("get batch")
                .unwrap_or_else(|| panic!("batch {sequence} must be retained"));
            assert_eq!(batch_entries(batch), small_batch(sequence));
            assert_eq!(log_file_keys_present(store, sequence), [true; 3]);
            let (key, value) = small_batch(sequence).remove(0);
            assert_eq!(
                store.get_raw(&key).expect("get").as_deref(),
                Some(&value[..])
            );
        }
    }

    /// A bottom-level log file holding sequences `first..=last`.
    fn log_file(first: u64, last: u64, size: u64) -> LogFile {
        LogFile {
            start: log_head_sentinel(first).to_vec(),
            end: log_tail_sentinel(last).to_vec(),
            size,
        }
    }

    #[test]
    fn log_merge_plan_waits_for_the_newest_run_and_closes_older_ones() {
        // A file of exactly the small-file limit is the smallest that counts as large.
        const LARGE: u64 = LOG_MERGE_SMALL_BYTES;
        let singles = |sequences: std::ops::RangeInclusive<u64>| {
            sequences.map(|sequence| log_file(sequence, sequence, 1024))
        };

        // The newest run merges only once it holds the trigger count.
        let mut files: Vec<LogFile> = singles(1..=7).collect();
        assert_eq!(plan_log_merge(&files, 8), None);
        files.push(log_file(8, 8, 1024));
        assert_eq!(plan_log_merge(&files, 8), Some(0..8));

        // A small file left by an earlier merge is part of the run, and large files are not.
        let mut files = vec![log_file(1, 100, LARGE), log_file(101, 150, LARGE - 1)];
        files.extend(singles(151..=157));
        assert_eq!(plan_log_merge(&files, 8), Some(1..9));
        assert_eq!(plan_log_merge(&files[..8], 8), None);

        // A run that a large file closes merges from two files up, oldest run first, and a
        // lone small file before a large one stays.
        let mut files = vec![log_file(1, 1, 1024), log_file(2, 2, LARGE)];
        files.extend(singles(3..=4));
        files.push(log_file(5, 5, LARGE));
        files.extend(singles(6..=9));
        assert_eq!(plan_log_merge(&files, 8), Some(2..4));
        assert_eq!(plan_log_merge(&files, 4), Some(2..4));
        assert_eq!(plan_log_merge(&files[4..], 4), Some(1..5));

        // One merge takes as many files as the byte budget of a pass holds, and a merge needs at
        // least two files.
        let files: Vec<LogFile> = (1..=200).map(|s| log_file(s, s, LARGE - 1)).collect();
        let run = plan_log_merge(&files, 8).expect("run");
        let bytes: u64 = files[run.clone()].iter().map(|file| file.size).sum();
        assert_eq!(run.start, 0);
        assert!(bytes <= LOG_MERGE_PASS_BYTES && bytes + LARGE > LOG_MERGE_PASS_BYTES);
        assert_eq!(plan_log_merge(&files[..2], 1), Some(0..2));
        assert_eq!(plan_log_merge(&files[..1], 1), None);
    }

    #[test]
    fn log_merge_plan_takes_a_backlog_in_bounded_passes() {
        // Four passes' worth of one-row files hold far less than the byte budget of one pass,
        // so the file limit alone ends the first pass.
        let mut files: Vec<LogFile> = (1..=4 * LOG_MERGE_PASS_FILES as u64)
            .map(|sequence| log_file(sequence, sequence, 1250))
            .collect();
        assert_eq!(
            plan_log_merge(&files, DEFAULT_LOG_MERGE_FILES),
            Some(0..LOG_MERGE_PASS_FILES)
        );

        // Drain the backlog the way the merge worker does. Each pass leaves one small output in
        // place of its inputs, and the next plan starts from that output.
        while let Some(run) = plan_log_merge(&files, DEFAULT_LOG_MERGE_FILES) {
            assert!(
                run.len() <= LOG_MERGE_PASS_FILES,
                "one pass must select at most {LOG_MERGE_PASS_FILES} files, selected {}",
                run.len()
            );
            let output = LogFile {
                start: files[run.start].start.clone(),
                end: files[run.end - 1].end.clone(),
                size: files[run.clone()].iter().map(|file| file.size).sum(),
            };
            files.splice(run, [output]);
        }
        assert!(
            files.len() < DEFAULT_LOG_MERGE_FILES,
            "the passes must drain the backlog below the trigger, left {} files",
            files.len()
        );

        // Under a trigger above the pass limit, the newest run merges once it holds
        // `LOG_MERGE_PASS_FILES` files.
        let files: Vec<LogFile> = (1..=LOG_MERGE_PASS_FILES as u64)
            .map(|sequence| log_file(sequence, sequence, 1250))
            .collect();
        assert_eq!(
            plan_log_merge(&files, 2 * LOG_MERGE_PASS_FILES),
            Some(0..LOG_MERGE_PASS_FILES)
        );
        assert_eq!(
            plan_log_merge(&files[..LOG_MERGE_PASS_FILES - 1], 2 * LOG_MERGE_PASS_FILES),
            None
        );
    }

    #[tokio::test]
    async fn releasing_a_state_snapshot_keeps_the_merged_log_file() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");

        // The merged file spans a Put before the snapshot and a Put after it.
        store.put_batch(small_batch(1)).await.expect("first put");
        let snapshot = OwnedRocksSnapshot::capture(store.db.clone(), &store.frontiers);
        store.put_batch(small_batch(2)).await.expect("second put");
        assert_eq!(merge_log_run(&store.db, 2), Ok(true));
        let merged = log_files(&store);
        assert_eq!(merged.len(), 1);

        // Releasing a state snapshot can schedule bottom-level compactions.
        drop(snapshot);
        store
            .db
            .wait_for_compact(&Default::default())
            .expect("wait for compactions");
        assert_eq!(
            log_files(&store),
            merged,
            "the merged log file must survive"
        );
    }

    #[tokio::test]
    async fn log_merge_bounds_live_files_and_keeps_every_row() {
        // A hundred commits try twelve wake-ups at this trigger, with four commits after the last.
        const MERGE_FILES: usize = 8;
        const BATCHES: u64 = 100;
        let dir = tempdir().expect("tempdir");
        {
            let store = open_merging(dir.path(), MERGE_FILES);

            // Commit a hundred one-row groups while the merge worker runs.
            for sequence in 1..=BATCHES {
                assert_eq!(
                    store.put_batch(small_batch(sequence)).await.expect("put"),
                    sequence
                );
            }

            // Each commit group ingested one log file. The settled worker leaves fewer than
            // `MERGE_FILES` in the newest run, and fewer than that arrive after its last wake-up.
            wait_for_log_files(&store, 2 * MERGE_FILES).await;
            assert!(
                log_files(&store).iter().all(|(_, level)| *level == 6),
                "merged log files must stay in the bottom level"
            );
            assert_small_batches(&store, BATCHES).await;
        }

        // The reopened store reads every row, whether or not a merge rewrote its file.
        let store = open_merging(dir.path(), MERGE_FILES);
        assert_small_batches(&store, BATCHES).await;

        // Groups committed after the reopen ingest beside the merged files and merge in turn.
        for sequence in BATCHES + 1..=2 * BATCHES {
            store.put_batch(small_batch(sequence)).await.expect("put");
        }
        wait_for_log_files(&store, 2 * MERGE_FILES).await;
        assert_small_batches(&store, 2 * BATCHES).await;
    }

    #[tokio::test]
    async fn reopen_merges_log_files_left_by_an_earlier_process() {
        const BATCHES: u64 = 40;
        let dir = tempdir().expect("tempdir");
        {
            // The default trigger is far above forty files, so none of them is merged.
            let store = RocksStore::open(dir.path(), None).expect("open db");
            for sequence in 1..=BATCHES {
                store.put_batch(small_batch(sequence)).await.expect("put");
            }
            assert_eq!(log_files(&store).len(), BATCHES as usize);
        }

        // A store reopened with a low trigger merges the leftover files without a new commit.
        let store = open_merging(dir.path(), 8);
        wait_for_log_files(&store, 1).await;
        assert_small_batches(&store, BATCHES).await;
    }

    #[tokio::test]
    async fn reopen_replays_newest_log_row_above_merged_files() {
        const MERGE_FILES: usize = 4;
        const BATCHES: u64 = 16;
        let dir = tempdir().expect("tempdir");
        {
            let store = open_merging(dir.path(), MERGE_FILES);

            // The last of the sixteen commits wakes the worker, so it settles with fewer files
            // than the trigger, and at least one of them holds several sequences.
            for sequence in 1..=BATCHES {
                store.put_batch(small_batch(sequence)).await.expect("put");
            }
            wait_for_log_files(&store, MERGE_FILES - 1).await;

            // Ingest a group's log row without its state rows, as a crash between the two would
            // leave it.
            let group = prepared_write(&store, BATCHES, small_batch(BATCHES + 1));
            ingest_staged_file(&store.db, LOG_CF, &group.log);
            assert_eq!(store.current_sequence(), BATCHES);
        }

        // The reopen replays that group's log row above the merged files.
        let store = open_merging(dir.path(), MERGE_FILES);
        assert_small_batches(&store, BATCHES + 1).await;
    }

    #[tokio::test]
    async fn newest_write_wins_across_overlapping_state_files() {
        let dir = tempdir().expect("tempdir");
        let key = large_batch(7).remove(3).0;
        let small = |value: &'static [u8]| vec![(key.clone(), Bytes::from_static(value))];
        {
            let store = RocksStore::open(dir.path(), None).expect("open db");

            // The first group's state file holds only that key.
            store.put_batch(small(b"first")).await.expect("put");
            assert_eq!(
                store.get_raw(&key).expect("get").as_deref(),
                Some(&b"first"[..])
            );

            // A file that rewrites that key among many others must land above the first.
            store.put_batch(large_batch(7)).await.expect("put");
            assert_eq!(
                store.get_raw(&key).expect("get").as_deref(),
                Some(&[7u8; 4096][..])
            );

            // A file of that one key, inside the large file's key range, must land above it in
            // turn.
            store.put_batch(small(b"last")).await.expect("put");
            assert_eq!(
                store.get_raw(&key).expect("get").as_deref(),
                Some(&b"last"[..])
            );

            // A group with another key becomes the newest log row, so the reopen replays no
            // write of this key.
            store.put_batch(small_batch(4)).await.expect("put");
        }

        // The newest write survives a reopen.
        let store = RocksStore::open(dir.path(), None).expect("reopen db");
        assert_eq!(store.current_sequence(), 4);
        assert_eq!(
            store.get_raw(&key).expect("get").as_deref(),
            Some(&b"last"[..])
        );
    }

    #[test]
    fn overlapping_state_files_keep_the_newest_write_and_old_snapshots() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let key = large_batch(7).remove(3).0;
        let read = |snapshot: &OwnedRocksSnapshot| {
            snapshot
                .snapshot
                .get(&key)
                .expect("get")
                .map(|value| value[..5].to_vec())
        };

        // The stage workers can stage both groups before either commits. The overwrite commits
        // after the file that covers its key.
        let file = prepared_write(&store, 0, large_batch(7));
        let overwrite =
            prepared_write(&store, 1, vec![(key.clone(), Bytes::from_static(b"newer"))]);
        assert_eq!(commit_and_apply(&store, file), 1);
        let after_file = OwnedRocksSnapshot::capture(store.db.clone(), &store.frontiers);
        assert_eq!(commit_and_apply(&store, overwrite), 2);
        assert_eq!(
            store.get_raw(&key).expect("get").as_deref(),
            Some(&b"newer"[..])
        );

        // Another file that covers the key lands above the overwrite.
        let after_overwrite = OwnedRocksSnapshot::capture(store.db.clone(), &store.frontiers);
        let again = prepared_write(&store, 2, large_batch(7));
        assert_eq!(commit_and_apply(&store, again), 3);
        assert_eq!(
            store.get_raw(&key).expect("get").as_deref(),
            Some(&[7u8; 4096][..])
        );

        // Each snapshot reads the state of the sequence it was taken at, despite the later
        // writes.
        assert_eq!(after_file.sequence_number, 1);
        assert_eq!(read(&after_file), Some(vec![7u8; 5]));
        assert_eq!(after_overwrite.sequence_number, 2);
        assert_eq!(read(&after_overwrite), Some(b"newer".to_vec()));
    }

    #[tokio::test]
    async fn retention_cuts_through_a_merged_log_file() {
        const MERGE_FILES: usize = 4;
        let dir = tempdir().expect("tempdir");

        // Exactly `oldest..=newest` is retained, sentinels included, and the batch below it is
        // evicted.
        let assert_window = |store: RocksStore, oldest: u64, newest: u64| async move {
            assert_eq!(store.current_sequence(), newest);
            assert_eq!(
                store.oldest_retained_batch().await.expect("oldest"),
                Some(oldest)
            );
            assert!(store.get_batch(oldest - 1).await.expect("get").is_none());
            for sequence in oldest..=newest {
                let batch = store
                    .get_batch(sequence)
                    .await
                    .expect("get batch")
                    .unwrap_or_else(|| panic!("batch {sequence} must be retained"));
                assert_eq!(batch_entries(batch), small_batch(sequence));
                assert_eq!(log_file_keys_present(&store, sequence), [true; 3]);
            }
        };
        {
            let store = open_merging(dir.path(), MERGE_FILES);

            // The last of the twelve commits wakes the worker, so it settles with fewer files
            // than the trigger, and one merged file holds sequences 1 through at least 10.
            for sequence in 1..=12 {
                store.put_batch(small_batch(sequence)).await.expect("put");
            }
            wait_for_log_files(&store, MERGE_FILES - 1).await;

            // The cutoff, sequence 8, falls inside that merged file.
            store
                .set_retention(Some(RetentionPolicy::KeepLatest { count: 5 }))
                .expect("set retention");
            assert_window(store.clone(), 8, 12).await;

            // Ingestion, merging and eviction carry on together.
            for sequence in 13..=20 {
                store.put_batch(small_batch(sequence)).await.expect("put");
            }
            wait_for_log_files(&store, MERGE_FILES).await;
            assert_window(store.clone(), 16, 20).await;
        }

        // The window survives a reopen, and log retention leaves every state row in place.
        let store = open_merging(dir.path(), MERGE_FILES);
        assert_window(store.clone(), 16, 20).await;
        for sequence in 1..=20 {
            let (key, value) = small_batch(sequence).remove(0);
            assert_eq!(
                store.get_raw(&key).expect("get").as_deref(),
                Some(&value[..])
            );
        }
    }

    #[tokio::test]
    async fn log_merge_joins_a_file_that_a_range_tombstone_cut_with_its_neighbor() {
        let dir = tempdir().expect("tempdir");

        // The default trigger is far above nine files, so the merge worker stays idle and the
        // test runs each merge itself.
        let store = RocksStore::open(dir.path(), None).expect("open db");
        for sequence in 1..=8 {
            store.put_batch(small_batch(sequence)).await.expect("put");
        }
        assert_eq!(merge_log_run(&store.db, 8), Ok(true));
        store.put_batch(small_batch(9)).await.expect("put");
        assert_eq!(log_files(&store).len(), 2);

        // A range tombstone over the rows below sequence 5 ends inside the merged file, and it
        // is still in the memtable when the next merge compacts the run of two.
        seed_range_tombstone(&store, 5);

        // One call joins the two files. A run of two that stayed two files would be planned
        // again at every wake-up, ahead of every newer run.
        assert_eq!(merge_log_run(&store.db, 2), Ok(true));
        assert_eq!(log_files(&store).len(), 1);

        // The merged file holds exactly the rows that the tombstone left.
        assert_eq!(log_file_keys_present(&store, 4), [false; 3]);
        for sequence in 5..=9 {
            let batch = store
                .get_batch(sequence)
                .await
                .expect("get batch")
                .unwrap_or_else(|| panic!("batch {sequence} must be retained"));
            assert_eq!(batch_entries(batch), small_batch(sequence));
            assert_eq!(log_file_keys_present(&store, sequence), [true; 3]);
        }

        // The reopened store finds the first of them at its cutoff.
        drop(store);
        let store = RocksStore::open(dir.path(), None).expect("reopen db");
        assert_eq!(
            store.oldest_retained_batch().await.expect("oldest"),
            Some(5)
        );
    }

    #[tokio::test]
    async fn reopen_replays_newest_log_batch_missing_from_state() {
        let dir = tempdir().expect("tempdir");
        {
            let store = RocksStore::open(dir.path(), None).expect("open db");
            store
                .put_batch(vec![(Bytes::from_static(b"k1"), Bytes::from_static(b"v1"))])
                .await
                .expect("put");

            // Seed only sequence 2's durable log row, as a crash between its log ingestion and
            // its state ingestion would leave it. The reopened store must re-derive the frontier
            // from the rows on disk alone and replay the row into the state.
            let payload = StreamGetResponse {
                sequence_number: 2,
                entries: vec![
                    Entry {
                        key: b"k2".to_vec(),
                        value: Bytes::from_static(b"v2-stale"),
                        ..Default::default()
                    },
                    Entry {
                        key: b"k2".to_vec(),
                        value: Bytes::from_static(b"v2"),
                        ..Default::default()
                    },
                    Entry {
                        key: b"k3".to_vec(),
                        value: Bytes::from_static(b"v3"),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }
            .encode_to_vec();
            seed_log_row(&store, 2, &payload);
        }

        let store = RocksStore::open(dir.path(), None).expect("reopen db");
        assert_eq!(store.current_sequence(), 2);

        // Replay applied the missing rows in arrival order: last writer wins for k2.
        for (key, value) in [
            (b"k1" as &[u8], b"v1" as &[u8]),
            (b"k2", b"v2"),
            (b"k3", b"v3"),
        ] {
            assert_eq!(
                store.get_raw(key).expect("get").as_deref(),
                Some(value),
                "key {key:?}"
            );
        }

        // A second reopen finds the row at the state floor and leaves the state as it is.
        drop(store);
        let store = RocksStore::open(dir.path(), None).expect("reopen db again");
        assert_eq!(store.current_sequence(), 2);
        assert_eq!(
            store.get_raw(b"k2").expect("get").as_deref(),
            Some(b"v2" as &[u8])
        );
    }

    #[tokio::test]
    async fn empty_batches_are_rejected() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let error = store.put_batch(Vec::new()).await.expect_err("must reject");
        assert_eq!(
            error,
            IngestError::Internal {
                message: "cannot ingest an empty batch".to_string(),
            }
        );
        assert_eq!(store.current_sequence(), 0);
    }

    /// Concurrent puts staged by parallel workers must still commit in
    /// contiguous sequence order and survive reopen.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_puts_commit_in_sequence_order() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");

        let puts: Vec<_> = (0..64u32)
            .map(|i| {
                let store = store.clone();
                tokio::spawn(async move {
                    let key = Bytes::from(format!("key-{i:03}"));
                    let value = Bytes::from(vec![i as u8; 4096]);
                    store.put_batch(vec![(key, value)]).await.expect("put")
                })
            })
            .collect();
        let mut sequences = Vec::with_capacity(puts.len());
        for put in puts {
            sequences.push(put.await.expect("put task"));
        }
        // Concurrent puts coalesce into shared-sequence waves; the waves must
        // still commit contiguously from 1 with none skipped or reordered.
        let top = store.current_sequence();
        sequences.sort_unstable();
        sequences.dedup();
        assert_eq!(sequences, (1..=top).collect::<Vec<u64>>());

        drop(store);
        let store = RocksStore::open(dir.path(), None).expect("reopen db");
        assert_eq!(store.current_sequence(), top);
    }

    /// The tuned column-family options must reach RocksDB: assert against the
    /// OPTIONS file the database persists on open.
    #[tokio::test]
    async fn column_family_options_apply() {
        let dir = tempdir().expect("tempdir");
        let _store = RocksStore::open(dir.path(), None).expect("open db");
        let options = options_file(dir.path());
        let family = |name: &str| format!("[CFOptions \"{name}\"]");
        assert_option_lines(
            &options,
            &family("default"),
            &[
                "compaction_style=kCompactionStyleUniversal".to_string(),
                "compression=kNoCompression".to_string(),
                "bottommost_compression=kNoCompression".to_string(),
                format!("target_file_size_base={STATE_TARGET_FILE_BYTES}"),
                "level0_file_num_compaction_trigger=16".to_string(),
                format!("level0_slowdown_writes_trigger={}", i32::MAX),
                format!("level0_stop_writes_trigger={}", i32::MAX),
                "comparator=rocksdb.ReverseBytewiseComparator".to_string(),
            ],
        );
        assert_option_lines(
            &options,
            &family("meta"),
            &["comparator=leveldb.BytewiseComparator".to_string()],
        );
        assert_option_lines(
            &options,
            &family("log"),
            &[
                "comparator=leveldb.BytewiseComparator".to_string(),
                "compression=kNoCompression".to_string(),
                "bottommost_compression=kNoCompression".to_string(),
                format!("target_file_size_base={LOG_MERGE_TARGET_BYTES}"),
            ],
        );
    }

    /// The newest OPTIONS file that the database at `path` has persisted.
    fn options_file(path: &Path) -> String {
        let file = std::fs::read_dir(path)
            .expect("read db dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("OPTIONS-"))
            })
            .max()
            .expect("OPTIONS file exists");
        std::fs::read_to_string(file).expect("read OPTIONS file")
    }

    /// Asserts that the section of `options` under `header` has every line of `expected`. Each
    /// option is compared as a whole line, so neither a longer name nor a longer value passes for
    /// it.
    fn assert_option_lines(options: &str, header: &str, expected: &[String]) {
        let lines: Vec<&str> = options
            .split(header)
            .nth(1)
            .expect("the OPTIONS file must have the section")
            .lines()
            .map(str::trim)
            .take_while(|line| !line.starts_with('['))
            .collect();
        for line in expected {
            assert!(
                lines.contains(&line.as_str()),
                "the section {header} must have the option line {line}"
            );
        }
    }

    /// The database opens with the options that recovery and the WAL depend on, whatever the
    /// options it is built on say.
    #[test]
    fn database_options_pin_recovery_over_their_base() {
        let dir = tempdir().expect("tempdir");

        // The base holds the opposite of each pinned value.
        let mut config = RocksConfig::default();
        config.base = config
            .base
            .get_options_from_string("best_efforts_recovery=true;avoid_flush_during_recovery=true")
            .expect("RocksDB must know its recovery options");
        config
            .base
            .set_wal_recovery_mode(DBRecoveryMode::AbsoluteConsistency);
        config.base.set_paranoid_checks(false);
        let _store = RocksStore::open(dir.path(), Some(config)).expect("open db");
        assert_option_lines(
            &options_file(dir.path()),
            "[DBOptions]",
            &[
                "best_efforts_recovery=false".to_string(),
                "avoid_flush_during_recovery=false".to_string(),
                "wal_recovery_mode=kPointInTimeRecovery".to_string(),
                "paranoid_checks=true".to_string(),
            ],
        );
    }

    /// Where a deployment sets nothing, the database opens with the default settings.
    #[test]
    fn database_options_apply_the_default_settings() {
        let dir = tempdir().expect("tempdir");
        let _store = RocksStore::open(dir.path(), None).expect("open db");
        assert_option_lines(
            &options_file(dir.path()),
            "[DBOptions]",
            &[
                "max_open_files=-1".to_string(),
                "max_background_jobs=8".to_string(),
                "max_subcompactions=1".to_string(),
                "bytes_per_sync=0".to_string(),
                "compaction_readahead_size=2097152".to_string(),
            ],
        );
    }

    /// Each setting of a deployment reaches the RocksDB option it names.
    #[test]
    fn database_options_apply_the_settings_of_a_deployment() {
        let dir = tempdir().expect("tempdir");
        let count = |count: u32| NonZeroU32::new(count).expect("nonzero");
        let config = RocksConfig {
            engine: RocksEngineConfig {
                max_open_files: Some(count(4_096)),
                max_background_jobs: count(3),
                max_subcompactions: count(2),
                bytes_per_sync: 1 << 20,
                compaction_readahead_size: 4 << 20,
            },
            ..Default::default()
        };
        let _store = RocksStore::open(dir.path(), Some(config)).expect("open db");
        assert_option_lines(
            &options_file(dir.path()),
            "[DBOptions]",
            &[
                "max_open_files=4096".to_string(),
                "max_background_jobs=3".to_string(),
                "max_subcompactions=2".to_string(),
                "bytes_per_sync=1048576".to_string(),
                "compaction_readahead_size=4194304".to_string(),
            ],
        );
    }

    /// RocksDB counts open files and jobs in an `int`. A setting at the top of that range is
    /// taken as it is, and one above it is refused.
    #[test]
    fn database_options_refuse_a_count_above_the_range_of_rocksdb() {
        let count = |count: u32| NonZeroU32::new(count).expect("nonzero");
        let (top, above) = (count(i32::MAX as u32), count(i32::MAX as u32 + 1));
        let files = |max_open_files| RocksEngineConfig {
            max_open_files: Some(max_open_files),
            ..Default::default()
        };
        let jobs = |max_background_jobs| RocksEngineConfig {
            max_background_jobs,
            ..Default::default()
        };
        for (name, engine) in [("max_open_files", files), ("max_background_jobs", jobs)]
            as [(&str, fn(NonZeroU32) -> RocksEngineConfig); 2]
        {
            assert!(
                db_options(Options::default(), &engine(top)).is_ok(),
                "{name} must take the largest count RocksDB can hold"
            );
            let Err(error) = db_options(Options::default(), &engine(above)) else {
                panic!("{name} must refuse a count RocksDB cannot hold");
            };
            assert!(error.starts_with(name), "{error}");
        }

        // The open reports the refusal and creates no database.
        let dir = tempdir().expect("tempdir");
        let config = RocksConfig {
            engine: files(above),
            ..Default::default()
        };
        let Err(error) = RocksStore::open(dir.path(), Some(config)) else {
            panic!("the open must refuse a count RocksDB cannot hold");
        };
        assert!(error.starts_with("max_open_files"), "{error}");
        assert!(
            std::fs::read_dir(dir.path())
                .expect("read db dir")
                .next()
                .is_none(),
            "a refused open must create no file"
        );
    }

    /// A backlog of state files in level zero neither stops nor delays the writes of the
    /// database. A setter's synced write and a commit both finish while the backlog stands.
    ///
    /// ```text
    ///   state family    [ run ] [ run ] [ run ] ... 2,048 sorted runs, compactions held
    ///   setter          --[ synced meta write ]--> reply
    ///   commit          --[ ingest log ][ ingest state ]--> publish
    /// ```
    #[test]
    fn state_backlog_stops_no_write() {
        // Far more sorted runs than the 16 that start a compaction.
        const RUNS: u64 = 2_048;
        let dir = tempdir().expect("tempdir");

        // Two background jobs leave one compaction slot. So the test holds one thread of the
        // pools that every store in the process shares, and no more.
        let mut config = RocksConfig::default();
        config.engine.max_background_jobs = NonZeroU32::new(2).expect("nonzero");
        let store = RocksStore::open(dir.path(), Some(config)).expect("open db");
        let property = |name: &str| {
            store
                .db
                .property_int_value(name)
                .expect("RocksDB must know the property")
                .expect("the property must have a value")
        };

        // Every state compaction waits here to build its filter, so no file leaves level zero.
        let compactions = store.prune.compiled.lock();

        // Every file holds the same key, so RocksDB places each above the ones before it. Each of
        // the six levels below zero takes one file at most. The others stay in level zero, each
        // as a sorted run of its own. One ingestion takes them all.
        let options = state_cf_options();
        let rows = [(Bytes::from_static(b"key"), Bytes::from_static(b"value"))];
        let paths: Vec<PathBuf> = (0..RUNS + 6)
            .map(|run| {
                let path = dir
                    .path()
                    .join(LOG_INGEST_DIR)
                    .join(format!("run-{run}.sst"));
                stage_state_file(&options, &path, &rows).expect("the state file must be staged");
                path
            })
            .collect();
        store
            .db
            .ingest_external_file(paths)
            .expect("RocksDB must ingest the state files");
        assert!(
            property("rocksdb.num-files-at-level0") >= RUNS,
            "the held compactions must leave the backlog in level zero"
        );

        // The backlog throttles no write.
        assert_eq!(
            property("rocksdb.is-write-stopped"),
            0,
            "a state backlog must not stop the writes of the database"
        );
        assert_eq!(
            property("rocksdb.actual-delayed-write-rate"),
            0,
            "a state backlog must not delay the writes of the database"
        );

        // A setter writes its rows and a group commits while the backlog stands.
        assert_eq!(
            store.set_retention(Some(RetentionPolicy::KeepLatest { count: 1 })),
            Ok(None)
        );
        let group = prepared_write(&store, 0, small_batch(1));
        assert_eq!(commit_and_apply(&store, group), 1);
        assert!(property("rocksdb.num-files-at-level0") >= RUNS);
        drop(compactions);
    }

    /// The state family holds its keys largest first, in a staged file as in the memtable. A
    /// client scan still returns them in the order it asks for.
    #[tokio::test]
    async fn state_family_stores_keys_in_descending_order() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let row = |key: &'static [u8]| (Bytes::from_static(key), Bytes::from_static(b"row"));

        // One group arrives out of order and is ingested as a file. Another key is written to
        // the memtable, as the replay at open writes.
        store
            .put_batch(vec![row(b"b"), row(b"e"), row(b"a"), row(b"d")])
            .await
            .expect("put");
        store.db.put(b"c", b"row").expect("put");
        let stored: Vec<Box<[u8]>> = store
            .db
            .iterator(IteratorMode::Start)
            .map(|item| item.expect("state row").0)
            .collect();
        assert_eq!(
            stored,
            [b"e", b"d", b"c", b"b", b"a"].map(|key| key[..].into())
        );

        // Both client orders read the same rows.
        let scan = |forward| {
            let store = store.clone();
            async move {
                let mut cursor = store
                    .range_scan(
                        Bytes::from_static(b"b"),
                        Bytes::from_static(b"d"),
                        10,
                        forward,
                    )
                    .await
                    .expect("scan")
                    .scan;
                let rows = cursor.next_batch(10).await.expect("page").rows;
                rows.into_iter().map(|(key, _)| key).collect::<Vec<_>>()
            }
        };
        assert_eq!(scan(true).await, ["b", "c", "d"]);
        assert_eq!(scan(false).await, ["d", "c", "b"]);
    }

    /// A group that writes one key several times leaves the last of those writes, wherever the
    /// key's other writes stand in the group.
    #[tokio::test]
    async fn staged_state_file_keeps_the_last_write_of_a_key() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let row = |key: &'static [u8], value: &'static [u8]| {
            (Bytes::from_static(key), Bytes::from_static(value))
        };
        store
            .put_batch(vec![
                row(b"b", b"first"),
                row(b"c", b"only"),
                row(b"b", b"second"),
                row(b"a", b"only"),
                row(b"b", b"last"),
            ])
            .await
            .expect("put");
        assert_eq!(
            store.get_raw(b"b").expect("get").as_deref(),
            Some(&b"last"[..])
        );
    }

    /// A directory whose state family holds keys in ascending order is refused, with an error
    /// that says the state has to be rebuilt. Its rows stay readable under their own order.
    #[test]
    fn open_refuses_a_state_family_in_ascending_key_order() {
        let dir = tempdir().expect("tempdir");
        let families = || {
            [STATE_CF, META_CF, LOG_CF]
                .map(|family| ColumnFamilyDescriptor::new(family, Options::default()))
        };
        let mut options = Options::default();
        options.create_if_missing(true);
        options.create_missing_column_families(true);
        {
            let db = DB::open_cf_descriptors(&options, dir.path(), families()).expect("open db");
            db.put(b"key", b"value").expect("put");
        }
        let Err(error) = RocksStore::open(dir.path(), None) else {
            panic!("a state family in ascending order must fail open");
        };
        assert_eq!(
            error,
            format!(
                "the store at {} keeps its state in another key order and must be rebuilt: \
                 Invalid argument: rocksdb.ReverseBytewiseComparator: does not match existing \
                 comparator leveldb.BytewiseComparator",
                dir.path().display()
            )
        );

        // The directory's own order still reads the row.
        let db = DB::open_cf_descriptors(&options, dir.path(), families()).expect("reopen db");
        assert_eq!(db.get(b"key").expect("get").as_deref(), Some(&b"value"[..]));
    }

    /// RocksDB refuses to open a store's directory with the state family in ascending order, so
    /// no reader takes its keys for ascending ones. The store itself reopens it.
    #[tokio::test]
    async fn a_store_directory_opens_only_in_descending_key_order() {
        let dir = tempdir().expect("tempdir");
        {
            let store = RocksStore::open(dir.path(), None).expect("open db");
            store
                .put_batch(vec![(
                    Bytes::from_static(b"key"),
                    Bytes::from_static(b"value"),
                )])
                .await
                .expect("put");
        }

        // RocksDB names the order that the open asked for first.
        let families = [STATE_CF, META_CF, LOG_CF]
            .map(|family| ColumnFamilyDescriptor::new(family, Options::default()));
        let Err(error) = DB::open_cf_descriptors(&Options::default(), dir.path(), families) else {
            panic!("RocksDB must refuse the directory under its default order");
        };
        assert_eq!(
            error.to_string(),
            "Invalid argument: leveldb.BytewiseComparator: does not match existing comparator \
             rocksdb.ReverseBytewiseComparator"
        );
        let store = RocksStore::open(dir.path(), None).expect("reopen db");
        assert_eq!(
            store.get_raw(b"key").expect("get").as_deref(),
            Some(&b"value"[..])
        );
    }

    /// An open that fails for another reason returns RocksDB's own error, even one that quotes
    /// the words of a comparator refusal. Only a refused state order asks for a rebuild.
    #[test]
    fn open_passes_on_an_error_that_is_not_about_the_state_order() {
        const EXTRA_CF: &str = "does not match existing comparator";
        let dir = tempdir().expect("tempdir");
        drop(RocksStore::open(dir.path(), None).expect("open db"));
        let families = || {
            [
                ColumnFamilyDescriptor::new(STATE_CF, state_cf_options()),
                ColumnFamilyDescriptor::new(META_CF, Options::default()),
                ColumnFamilyDescriptor::new(LOG_CF, log_cf_options()),
            ]
        };

        // The directory gains a column family that the store does not open.
        {
            let mut db = DB::open_cf_descriptors(&Options::default(), dir.path(), families())
                .expect("open db");
            db.create_cf(EXTRA_CF, &Options::default())
                .expect("create family");
        }
        let Err(native) = DB::open_cf_descriptors(&Options::default(), dir.path(), families())
        else {
            panic!("RocksDB must refuse an open that leaves a family out");
        };
        assert!(native.as_ref().contains(EXTRA_CF), "{native}");
        let Err(error) = RocksStore::open(dir.path(), None) else {
            panic!("an open that leaves a family out must fail");
        };
        assert_eq!(error, native.to_string());
    }

    /// Ingested state SSTs serve reads before compaction rewrites them, so they must be
    /// staged with the key filter rather than gain one only once compacted.
    #[test]
    fn staged_state_file_carries_key_filter() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let group = prepared_write(
            &store,
            0,
            vec![(Bytes::from_static(b"a"), Bytes::from_static(b"value"))],
        );
        assert_eq!(commit_and_apply(&store, group), 1);

        // The state CF holds only the one ingested file, since nothing has flushed or compacted.
        let properties = store
            .db
            .property_value_cf(
                store.db.cf_handle(STATE_CF).expect("state CF"),
                "rocksdb.aggregated-table-properties",
            )
            .expect("read table properties")
            .expect("table properties exist");
        let filter_bytes: u64 = properties
            .split("; ")
            .find_map(|property| property.strip_prefix("filter block size="))
            .expect("filter block size property")
            .parse()
            .expect("filter block size is a number");
        assert!(filter_bytes > 0, "{properties}");
    }

    #[tokio::test]
    async fn rocks_store_accepts_custom_config() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(
            dir.path(),
            Some(RocksConfig {
                write_pipeline: RocksWritePipelineConfig {
                    max_commit_batch_bytes: NonZeroUsize::new(1).expect("nonzero"),
                    stage_workers: NonZeroUsize::new(2).expect("nonzero"),
                    max_queued_waves: NonZeroUsize::new(1).expect("nonzero"),
                    ..Default::default()
                },
                ..Default::default()
            }),
        )
        .expect("open db");

        let sequence = store
            .put_batch(vec![(Bytes::from_static(b"a"), Bytes::from_static(b"1"))])
            .await
            .expect("put");
        assert_eq!(sequence, 1);
        assert_eq!(store.current_sequence(), 1);
    }

    #[tokio::test]
    async fn coalesced_group_shares_one_sequence() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let prepared = prepared_write(
            &store,
            0,
            vec![
                (Bytes::from_static(b"a"), Bytes::from_static(b"1")),
                (Bytes::from_static(b"b"), Bytes::from_static(b"2")),
            ],
        );
        assert_eq!(prepared.sequence, 1);
        assert_eq!(commit_and_apply(&store, prepared), 1);

        let second = prepared_write(
            &store,
            1,
            vec![(Bytes::from_static(b"c"), Bytes::from_static(b"3"))],
        );
        assert_eq!(second.sequence, 2);
        assert_eq!(commit_and_apply(&store, second), 2);

        // Each group serves one batch carrying all its rows.
        let batch = store
            .get_batch(1)
            .await
            .expect("get batch")
            .expect("batch retained");
        assert_eq!(
            batch_entries(batch),
            vec![
                (Bytes::from_static(b"a"), Bytes::from_static(b"1")),
                (Bytes::from_static(b"b"), Bytes::from_static(b"2")),
            ]
        );
        let batch = store
            .get_batch(2)
            .await
            .expect("get batch")
            .expect("batch retained");
        assert_eq!(
            batch_entries(batch),
            vec![(Bytes::from_static(b"c"), Bytes::from_static(b"3"))]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_puts_keep_all_rows_in_sequence_logs() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let mut puts = Vec::new();

        for i in 0u8..32 {
            let store = store.clone();
            puts.push(tokio::spawn(async move {
                store
                    .put_batch(vec![(Bytes::from(vec![i]), Bytes::from(vec![i + 1]))])
                    .await
                    .expect("put")
            }));
        }

        let mut sequences = Vec::new();
        for put in puts {
            sequences.push(put.await.expect("put task"));
        }
        let current = store.current_sequence();
        assert!((1..=32).contains(&current));
        assert!(sequences
            .iter()
            .all(|sequence| (1..=current).contains(sequence)));

        let mut logged_keys = BTreeSet::new();
        for sequence in 1..=current {
            let batch = store
                .get_batch(sequence)
                .await
                .expect("get batch")
                .expect("batch retained");
            let batch = batch_entries(batch);
            assert!(!batch.is_empty());
            for (key, value) in batch {
                assert_eq!(value.as_ref(), &[key[0] + 1]);
                logged_keys.insert(key[0]);
            }
        }
        assert_eq!(logged_keys, (0u8..32).collect::<BTreeSet<_>>());
    }

    /// An eviction step never drops the log file of a group above the published frontier,
    /// since `open` replays that row.
    #[tokio::test]
    async fn eviction_step_spares_a_log_file_above_the_published_frontier() {
        let dir = tempdir().expect("tempdir");
        {
            let store = RocksStore::open(dir.path(), None).expect("open db");
            for sequence in 1..=2 {
                store.put_batch(small_batch(sequence)).await.expect("put");
            }

            // Group 3 has its log row and not its state, as a crash between the two ingestions
            // would leave it.
            let group = prepared_write(&store, 2, small_batch(3));
            ingest_staged_file(&store.db, LOG_CF, &group.log);
            assert_eq!(store.current_sequence(), 2);

            // The rule's floor is far above the frontier, and the step's cutoff stops at one above
            // it. The step drops the files of sequences 1 and 2 and leaves the unpublished row.
            store
                .set_retention(Some(RetentionPolicy::GreaterThan { threshold: 100 }))
                .expect("set retention");
            assert_eq!(evict(&store, 1).await, 3);
            assert_eq!(log_file_keys_present(&store, 2), [false; 3]);
            assert_eq!(
                log_file_keys_present(&store, 3),
                [true; 3],
                "the unpublished log row must survive the step"
            );
        }

        // The reopen replays the row into the state and publishes its group.
        let store = RocksStore::open(dir.path(), None).expect("reopen db");
        assert_eq!(store.current_sequence(), 3);
        let (key, value) = small_batch(3).remove(0);
        assert_eq!(
            store.get_raw(&key).expect("get").as_deref(),
            Some(&value[..])
        );
    }

    #[tokio::test]
    async fn oldest_retained_batch_hides_rows_above_published_frontier() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        seed_log_row(&store, 1, &encoded_log_entry(1, b"k", b"v"));

        // The row's group never published (e.g. its state ingestion is still in flight), so it
        // must stay invisible to both the point read and the oldest-retained probe.
        assert!(store.get_batch(1).await.expect("get").is_none());
        assert_eq!(store.oldest_retained_batch().await.expect("oldest"), None);
    }

    #[tokio::test]
    async fn get_batch_reads_values_from_sequence_log() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let key = Bytes::from_static(b"key");
        let value = Bytes::from_static(b"value");
        let sequence = store
            .put_batch(vec![(key.clone(), value.clone())])
            .await
            .expect("put");

        // A policy removes the state row, and the log row outlives it.
        install(&store, vec![drop_key(b"key")]);
        store.compact_state();
        assert_eq!(store.get_raw(&key).expect("get"), None);

        let batch = store
            .get_batch(sequence)
            .await
            .expect("get batch")
            .expect("batch retained");
        assert_eq!(batch_entries(batch), vec![(key, value)]);
    }

    // The subscribe lookahead can only overlap log reads if `get_batch` yields.
    // An inline read completes within a single poll, so the in-flight gauge
    // would never exceed one and this test would fail.
    #[tokio::test]
    async fn get_batch_reads_overlap_under_buffered_lookahead() {
        use futures::StreamExt;

        let dir = tempdir().expect("tempdir");
        let store = Arc::new(RocksStore::open(dir.path(), None).expect("open db"));
        let batches = 8u64;
        for i in 0..batches {
            store
                .put_batch(vec![(
                    Bytes::from(format!("key-{i}")),
                    Bytes::from_static(b"value"),
                )])
                .await
                .expect("put");
        }

        let in_flight = Arc::new(AtomicU64::new(0));
        let max_in_flight = Arc::new(AtomicU64::new(0));
        let mut reads = futures::stream::iter(1..=batches)
            .map(|sequence| {
                let store = store.clone();
                let in_flight = in_flight.clone();
                let max_in_flight = max_in_flight.clone();
                async move {
                    let level = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    max_in_flight.fetch_max(level, Ordering::SeqCst);
                    let result = store.get_batch(sequence).await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    result
                }
            })
            .buffered(batches as usize);
        while let Some(batch) = reads.next().await {
            batch.expect("get batch").expect("batch retained");
        }

        assert!(
            max_in_flight.load(Ordering::SeqCst) >= 2,
            "buffered get_batch reads never overlapped",
        );
    }

    #[tokio::test]
    async fn writer_accepts_concurrent_arrivals() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");

        let (seq_a, seq_b) = tokio::join!(
            store.put_batch(vec![(Bytes::from_static(b"a"), Bytes::from_static(b"1"))]),
            store.put_batch(vec![(Bytes::from_static(b"b"), Bytes::from_static(b"2"))])
        );
        let seq_a = seq_a.expect("first write");
        let seq_b = seq_b.expect("second write");

        let current = store.current_sequence();
        assert!((1..=2).contains(&current));
        assert!((1..=current).contains(&seq_a));
        assert!((1..=current).contains(&seq_b));
        assert_eq!(
            store.db.get(b"a").expect("get a").as_deref(),
            Some(&b"1"[..])
        );
        assert_eq!(
            store.db.get(b"b").expect("get b").as_deref(),
            Some(&b"2"[..])
        );
    }

    /// Entries in the active memtable of the column family `cf`.
    fn memtable_entries(store: &RocksStore, cf: &ColumnFamily) -> u64 {
        store
            .db
            .property_int_value_cf(cf, "rocksdb.num-entries-active-mem-table")
            .expect("memtable property")
            .expect("memtable entry count")
    }

    /// Opens a store whose merge worker has finished its first eviction step. That step runs
    /// when the worker's thread starts, which can be at any time after `open` returns.
    ///
    /// The store is at frontier 1 with batch 1 evicted. A log floor row above batch 1 was written
    /// directly, so the first step of the reopened store has a file to drop, and the dropped file
    /// shows that the step is over. The worker runs no other step until `commit` wakes it.
    async fn open_after_the_first_eviction_step(path: &Path, log_merge_files: usize) -> RocksStore {
        {
            let store = open_merging(path, log_merge_files);
            store.put_batch(small_batch(1)).await.expect("put");
            store
                .db
                .put_cf(store.meta_cf(), LOG_FLOOR_META_KEY, 2u64.to_le_bytes())
                .expect("seed log floor row");
        }
        let store = open_merging(path, log_merge_files);
        wait_for_log_files(&store, 0).await;
        store
    }

    /// A Put under a retention rule writes nothing for the rule. The cutoff is computed when a
    /// read needs it, so the log family's memtable gains no range tombstone and the meta family
    /// gains no floor row, however many groups commit.
    #[tokio::test]
    async fn put_under_a_retention_rule_writes_nothing_for_it() {
        const WINDOW: u64 = 100;
        const GROUPS: u64 = 2_000;
        let dir = tempdir().expect("tempdir");

        // The worker has run its first step, and a trigger above the group count never wakes
        // it. So only the setter and the Put path can write from here on.
        let store = open_after_the_first_eviction_step(dir.path(), usize::MAX).await;
        store
            .set_retention(Some(RetentionPolicy::KeepLatest { count: WINDOW }))
            .expect("set retention");
        let meta_entries = memtable_entries(&store, store.meta_cf());

        // The window slides once per group from group 101 on.
        for sequence in 2..=GROUPS {
            store.put_batch(small_batch(sequence)).await.expect("put");
        }

        // Eviction is exact at the last acknowledged Put.
        assert_eq!(
            store.oldest_retained_batch().await.expect("oldest"),
            Some(GROUPS - WINDOW + 1)
        );
        assert!(store
            .get_batch(GROUPS - WINDOW)
            .await
            .expect("get")
            .is_none());

        // No Put wrote a range tombstone or a meta row.
        assert_eq!(
            memtable_entries(&store, store.log_cf()),
            0,
            "the log memtable must hold no range tombstone"
        );
        assert_eq!(
            memtable_entries(&store, store.meta_cf()),
            meta_entries,
            "a Put must write no meta row"
        );
    }

    /// Two setters that race run one after the other. Each replies with the oldest sequence
    /// retained under the rule of its own call, and the rule in memory ends equal to the stored
    /// row.
    #[tokio::test]
    async fn concurrent_setters_each_reply_under_their_own_rule() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let wide = RetentionPolicy::KeepLatest { count: 2 };
        let narrow = RetentionPolicy::KeepLatest { count: 1 };
        let mut frontier = 0;
        for round in 0..200 {
            // With the rule cleared, two more groups leave the cutoff more than one below the
            // frontier. So the wide rule retains two batches if its setter runs first.
            store.set_retention(None).expect("clear retention");
            for _ in 0..2 {
                frontier += 1;
                store.put_batch(small_batch(frontier)).await.expect("put");
            }

            // Both setters start their calls together.
            let barrier = std::sync::Barrier::new(2);
            let (wide_oldest, narrow_oldest) = thread::scope(|scope| {
                let [wide, narrow] = [&wide, &narrow].map(|rule| {
                    let (store, barrier) = (&store, &barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        store.set_retention(Some(rule.clone()))
                    })
                });
                (
                    wide.join().expect("wide setter"),
                    narrow.join().expect("narrow setter"),
                )
            });

            // Whichever setter wrote last also swapped last.
            let stored = read_retention_policy(&store.db).expect("stored rule");
            let cached = store.frontiers.retention.lock().rule.clone();
            assert_eq!(
                cached, stored,
                "round {round}: the rule in memory must equal the stored row"
            );

            // The narrow rule retains the newest batch in either order. The wide rule retains
            // two batches when its setter ran first. When it ran second, the log floor holds the
            // cutoff of the narrow rule.
            let wide_ran_first = stored.as_ref() == Some(&narrow);
            assert_eq!(narrow_oldest, Ok(Some(frontier)), "round {round}");
            assert_eq!(
                wide_oldest,
                Ok(Some(if wide_ran_first {
                    frontier - 1
                } else {
                    frontier
                })),
                "round {round}: a reply must be the oldest sequence under the rule of its own call"
            );
        }
    }

    /// A setter takes the publication lock before it stores or swaps a rule. While another
    /// holder has the lock, the setter has done neither.
    #[test]
    fn retention_setter_stores_nothing_before_it_has_the_publication_lock() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let publication = store.frontiers.persist.lock();
        let setter = store.clone();
        let (result_tx, result_rx) = mpsc::channel();
        let task = thread::spawn(move || {
            result_tx
                .send(setter.set_retention(Some(RetentionPolicy::DropAll)))
                .expect("result");
        });

        // While the lock is held, the setter has neither stored the rule nor swapped it.
        assert!(matches!(
            result_rx.recv_timeout(std::time::Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        assert_eq!(read_retention_policy(&store.db), Ok(None));
        assert_eq!(store.frontiers.retention.lock().rule, None);

        // Once it is released the setter finishes.
        drop(publication);
        assert_eq!(result_rx.recv().expect("setter result"), Ok(None));
        task.join().expect("setter");
        assert_eq!(
            read_retention_policy(&store.db),
            Ok(Some(RetentionPolicy::DropAll))
        );
    }

    /// A setter refuses a rule that the SDK's validation rejects, before it writes anything.
    #[test]
    fn retention_setter_rejects_an_invalid_rule_and_stores_nothing() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let installed = Some(RetentionPolicy::KeepLatest { count: 2 });
        assert_eq!(store.set_retention(installed.clone()), Ok(None));
        let floor = read_floor(&store.db, LOG_FLOOR_META_KEY);

        // A count of zero would evict like `DropAll` under another name.
        let error = store
            .set_retention(Some(RetentionPolicy::KeepLatest { count: 0 }))
            .expect_err("a setter must refuse an invalid rule");
        assert!(error.contains("keep_latest count must be > 0"), "{error}");

        // The rule row, the log floor row and the copy in memory are as the first setter left
        // them.
        assert_eq!(read_retention_policy(&store.db), Ok(installed.clone()));
        assert_eq!(read_floor(&store.db, LOG_FLOOR_META_KEY), floor);
        assert_eq!(store.frontiers.retention.lock().rule, installed);
    }

    /// Under each kind of rule, the batches a read finds are exactly those from the rule's floor
    /// to the frontier, right after the setter returns and right after each Put. A threshold
    /// above the frontier evicts each new batch as it is published.
    #[tokio::test]
    async fn eviction_is_exact_after_the_setter_and_after_each_put() {
        // Each rule with the lowest sequence it retains at a frontier.
        type Floor = fn(u64) -> u64;
        let rules: [(RetentionPolicy, Floor); 4] = [
            (RetentionPolicy::KeepLatest { count: 3 }, |frontier| {
                frontier - 2
            }),
            (RetentionPolicy::GreaterThan { threshold: 6 }, |_| 7),
            (RetentionPolicy::GreaterThanOrEqual { threshold: 6 }, |_| 6),
            (RetentionPolicy::DropAll, |frontier| frontier + 1),
        ];
        for (rule, floor) in rules {
            let dir = tempdir().expect("tempdir");
            let store = RocksStore::open(dir.path(), None).expect("open db");

            // The reported oldest batch and every point read agree with the rule's floor.
            let assert_exact = |frontier: u64, oldest: Option<u64>| {
                let (store, rule) = (store.clone(), rule.clone());
                async move {
                    let floor = floor(frontier);
                    assert_eq!(
                        oldest,
                        (floor <= frontier).then_some(floor),
                        "oldest batch under {rule:?} at frontier {frontier}"
                    );
                    for sequence in 1..=frontier {
                        assert_eq!(
                            store.get_batch(sequence).await.expect("get").is_some(),
                            sequence >= floor,
                            "batch {sequence} under {rule:?} at frontier {frontier}"
                        );
                    }
                }
            };

            // The setter evicts against the frontier it finds.
            for sequence in 1..=4 {
                store.put_batch(small_batch(sequence)).await.expect("put");
            }
            let oldest = store
                .set_retention(Some(rule.clone()))
                .expect("set retention");
            assert_exact(4, oldest).await;

            // Each acknowledged Put has already moved the cutoff, with no call in between.
            for sequence in 5..=9 {
                store.put_batch(small_batch(sequence)).await.expect("put");
                let oldest = store.oldest_retained_batch().await.expect("oldest");
                assert_exact(sequence, oldest).await;
            }
        }
    }

    /// A batch that a rule evicted stays evicted when a rule that would keep it replaces the
    /// rule, when the rule is cleared, and across a reopen.
    #[tokio::test]
    async fn replacing_or_clearing_a_rule_keeps_evicted_batches_evicted() {
        let dir = tempdir().expect("tempdir");

        // Batches 5 to `newest` are retained and batch 4 is evicted.
        let assert_window = |store: RocksStore, newest: u64| async move {
            assert_eq!(
                store.oldest_retained_batch().await.expect("oldest"),
                Some(5)
            );
            assert!(store.get_batch(4).await.expect("get").is_none());
            for sequence in 5..=newest {
                let batch = store
                    .get_batch(sequence)
                    .await
                    .expect("get batch")
                    .unwrap_or_else(|| panic!("batch {sequence} must be retained"));
                assert_eq!(batch_entries(batch), small_batch(sequence));
            }
        };
        {
            let store = RocksStore::open(dir.path(), None).expect("open db");
            for sequence in 1..=6 {
                store.put_batch(small_batch(sequence)).await.expect("put");
            }

            // One merged file holds batches 3 to 6. The cutoff will fall inside it, so no
            // eviction step drops it and batch 4 stays on disk.
            merge_log_rows(&store, 3, 6);

            // The rule evicts batches 1 to 4.
            assert_eq!(
                store.set_retention(Some(RetentionPolicy::KeepLatest { count: 2 })),
                Ok(Some(5))
            );

            // A rule that keeps every batch replaces it, and the log floor row takes the cutoff
            // of the replaced rule.
            assert_eq!(
                store.set_retention(Some(RetentionPolicy::GreaterThanOrEqual { threshold: 1 })),
                Ok(Some(5))
            );
            assert_eq!(read_floor(&store.db, LOG_FLOOR_META_KEY), Ok(5));
            assert_window(store.clone(), 6).await;

            // With the rule cleared, later groups are retained beside batches 5 and 6.
            assert_eq!(store.set_retention(None), Ok(Some(5)));
            for sequence in 7..=8 {
                store.put_batch(small_batch(sequence)).await.expect("put");
            }
            assert_window(store.clone(), 8).await;
        }

        // The reopened store has no rule, and its log floor keeps the batches evicted. The row
        // of batch 4 is still on disk, so only the log floor hides it.
        let store = RocksStore::open(dir.path(), None).expect("reopen db");
        assert_eq!(log_file_keys_present(&store, 4), [true; 3]);
        assert_window(store.clone(), 8).await;
    }

    /// A threshold rule's floor can be above the newest batch. It stays in force when the rule is
    /// cleared or replaced by one that keeps more, so a batch published below it afterwards is
    /// evicted, also across a reopen.
    #[tokio::test]
    async fn a_floor_above_the_frontier_outlives_its_rule() {
        let cases = [
            (RetentionPolicy::GreaterThanOrEqual { threshold: 6 }, None),
            (
                RetentionPolicy::GreaterThan { threshold: 5 },
                Some(RetentionPolicy::KeepLatest { count: 100 }),
            ),
        ];
        for (rule, replacement) in cases {
            let dir = tempdir().expect("tempdir");

            // Batch 6 is the first that the rule keeps.
            let assert_window = |store: RocksStore, newest: u64| async move {
                assert_eq!(
                    store.oldest_retained_batch().await.expect("oldest"),
                    (newest >= 6).then_some(6)
                );
                for sequence in 1..=newest {
                    assert_eq!(
                        store.get_batch(sequence).await.expect("get").is_some(),
                        sequence >= 6,
                        "batch {sequence} at frontier {newest}"
                    );
                }
            };
            {
                let store = RocksStore::open(dir.path(), None).expect("open db");
                for sequence in 1..=3 {
                    store.put_batch(small_batch(sequence)).await.expect("put");
                }

                // The rule is replaced while its floor is still above the frontier, and the log
                // floor row takes that floor.
                assert_eq!(store.set_retention(Some(rule)), Ok(None));
                for _ in 0..2 {
                    assert_eq!(store.set_retention(replacement.clone()), Ok(None));
                    assert_eq!(read_floor(&store.db, LOG_FLOOR_META_KEY), Ok(6));
                }
                store.put_batch(small_batch(4)).await.expect("put");
                assert_window(store.clone(), 4).await;
            }

            // The store reopens with the floor above the frontier, and the frontier then passes
            // the floor.
            let store = RocksStore::open(dir.path(), None).expect("reopen db");
            assert_eq!(read_floor(&store.db, LOG_FLOOR_META_KEY), Ok(6));
            assert_window(store.clone(), 4).await;
            for sequence in 5..=7 {
                store.put_batch(small_batch(sequence)).await.expect("put");
                assert_window(store.clone(), sequence).await;
            }
        }
    }

    /// A store with no log row left reopens at the published frontier, which only the state
    /// floor records, with the dropped batches evicted.
    #[tokio::test]
    async fn reopen_after_every_log_file_was_dropped_keeps_the_frontier() {
        let dir = tempdir().expect("tempdir");
        {
            let store = RocksStore::open(dir.path(), None).expect("open db");
            for sequence in 1..=3 {
                store.put_batch(small_batch(sequence)).await.expect("put");
            }

            // The step drops every log file.
            store
                .set_retention(Some(RetentionPolicy::DropAll))
                .expect("set retention");
            assert_eq!(evict(&store, 0).await, 4);
            assert_eq!(log_files(&store), []);

            // With the rule cleared, the log floor alone says that the batches are evicted.
            assert_eq!(store.set_retention(None), Ok(None));
        }

        // The state floor is the only record of the frontier.
        let store = RocksStore::open(dir.path(), None).expect("reopen db");
        assert_eq!(store.current_sequence(), 3);
        assert_eq!(store.oldest_retained_batch().await.expect("oldest"), None);
        for sequence in 1..=3 {
            assert!(store.get_batch(sequence).await.expect("get").is_none());
        }

        // The next group continues the sequence, and no rule evicts it.
        assert_eq!(store.put_batch(small_batch(4)).await.expect("put"), 4);
        assert_eq!(
            store.oldest_retained_batch().await.expect("oldest"),
            Some(4)
        );
    }

    /// The merge worker's first step drops the files that an earlier process left on disk
    /// below its log floor, although the cutoff is not above the stored log floor.
    #[tokio::test]
    async fn reopened_store_drops_the_log_files_below_its_log_floor() {
        let dir = tempdir().expect("tempdir");
        {
            let store = RocksStore::open(dir.path(), None).expect("open db");
            for sequence in 1..=4 {
                store.put_batch(small_batch(sequence)).await.expect("put");
            }

            // A log floor row above batches 1 to 3 is written directly. This store does not
            // apply it, so its worker drops nothing whenever it steps, and the store closes
            // with all four files.
            store
                .db
                .put_cf(store.meta_cf(), LOG_FLOOR_META_KEY, 4u64.to_le_bytes())
                .expect("seed log floor row");
            assert_eq!(log_files(&store).len(), 4);
        }

        // The worker of the reopened store drops the three dead files at start.
        let store = RocksStore::open(dir.path(), None).expect("reopen db");
        wait_for_log_files(&store, 1).await;
        assert_eq!(log_file_keys_present(&store, 4), [true; 3]);
        assert_eq!(
            store.oldest_retained_batch().await.expect("oldest"),
            Some(4)
        );
    }

    /// The merge worker runs an eviction step at each wake-up. Under a rule that evicts every
    /// batch, each wake-up leaves no log file, and the store still reopens at the published
    /// frontier.
    #[tokio::test]
    async fn merge_worker_drops_dead_log_files_at_its_wake_ups() {
        const MERGE_FILES: usize = 4;
        const BATCHES: u64 = 16;
        let dir = tempdir().expect("tempdir");
        {
            let store = open_merging(dir.path(), MERGE_FILES);
            store
                .set_retention(Some(RetentionPolicy::DropAll))
                .expect("set retention");

            // Every fourth commit wakes the worker, and its step finds every group published.
            // No other wake-up comes before the next four commits.
            for sequence in 1..=BATCHES {
                store.put_batch(small_batch(sequence)).await.expect("put");
                if sequence % MERGE_FILES as u64 == 0 {
                    wait_for_log_files(&store, 0).await;
                }
            }
            assert_eq!(store.oldest_retained_batch().await.expect("oldest"), None);
        }

        // No log row is left, and the sequence continues from the state floor.
        let store = open_merging(dir.path(), MERGE_FILES);
        assert_eq!(store.current_sequence(), BATCHES);
        assert_eq!(
            store
                .put_batch(small_batch(BATCHES + 1))
                .await
                .expect("put"),
            BATCHES + 1
        );
    }

    /// A store that holds a range tombstone over its evicted rows and no log floor row reopens
    /// with the same oldest retained batch, with the rule that evicted them and without a rule.
    /// Under a tombstone over every row it reopens with no batch retained. Where no rule gives
    /// the cutoff, the reopen stores it as the log floor, and the batches stay evicted when
    /// their rows are readable again.
    #[tokio::test]
    async fn store_with_a_range_tombstone_reopens_with_the_same_oldest_batch() {
        // Each case has the rule row, the cutoff of the tombstone, and the oldest retained batch
        // once a seventh group is published.
        let cases = [
            (Some(RetentionPolicy::KeepLatest { count: 2 }), 5, 6),
            (None, 5, 5),
            (None, 7, 7),
        ];

        // WAL syncs of a reopen that raises no log floor, the first case's.
        let mut unraised = None;
        for (rule, cutoff, later) in cases {
            let dir = tempdir().expect("tempdir");
            {
                let store = RocksStore::open(dir.path(), None).expect("open db");
                for sequence in 1..=6 {
                    store.put_batch(small_batch(sequence)).await.expect("put");
                }

                // The store closes with the rule row, the state floor and a tombstone over the
                // batches below `cutoff` in its memtables, and without a log floor row.
                if let Some(rule) = &rule {
                    store
                        .db
                        .put_cf(store.meta_cf(), RETENTION_META_KEY, rule.encode())
                        .expect("seed rule row");
                }
                seed_range_tombstone(&store, cutoff);
            }

            // The tombstone still hides the rows. The reopened store reports the first batch it
            // left as the oldest one, or none, and the rule gives the same cutoff.
            let mut config = RocksConfig::default();
            config.base.enable_statistics();

            // The clone shares the database's statistics.
            let statistics = config.base.clone();
            let store = RocksStore::open(dir.path(), Some(config)).expect("reopen db");
            let synced = statistics.get_ticker_count(rocksdb::statistics::Ticker::WalFileSynced);
            assert_eq!(store.current_sequence(), 6);
            assert_eq!(
                store.oldest_retained_batch().await.expect("oldest"),
                (cutoff <= 6).then_some(cutoff),
                "the oldest batch must be the first one left under {rule:?} and a tombstone \
                 below {cutoff}"
            );
            for sequence in 1..=6 {
                assert_eq!(
                    store.get_batch(sequence).await.expect("get").is_some(),
                    sequence >= cutoff,
                    "batch {sequence} must be found only at or above {cutoff}, the cutoff of the \
                     tombstone, under {rule:?}"
                );
            }

            // The rule's own cutoff needs no log floor. Without a rule the reopen stored the
            // cutoff it found, with one synced write.
            assert_eq!(
                read_floor(&store.db, LOG_FLOOR_META_KEY),
                Ok(if rule.is_some() { 0 } else { cutoff }),
                "the reopen must store the log floor it raised under {rule:?}"
            );

            // With every batch evicted, the merge worker's first step syncs a state floor of its
            // own at some moment after the open. So the syncs are compared where a batch is
            // retained.
            match &rule {
                Some(_) => unraised = Some(synced),
                None if cutoff <= 6 => assert_eq!(
                    Some(synced),
                    unraised.map(|unraised| unraised + 1),
                    "the raised log floor must be synced"
                ),
                None => {}
            }

            // The rows under the tombstone become readable again, as when an eviction step
            // drops the file with the tombstone and leaves a file with rows under it.
            for sequence in 1..cutoff {
                seed_log_row(&store, sequence, &encoded_log_entry(sequence, b"k", b"v"));
            }
            drop(store);

            // Another reopen retains the same batches and finds none below them.
            let store = RocksStore::open(dir.path(), None).expect("reopen db again");
            assert_eq!(
                store.oldest_retained_batch().await.expect("oldest"),
                (cutoff <= 6).then_some(cutoff),
                "the oldest batch must stay where the first reopen found it under {rule:?}"
            );
            for sequence in 1..=6 {
                assert_eq!(
                    store.get_batch(sequence).await.expect("get").is_some(),
                    sequence >= cutoff,
                    "batch {sequence} must stay evicted below {cutoff} under {rule:?}"
                );
            }

            // The next group moves the cutoff of the rule, and without a rule the oldest batch
            // stays, or is the new group when the tombstone left none. A setter stores the
            // cutoff as the log floor.
            store.put_batch(small_batch(7)).await.expect("put");
            assert_eq!(
                store.oldest_retained_batch().await.expect("oldest"),
                Some(later)
            );
            assert_eq!(
                store.set_retention(Some(RetentionPolicy::GreaterThanOrEqual { threshold: 1 })),
                Ok(Some(later))
            );
            assert_eq!(read_floor(&store.db, LOG_FLOOR_META_KEY), Ok(later));
        }
    }

    /// An eviction step whose cutoff is above the published frontier takes every log row, so it
    /// first stores the frontier as the state floor with a synced write. It leaves the log floor
    /// row to the setters. The test shows that the write is synced when the step returns. It
    /// cannot show that the sync comes before the files are dropped.
    #[tokio::test]
    async fn eviction_step_above_the_frontier_syncs_the_state_floor() {
        let dir = tempdir().expect("tempdir");
        let mut config = RocksConfig::default();
        config.base.enable_statistics();

        // The clone shares the database's statistics.
        let statistics = config.base.clone();
        let store = RocksStore::open(dir.path(), Some(config)).expect("open db");
        let synced = || statistics.get_ticker_count(rocksdb::statistics::Ticker::WalFileSynced);
        for sequence in 1..=4 {
            store.put_batch(small_batch(sequence)).await.expect("put");
        }

        // The setter replaces no rule, so the log floor row it stores holds 0.
        assert_eq!(
            store.set_retention(Some(RetentionPolicy::DropAll)),
            Ok(None)
        );
        assert_eq!(read_floor(&store.db, LOG_FLOOR_META_KEY), Ok(0));

        // A step writes only the state floor row, so a rise in the counter comes from that row.
        let before = synced();
        assert_eq!(evict(&store, 0).await, 5);
        assert!(
            synced() > before,
            "the state floor must be synced when the step returns"
        );
        assert_eq!(
            read_floor(&store.db, SEQ_META_KEY),
            Ok(4),
            "the state floor must be the published frontier"
        );
        assert_eq!(
            read_floor(&store.db, LOG_FLOOR_META_KEY),
            Ok(0),
            "only a setter writes the log floor row"
        );
    }

    /// The oldest retained batch is computed from the cutoff and the frontier. Neither the lookup
    /// nor a setter's reply seeks in the log, whatever the rule retains.
    #[tokio::test]
    async fn oldest_retained_batch_is_computed_without_a_seek() {
        let dir = tempdir().expect("tempdir");
        let mut config = RocksConfig::default();
        config.base.enable_statistics();

        // The clone shares the database's statistics.
        let statistics = config.base.clone();
        let store = RocksStore::open(dir.path(), Some(config)).expect("open db");
        let seeks = || statistics.get_ticker_count(rocksdb::statistics::Ticker::NumberDbSeek);
        for sequence in 1..=2 {
            store.put_batch(small_batch(sequence)).await.expect("put");
        }

        // Without a rule, under a rule that retains one batch and under one that retains none.
        let before = seeks();
        assert_eq!(store.oldest_retained_batch().await, Ok(Some(1)));
        for (rule, oldest) in [
            (RetentionPolicy::KeepLatest { count: 1 }, Some(2)),
            (RetentionPolicy::DropAll, None),
        ] {
            assert_eq!(store.set_retention(Some(rule)), Ok(oldest));
            assert_eq!(store.oldest_retained_batch().await, Ok(oldest));
        }
        assert_eq!(
            seeks(),
            before,
            "the oldest retained batch must be computed without a seek"
        );
    }

    /// A scan returns exactly the rows of its range, in pages, in either direction. The ranges
    /// cover each way a scan learns its far end, a bound in the iterator, a comparison with
    /// `start` and neither.
    #[tokio::test]
    async fn scan_returns_exactly_the_rows_of_its_range() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        const STORED: [&[u8]; 5] = [b"a", b"b", b"b\0", b"c", b"d"];
        store
            .put_batch(
                STORED
                    .iter()
                    .map(|key| (Bytes::from_static(key), Bytes::from_static(b"row")))
                    .collect(),
            )
            .await
            .expect("put");

        // Each range with the keys it holds, in ascending order.
        type Range = (&'static [u8], &'static [u8], &'static [&'static [u8]]);
        let ranges: [Range; 7] = [
            (b"b", b"c", &[b"b", b"b\0", b"c"]),
            (b"b\0", b"c", &[b"b\0", b"c"]),
            (b"\0", b"b", &[b"a", b"b"]),
            (b"", b"c", &[b"a", b"b", b"b\0", b"c"]),
            (b"b", b"", &[b"b", b"b\0", b"c", b"d"]),
            (b"", b"", &STORED),
            (b"c", b"b", &[]),
        ];
        for (start, end, expected) in ranges {
            for forward in [true, false] {
                let snapshot = OwnedRocksSnapshot::capture(store.db.clone(), &store.frontiers);
                let mut scan = RocksRangeScanState::new(
                    snapshot,
                    Bytes::from_static(start),
                    Bytes::from_static(end),
                    usize::MAX,
                    forward,
                );

                // Pages of two rows, until a page comes back short.
                let mut keys = Vec::new();
                loop {
                    let page = scan.next_batch(2).expect("scan");
                    keys.extend(page.iter().map(|(key, _)| key.clone()));
                    if page.len() < 2 {
                        break;
                    }
                }
                let mut expected: Vec<Bytes> =
                    expected.iter().map(|key| Bytes::from_static(key)).collect();
                if !forward {
                    expected.reverse();
                }
                assert_eq!(
                    keys, expected,
                    "a scan of {start:?} to {end:?}, forward {forward}, must return the rows of \
                     its range"
                );
            }
        }
    }

    /// A scan moves its iterator only when another row is wanted. A scan that reaches its limit,
    /// and a page that fills below it, make no step past their last row.
    #[tokio::test]
    async fn scan_steps_only_when_another_row_is_wanted() {
        let dir = tempdir().expect("tempdir");
        let mut config = RocksConfig::default();
        config.base.enable_statistics();

        // The clone shares the database's statistics.
        let statistics = config.base.clone();
        let store = RocksStore::open(dir.path(), Some(config)).expect("open db");
        let rows: Vec<(Bytes, Bytes)> = (b'a'..=b'e')
            .map(|key| (Bytes::from(vec![key]), Bytes::from_static(b"row")))
            .collect();
        store.put_batch(rows.clone()).await.expect("put");

        // Seeks and steps of every iterator of the database. RocksDB counts an iterator's steps
        // when the iterator is dropped.
        let moves = || {
            use rocksdb::statistics::Ticker;
            [
                Ticker::NumberDbSeek,
                Ticker::NumberDbNext,
                Ticker::NumberDbPrev,
            ]
            .map(|ticker| statistics.get_ticker_count(ticker))
        };

        // Each case has the limit of a scan, the sizes of the pages read from it, and the steps
        // it takes, one for each row it looks for after its first.
        let cases: [(usize, &[usize], u64); 4] = [
            (1, &[8], 0),
            (usize::MAX, &[2], 1),
            (3, &[2, 2], 2),
            (usize::MAX, &[2, 2, 2], 5),
        ];
        for (limit, pages, steps) in cases {
            for forward in [true, false] {
                let before = moves();
                let snapshot = OwnedRocksSnapshot::capture(store.db.clone(), &store.frontiers);
                let mut scan = RocksRangeScanState::new(
                    snapshot,
                    Bytes::from_static(b"a"),
                    Bytes::from_static(b"e"),
                    limit,
                    forward,
                );
                let read: Vec<(Bytes, Bytes)> = pages
                    .iter()
                    .flat_map(|page| scan.next_batch(*page).expect("scan"))
                    .collect();
                drop(scan);

                // The scan returns the first rows of its direction.
                let mut expected = rows.clone();
                if !forward {
                    expected.reverse();
                }
                expected.truncate(read.len());
                assert_eq!(read.len() as u64, (steps + 1).min(rows.len() as u64));
                assert_eq!(read, expected);

                // A forward scan steps the iterator backward, and a reverse scan forward.
                let [seeks, next, prev] = moves();
                let stepped = if forward { [0, steps] } else { [steps, 0] };
                assert_eq!(
                    [seeks - before[0], next - before[1], prev - before[2]],
                    [1, stepped[0], stepped[1]],
                    "a scan with limit {limit} and pages {pages:?}, forward {forward}, must seek \
                     once and step only for another row"
                );
            }
        }
    }

    /// `open` re-applies a log row once. It stores the row's sequence as the state floor with
    /// the rows, in one synced write, so the next `open` leaves the row alone and brings back
    /// none of its rows that left the state since.
    #[tokio::test]
    async fn open_replays_a_log_row_once() {
        let dir = tempdir().expect("tempdir");
        let (key, value) = small_batch(3).remove(0);

        // Opens the store and returns it with the number of WAL syncs of the open.
        let open = || {
            let mut config = RocksConfig::default();
            config.base.enable_statistics();

            // The clone shares the database's statistics.
            let statistics = config.base.clone();
            let store = RocksStore::open(dir.path(), Some(config)).expect("open db");
            let synced = statistics.get_ticker_count(rocksdb::statistics::Ticker::WalFileSynced);
            (store, synced)
        };
        {
            let (store, _) = open();
            for sequence in 1..=2 {
                store.put_batch(small_batch(sequence)).await.expect("put");
            }

            // Group 3 has its log row and not its state, as a crash between the two ingestions
            // would leave it.
            let group = prepared_write(&store, 2, small_batch(3));
            ingest_staged_file(&store.db, LOG_CF, &group.log);
        }
        let replay = {
            // The reopen re-applies row 3 and stores its sequence as the state floor.
            let (store, synced) = open();
            assert_eq!(store.current_sequence(), 3);
            assert_eq!(
                store.get_raw(&key).expect("get").as_deref(),
                Some(&value[..])
            );
            assert_eq!(read_floor(&store.db, SEQ_META_KEY), Ok(3));

            // The row leaves the state, as a compaction under a prune policy removes it.
            store
                .db
                .delete(&key)
                .expect("the state row must be deleted");
            synced
        };
        {
            // Row 3 is at the state floor, so the next reopen does not re-apply it. The reopen
            // before it synced one write more, its replay.
            let (store, synced) = open();
            assert_eq!(store.current_sequence(), 3);
            assert_eq!(
                store.get_raw(&key).expect("get"),
                None,
                "a row at the state floor must not be re-applied"
            );
            assert_eq!(
                replay,
                synced + 1,
                "the re-applied rows and the state floor must be synced"
            );
            store.put_batch(small_batch(4)).await.expect("put");
        }

        // Row 4 is above the state floor, so the reopen re-applies it and raises the floor.
        let (store, _) = open();
        assert_eq!(store.current_sequence(), 4);
        assert_eq!(read_floor(&store.db, SEQ_META_KEY), Ok(4));
        assert_eq!(store.get_raw(&key).expect("get"), None);

        // Each reopen found the first row at its cutoff, so none stored a log floor.
        assert_eq!(read_floor(&store.db, LOG_FLOOR_META_KEY), Ok(0));
    }

    /// `open` seeks to two log keys, the first at the cutoff and the first above the state
    /// floor's row. Both are sentinels in blocks of their own when a row is there, so an open
    /// whose newest row is at the state floor loads no payload. The rows of this store are in
    /// one merged file, where each sentinel has a payload on either side.
    #[tokio::test]
    async fn open_loads_no_payload_at_or_below_the_state_floor() {
        let dir = tempdir().expect("tempdir");
        {
            // Four large groups merge into one file. The rule puts the cutoff at batch 3, inside
            // the file.
            let store = open_merging(dir.path(), 4);
            for tag in 1..=4u8 {
                store.put_batch(large_batch(tag)).await.expect("put");
            }
            wait_for_log_files(&store, 1).await;
            store
                .set_retention(Some(RetentionPolicy::KeepLatest { count: 2 }))
                .expect("set retention");
        }

        // The first reopen re-applies row 4 and stores its sequence as the state floor.
        drop(open_merging(dir.path(), 4));

        // The counter is the bytes RocksDB reads from its files on this thread, and one payload
        // is four times the bound.
        rocksdb::perf::set_perf_stats(rocksdb::perf::PerfStatsLevel::EnableCount);
        let mut perf = rocksdb::perf::PerfContext::default();
        perf.reset();
        let store = open_merging(dir.path(), 4);
        let read = perf.metric(rocksdb::perf::PerfMetric::BlockReadByte);
        rocksdb::perf::set_perf_stats(rocksdb::perf::PerfStatsLevel::Disable);
        assert!(
            read < 1024 * 1024,
            "open must load no payload when the newest row is at the state floor, but read \
             {read} bytes"
        );

        // The retained payloads stay readable from the merged file.
        assert_eq!(store.current_sequence(), 4);
        assert_eq!(
            store.oldest_retained_batch().await.expect("oldest"),
            Some(3)
        );
        for tag in 3..=4u8 {
            let batch = store
                .get_batch(u64::from(tag))
                .await
                .expect("get batch")
                .expect("batch must be retained");
            assert_eq!(batch_entries(batch), large_batch(tag));
        }
    }

    /// An eviction step whose cutoff is at the published frontier leaves the newest log row on
    /// disk and writes nothing. The reopened store takes its frontier from that row.
    #[tokio::test]
    async fn eviction_step_at_the_frontier_writes_no_state_floor() {
        let dir = tempdir().expect("tempdir");
        {
            let mut config = RocksConfig::default();
            config.base.enable_statistics();

            // The clone shares the database's statistics.
            let statistics = config.base.clone();
            let store = RocksStore::open(dir.path(), Some(config)).expect("open db");
            let synced = || statistics.get_ticker_count(rocksdb::statistics::Ticker::WalFileSynced);
            for sequence in 1..=4 {
                store.put_batch(small_batch(sequence)).await.expect("put");
            }

            // The rule retains the newest batch alone, so the cutoff is the frontier.
            assert_eq!(
                store.set_retention(Some(RetentionPolicy::KeepLatest { count: 1 })),
                Ok(Some(4))
            );
            assert_eq!(store.frontiers.retained(), (4, 4));

            // The step drops the files of batches 1 to 3 without a write of its own.
            let before = synced();
            assert_eq!(evict(&store, 1).await, 4);
            assert_eq!(
                synced(),
                before,
                "a step that leaves the newest row must not sync a state floor"
            );
            assert_eq!(read_floor(&store.db, SEQ_META_KEY), Ok(0));
            assert_eq!(log_file_keys_present(&store, 3), [false; 3]);
            assert_eq!(log_file_keys_present(&store, 4), [true; 3]);
        }

        // The newest row puts the reopened store at the frontier it had.
        let store = RocksStore::open(dir.path(), None).expect("reopen db");
        assert_eq!(store.current_sequence(), 4);
        assert_eq!(
            store.oldest_retained_batch().await.expect("oldest"),
            Some(4)
        );
    }

    /// Every batch from the oldest retained one to the frontier reads back after merges, eviction
    /// steps, a rule change and a reopen. The oldest retained batch is computed, and the reads
    /// show that its row and every row after it are on disk.
    #[tokio::test]
    async fn every_retained_batch_reads_back_after_merges_evictions_a_rule_change_and_a_reopen() {
        let dir = tempdir().expect("tempdir");

        // Exactly `oldest..=newest` is retained, and the batch below it is evicted.
        let assert_retained = |store: RocksStore, oldest: u64, newest: u64| async move {
            assert_eq!(store.current_sequence(), newest);
            assert_eq!(
                store.oldest_retained_batch().await.expect("oldest"),
                Some(oldest)
            );
            assert!(store.get_batch(oldest - 1).await.expect("get").is_none());
            for sequence in oldest..=newest {
                let batch = store
                    .get_batch(sequence)
                    .await
                    .expect("get batch")
                    .unwrap_or_else(|| panic!("batch {sequence} must be retained"));
                assert_eq!(batch_entries(batch), small_batch(sequence));
            }
        };
        {
            // The default trigger is far above sixteen files, so the merge worker merges nothing
            // and the test runs each merge and each step itself.
            let store = RocksStore::open(dir.path(), None).expect("open db");
            for sequence in 1..=8 {
                store.put_batch(small_batch(sequence)).await.expect("put");
            }

            // One merged file holds batches 1 to 8, and batches 9 to 12 have a file each.
            assert_eq!(merge_log_run(&store.db, 8), Ok(true));
            for sequence in 9..=12 {
                store.put_batch(small_batch(sequence)).await.expect("put");
            }
            assert_eq!(log_files(&store).len(), 5);

            // The cutoff, batch 7, falls inside the merged file, so a step drops nothing.
            assert_eq!(
                store.set_retention(Some(RetentionPolicy::KeepLatest { count: 6 })),
                Ok(Some(7))
            );
            assert_eq!(evict(&store, 5).await, 7);
            assert_eq!(log_file_keys_present(&store, 6), [true; 3]);
            assert_retained(store.clone(), 7, 12).await;

            // Two more groups move the cutoff to 9, and a step drops the merged file.
            for sequence in 13..=14 {
                store.put_batch(small_batch(sequence)).await.expect("put");
            }
            assert_eq!(evict(&store, 6).await, 9);
            assert_eq!(log_file_keys_present(&store, 8), [false; 3]);
            assert_retained(store.clone(), 9, 14).await;

            // A merge rewrites the file of the oldest retained batch with its neighbors.
            assert_eq!(merge_log_run(&store.db, 2), Ok(true));
            assert_eq!(log_files(&store).len(), 1);
            assert_retained(store.clone(), 9, 14).await;

            // A rule that keeps every batch replaces the rule, and the log floor keeps the
            // cutoff where it was.
            assert_eq!(
                store.set_retention(Some(RetentionPolicy::GreaterThanOrEqual { threshold: 1 })),
                Ok(Some(9))
            );
            store.put_batch(small_batch(15)).await.expect("put");
            assert_retained(store.clone(), 9, 15).await;
        }

        // The reopened store retains the same batches, and the next group joins them.
        let store = RocksStore::open(dir.path(), None).expect("reopen db");
        assert_retained(store.clone(), 9, 15).await;
        store.put_batch(small_batch(16)).await.expect("put");
        assert_retained(store.clone(), 9, 16).await;
    }

    /// A scan that runs out of rows stops at the far end of its range and passes no removed row
    /// beyond it, where the iterator carries that end as a bound. That is a forward scan with an
    /// end, and a reverse scan whose start ends in a zero byte.
    #[tokio::test]
    async fn scan_with_a_bound_passes_no_removed_row_beyond_its_range() {
        const REMOVED: u8 = 10;
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");
        let row = |key: Vec<u8>| (Bytes::from(key), Bytes::from_static(b"row"));

        // Two rows are in the range. Ten rows on each side of it are removed, as a compaction
        // under a prune policy removes rows, and their tombstones are still in the memtable.
        let outside = |prefix: u8| (0..REMOVED).map(move |row| vec![prefix, row]);
        let kept = [row(b"m1".to_vec()), row(b"m2".to_vec())];
        let rows: Vec<(Bytes, Bytes)> = outside(b'l')
            .chain(outside(b'o'))
            .map(row)
            .chain(kept.clone())
            .collect();
        store.put_batch(rows).await.expect("put");
        for key in outside(b'l').chain(outside(b'o')) {
            store.db.delete(key).expect("the state row must be deleted");
        }

        // The counter is the tombstones that RocksDB steps over on this thread.
        rocksdb::perf::set_perf_stats(rocksdb::perf::PerfStatsLevel::EnableCount);
        let mut perf = rocksdb::perf::PerfContext::default();
        for forward in [true, false] {
            let snapshot = OwnedRocksSnapshot::capture(store.db.clone(), &store.frontiers);
            let mut scan = RocksRangeScanState::new(
                snapshot,
                Bytes::from_static(b"m\0"),
                Bytes::from_static(b"n"),
                usize::MAX,
                forward,
            );
            let mut expected = kept.to_vec();
            if !forward {
                expected.reverse();
            }
            perf.reset();
            assert_eq!(scan.next_batch(8).expect("scan"), expected);
            let passed = perf.metric(rocksdb::perf::PerfMetric::InternalDeleteSkippedCount);
            assert_eq!(
                passed, 0,
                "a scan must stop at the bound of its range, but passed {passed} removed rows"
            );
        }
        rocksdb::perf::set_perf_stats(rocksdb::perf::PerfStatsLevel::Disable);
    }

    /// A multi-key read answers each key of the request in the request's order, from one
    /// snapshot. A key asked twice is answered twice, and a key without a row has no value. The
    /// rows are in several files of one level, so RocksDB finds a file for each key.
    #[tokio::test]
    async fn get_many_answers_each_key_in_the_order_of_the_request() {
        let dir = tempdir().expect("tempdir");
        let store = RocksStore::open(dir.path(), None).expect("open db");

        // Each Put is one key. Their files overlap no other, so all five land in one level
        // below zero.
        for key in [b"a", b"b", b"c", b"d", b"e"] {
            let row = (Bytes::from_static(key), Bytes::from(key.repeat(3)));
            store.put_batch(vec![row]).await.expect("put");
        }
        let levels: BTreeSet<i32> = state_file_names(&store)
            .into_iter()
            .map(|(_, level)| level)
            .collect();
        assert_eq!(state_file_names(&store).len(), 5);
        assert!(
            levels.len() == 1 && !levels.contains(&0),
            "the five files must share a level below zero, but are in {levels:?}"
        );

        // The keys are neither in ascending nor in descending order.
        let keys: Vec<Bytes> = [&b"c"[..], b"missing", b"a", b"e", b"c", b"b", b"d"]
            .map(Bytes::from_static)
            .to_vec();
        let read = store
            .get_many(keys.clone())
            .await
            .expect("the multi-key read must succeed");
        assert_eq!(read.sequence_number, 5);
        let expected: Vec<(Bytes, Option<Bytes>)> = keys
            .into_iter()
            .map(|key| {
                let value = (key.len() == 1).then(|| Bytes::from(key.repeat(3)));
                (key, value)
            })
            .collect();
        assert_eq!(read.value, expected);
    }
}
