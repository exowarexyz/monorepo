//! Exoware Store connection wrapper for bounded EVM reads that name the oldest state they accept.

use crate::{
    blocks::Rows,
    metrics::{Latency, Timer},
    reader::ReadError,
    schema::Key,
};
use bytes::Bytes;
use exoware_sdk::{
    ClientBuildError, ClientError, ConnectError as SdkConnectError, ErrorCode, PrefixedStoreClient,
    RangeManyRange, ReadSession, RetryConfig, StoreClient, StoreKeyPrefix,
};
use std::{
    collections::HashMap,
    future::Future,
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    sync::{Semaphore, SemaphorePermit},
    time::Instant,
};

/// Upper bound for unary Store calls and stream opens.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Default end-to-end deadline for one Store read, from permit acquisition through EOF.
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Most rows per frame of a read that is collected.
const FRAME_ROWS: usize = 4_096;
/// Rows per frame of a read that is handled as it arrives. Such a read holds one frame at a time.
///
/// The Store shares these rows among the ranges that it reads at once, so fewer would mean more
/// reads in a row for a long range. A full row of logs is about 4 KiB and one of receipts about
/// 8 KiB, so a full frame of such rows is about 4 or 8 MiB. Rows with larger entries, and topic
/// lists, which are not split, can make a larger frame. The Store ends a frame at about 16 MiB, or
/// after a single row that is larger. No frame is counted, so the number of concurrent reads bounds
/// what frames take in memory.
const STREAM_ROWS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(1_023);
/// Default Store reads allowed in flight concurrently per reader family.
pub const DEFAULT_READ_CONCURRENCY: usize = 128;
/// Most reads that one query has in flight.
const QUERY_READS: usize = 4;

/// Waits between asking replicas that have not caught up with the write a read requires.
///
/// Such a replica refuses at once and asks for a wait of a second, but it usually catches up in
/// milliseconds. It refuses before it reads anything, so asking again soon costs it little.
const LAG_WAITS: [Duration; 6] = [
    Duration::from_millis(5),
    Duration::from_millis(10),
    Duration::from_millis(20),
    Duration::from_millis(40),
    Duration::from_millis(80),
    Duration::from_millis(80),
];
/// Waits after any other failure that may pass. The same as the SDK's standard ones.
const FAILURE_WAITS: [Duration; 2] = [Duration::from_millis(100), Duration::from_millis(200)];
/// Longest wait that a Store may ask for. A read that is asked to wait longer fails.
const MAX_HINT: Duration = Duration::from_secs(2);

/// Tries of one read that failed before its first frame.
///
/// A read keeps its permit while it waits, so a Store in trouble never gets more reads at once:
///
/// ```text
/// lagging replica     asked at 0, 5, 15, 35, 75, 155, 235 ms     then the read fails
/// other failure       asked at 0, 100, 300 ms, or later if the Store says so
/// ```
#[derive(Debug, Default)]
struct Retries {
    lagging: usize,
    failed: usize,
}

impl Retries {
    /// How long to wait after `err` before trying again. `None` to give up.
    fn next(&mut self, err: &ClientError) -> Option<Duration> {
        let transient = matches!(
            err.rpc_code()?,
            ErrorCode::Aborted
                | ErrorCode::ResourceExhausted
                | ErrorCode::Unavailable
                | ErrorCode::Unknown
                | ErrorCode::Internal
        );
        if !transient {
            return None;
        }
        let (info, hint) = match err.decoded_rpc_error() {
            Ok(Some(details)) => (details.error_info, details.retry_info),
            _ => (None, None),
        };
        let lags = info.is_some_and(|info| info.reason == "CONSISTENCY_NOT_READY");
        if lags && err.rpc_code() == Some(ErrorCode::Aborted) {
            let wait = LAG_WAITS.get(self.lagging).copied();
            self.lagging += 1;
            return wait;
        }
        let wait = FAILURE_WAITS.get(self.failed).copied()?;
        self.failed += 1;
        let hint = hint.as_ref().and_then(|hint| hint.retry_delay.as_option());
        let hint = hint.map_or(Duration::ZERO, |hint| {
            let seconds = u64::try_from(hint.seconds).unwrap_or(0);
            let nanos = u32::try_from(hint.nanos).unwrap_or(0);
            Duration::from_secs(seconds).saturating_add(Duration::from_nanos(nanos.into()))
        });
        (hint <= MAX_HINT).then(|| wait.max(hint))
    }
}

/// Connection configuration for an Exoware Store.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoreConfig {
    /// Base URL of the Store API (`http://` or `https://`).
    pub url: String,
    /// Optional separate ingest URL when writes go to a different origin.
    pub write_url: Option<String>,
    /// Namespace prefix prepended to every key so multiple chains or subsystems can share one Store.
    pub prefix: Option<String>,
}

/// Errors opening an Exoware Store connection.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    /// Underlying SDK client build error.
    #[error("{0}")]
    Client(#[from] ClientBuildError),
    /// Invalid key prefix.
    #[error("store key prefix: {0}")]
    Prefix(#[from] exoware_sdk::StoreKeyPrefixError),
}

/// Requests of one kind.
#[derive(Debug, Default)]
pub(crate) struct Requests {
    /// From when a request may be made until it is over, with all its tries.
    pub(crate) latency: Latency,
    pub(crate) failed: AtomicU64,
}

/// Requests of a [`Store`] and its clones, by kind.
#[derive(Debug, Default)]
pub(crate) struct Stats {
    get: Requests,
    get_many: Requests,
    range_many: Requests,
}

impl Stats {
    /// The requests of each kind, with its name.
    pub(crate) const fn kinds(&self) -> [(&'static str, &Requests); 3] {
        [
            ("get", &self.get),
            ("get_many", &self.get_many),
            ("range_many", &self.range_many),
        ]
    }
}

/// A read that has its permit. It is over when this is dropped.
struct Read<'a> {
    session: ReadSession,
    requests: &'a Requests,
    _timer: Timer<'a>,
    _turn: SemaphorePermit<'a>,
}

impl Read<'_> {
    /// Counts the read as failed if it did. One that is given up does not count.
    fn end(&self, failed: bool) {
        if failed {
            self.requests.failed.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Reads of one key prefix.
///
/// Every request names the lowest sequence a replica may answer at. A pinned handle always names
/// its own, whatever other handles read meanwhile:
///
/// ```text
///                read 1    another handle reads at 9    read 2
/// pinned at 5      5                                      5
/// not pinned     floor                                  floor, which may have risen
/// ```
#[derive(Clone, Debug)]
pub(crate) struct Store {
    space: PrefixedStoreClient,
    /// Lowest sequence for reads that are not pinned. Shared by clones, and only rises.
    floor: Arc<AtomicU64>,
    pin: Option<u64>,
    reads: Arc<Semaphore>,
    /// See [`Self::share`].
    share: usize,
    read_timeout: Duration,
    /// Whether to make failed reads again. Not for a client that does it itself.
    retries: bool,
    /// Requests made through this handle, and through its clones that count in the same place. See
    /// [`Self::count_in`].
    requests: Arc<AtomicU64>,
    stats: Arc<Stats>,
}

fn deadline_exceeded(message: &'static str) -> ClientError {
    ClientError::Rpc(Box::new(SdkConnectError::deadline_exceeded(message)))
}

impl Store {
    pub(crate) fn connect(config: &StoreConfig) -> Result<Self, ConnectError> {
        let mut builder = StoreClient::builder()
            .url(&config.url)
            .request_timeout(REQUEST_TIMEOUT)
            .retry_config(RetryConfig::disabled());
        if let Some(write_url) = &config.write_url {
            builder = builder.ingest_url(write_url);
        }
        let client = builder.build()?;
        let prefix = match &config.prefix {
            Some(prefix) => StoreKeyPrefix::new(Bytes::copy_from_slice(prefix.as_bytes()))?,
            None => StoreKeyPrefix::identity(),
        };
        Ok(Self {
            retries: true,
            ..Self::from_prefixed(client.prefixed(prefix))
        })
    }

    /// Wraps a caller-supplied [`PrefixedStoreClient`], whose own settings say what is retried.
    pub(crate) fn from_prefixed(space: PrefixedStoreClient) -> Self {
        let reads = Arc::new(Semaphore::new(DEFAULT_READ_CONCURRENCY));
        Self {
            space,
            floor: Arc::new(AtomicU64::new(0)),
            pin: None,
            reads,
            share: share_of(DEFAULT_READ_CONCURRENCY),
            read_timeout: DEFAULT_READ_TIMEOUT,
            retries: false,
            requests: Arc::default(),
            stats: Arc::default(),
        }
    }

    /// From now on, every read of this handle requires a replica at `sequence` or later.
    pub(crate) const fn pin(&mut self, sequence: u64) {
        self.pin = Some(sequence);
    }

    /// From now on, counts the requests of this handle in `requests`.
    pub(crate) fn count_in(&mut self, requests: Arc<AtomicU64>) {
        self.requests = requests;
    }

    pub(crate) fn stats(&self) -> &Stats {
        &self.stats
    }

    pub(crate) const fn prefixed(&self) -> &PrefixedStoreClient {
        &self.space
    }

    /// Raises the lowest sequence for later reads that are not pinned.
    pub(crate) fn raise_floor(&self, sequence: u64) {
        self.floor.fetch_max(sequence, Ordering::AcqRel);
    }

    pub(crate) fn limit_reads(&mut self, reads: usize) {
        self.reads = Arc::new(Semaphore::new(reads.clamp(1, Semaphore::MAX_PERMITS)));
        self.share = share_of(reads);
    }

    /// Reads that one query may have in flight, at least one. At most an eighth of the allowed ones,
    /// so that a query with many rows leaves room for the others.
    pub(crate) const fn share(&self) -> usize {
        self.share
    }

    pub(crate) const fn set_read_timeout(&mut self, timeout: Duration) {
        self.read_timeout = timeout;
    }

    pub(crate) fn read_deadline(&self) -> Instant {
        let now = Instant::now();
        now.checked_add(self.read_timeout)
            .or_else(|| now.checked_add(Duration::from_secs(86_400)))
            .unwrap_or(now)
    }

    pub(crate) fn requests(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }

    /// Waits for a permit to read.
    async fn read<'a>(
        &'a self,
        kind: &'a Requests,
        deadline: Instant,
    ) -> Result<Read<'a>, ClientError> {
        let turn = tokio::time::timeout_at(deadline, self.reads.acquire())
            .await
            .map_err(|_| deadline_exceeded("store read timed out waiting for a read permit"))?
            .map_err(|_| {
                ClientError::Rpc(Box::new(SdkConnectError::canceled(
                    "store read semaphore closed",
                )))
            })?;
        let floor = || Some(self.floor.load(Ordering::Acquire)).filter(|floor| *floor > 0);
        let session = ReadSession::fixed(self.space.clone(), self.pin.or_else(floor));
        self.requests.fetch_add(1, Ordering::Relaxed);
        Ok(Read {
            session,
            requests: kind,
            _timer: kind.latency.start(),
            _turn: turn,
        })
    }

    /// Runs `open`, which reads up to the first frame, until it succeeds or there are no more tries.
    async fn open<T, F>(&self, mut open: impl FnMut() -> F) -> Result<T, ClientError>
    where
        F: Future<Output = Result<T, ClientError>>,
    {
        let mut retries = Retries::default();
        loop {
            let err = match open().await {
                Err(err) if self.retries => err,
                done => return done,
            };
            let Some(wait) = retries.next(&err) else {
                return Err(err);
            };
            tracing::debug!(%err, ?wait, "a store read failed; will retry");
            tokio::time::sleep(wait).await;
        }
    }

    pub(crate) async fn get(&self, key: &Key) -> Result<Option<Bytes>, ClientError> {
        self.get_until(key, self.read_deadline()).await
    }

    pub(crate) async fn get_until(
        &self,
        key: &Key,
        deadline: Instant,
    ) -> Result<Option<Bytes>, ClientError> {
        let read = self.read(&self.stats.get, deadline).await?;
        let get = self.open(|| read.session.get(key));
        let value = tokio::time::timeout_at(deadline, get)
            .await
            .unwrap_or_else(|_| Err(deadline_exceeded("store get timed out")));
        read.end(value.is_err());
        value
    }

    pub(crate) async fn get_many(&self, keys: &[Key]) -> Result<HashMap<Key, Bytes>, ClientError> {
        self.get_many_until(keys, self.read_deadline()).await
    }

    pub(crate) async fn get_many_until(
        &self,
        keys: &[Key],
        deadline: Instant,
    ) -> Result<HashMap<Key, Bytes>, ClientError> {
        if keys.is_empty() {
            return Ok(HashMap::new());
        }
        let read = self.read(&self.stats.get_many, deadline).await?;
        let refs: Vec<&Key> = keys.iter().collect();
        let frame = non_zero(keys.len().min(FRAME_ROWS));
        let rows = tokio::time::timeout_at(deadline, async {
            let stream = self.open(|| read.session.get_many(&refs, frame)).await?;
            stream.collect().await
        })
        .await
        .unwrap_or_else(|_| Err(deadline_exceeded("store get_many timed out")));
        read.end(rows.is_err());
        rows
    }

    /// Reads `keys` in one request. Passes the value of each to `take` as it arrives, in any order.
    /// Stops when `take` fails.
    pub(crate) async fn stream_keys(
        &self,
        keys: &[Key],
        deadline: Instant,
        mut take: impl FnMut(Key, Option<Bytes>) -> Result<(), ReadError>,
    ) -> Result<(), ReadError> {
        let read = self.read(&self.stats.get_many, deadline).await?;
        let refs: Vec<&Key> = keys.iter().collect();
        let result = tokio::time::timeout_at(deadline, async {
            let open = || read.session.get_many(&refs, STREAM_ROWS);
            let mut stream = self.open(open).await?;
            while let Some(chunk) = stream.next_chunk().await? {
                for (key, value) in chunk.entries {
                    take(key, value)?;
                }
            }
            Ok(())
        })
        .await
        .unwrap_or_else(|_| Err(deadline_exceeded("store get_many timed out").into()));
        read.end(matches!(result, Err(ReadError::Store(_))));
        result
    }

    /// Reads `ranges` in one request. Also returns the sequence they were read at.
    pub(crate) async fn range_many_until(
        &self,
        ranges: &[RangeManyRange],
        deadline: Instant,
    ) -> Result<(u64, Vec<Vec<(Key, Bytes)>>), ClientError> {
        let read = self.read(&self.stats.range_many, deadline).await?;
        let rows = ranges
            .iter()
            .map(|range| range.limit.max(1))
            .fold(0usize, usize::saturating_add);
        let frame = non_zero(rows.min(FRAME_ROWS));
        let rows = tokio::time::timeout_at(deadline, async {
            let stream = self.open(|| read.session.range_many(ranges, frame)).await?;
            stream.collect().await
        })
        .await
        .unwrap_or_else(|_| Err(deadline_exceeded("store range_many timed out")));
        read.end(rows.is_err());
        // Every frame carries a sequence, and this session made no other read.
        let sequence = read.session.evaluated_sequence().unwrap_or_default();
        Ok((sequence, rows?))
    }

    /// Reads `ranges` in one request. Passes rows to `take` as they arrive, with the index of their
    /// range. The rows of one range are in order. Stops when `take` fails.
    ///
    /// A range is complete only if this returns `Ok`.
    pub(crate) async fn stream_ranges(
        &self,
        ranges: &[RangeManyRange],
        deadline: Instant,
        mut take: impl FnMut(usize, Rows) -> Result<(), ReadError>,
    ) -> Result<(), ReadError> {
        let read = self.read(&self.stats.range_many, deadline).await?;
        let result = tokio::time::timeout_at(deadline, async {
            let open = || read.session.range_many(ranges, STREAM_ROWS);
            let mut stream = self.open(open).await?;
            while let Some(chunk) = stream.next_chunk().await? {
                for (range, rows) in chunk.results {
                    take(range, rows)?;
                }
            }
            Ok(())
        })
        .await
        .unwrap_or_else(|_| Err(deadline_exceeded("store range_many timed out").into()));
        read.end(matches!(result, Err(ReadError::Store(_))));
        result
    }
}

fn share_of(reads: usize) -> usize {
    (reads / 8).clamp(1, QUERY_READS)
}

const fn non_zero(value: usize) -> NonZeroUsize {
    match NonZeroUsize::new(value) {
        Some(value) => value,
        None => NonZeroUsize::MIN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use exoware_sdk::{
        google::rpc::{ErrorInfo, RetryInfo},
        with_error_info_detail, with_retry_info_detail,
    };
    use std::cell::RefCell;

    /// `err` with a hint to wait for `millis`.
    fn hinted(err: SdkConnectError, millis: u64) -> SdkConnectError {
        let mut hint = RetryInfo::default();
        let delay = hint.retry_delay.get_or_insert_default();
        delay.seconds = (millis / 1_000) as i64;
        delay.nanos = (millis % 1_000) as i32 * 1_000_000;
        with_retry_info_detail(err, hint)
    }

    /// The refusal of a replica that lags, as the server sends it.
    fn lagging() -> SdkConnectError {
        let info = ErrorInfo {
            reason: "CONSISTENCY_NOT_READY".to_owned(),
            domain: "store.query".to_owned(),
            ..ErrorInfo::default()
        };
        with_error_info_detail(hinted(SdkConnectError::aborted("not yet"), 1_000), info)
    }

    /// Reads until `answers` are used up, which is a success, or the store gives up. Returns when
    /// each try was made, in milliseconds.
    async fn tries(retries: bool, answers: Vec<SdkConnectError>) -> (Vec<u128>, bool) {
        let client = StoreClient::with_retry_config("http://127.0.0.1:1", RetryConfig::disabled());
        let store = Store {
            retries,
            ..Store::from_prefixed(client.unprefixed())
        };
        let (start, tries) = (Instant::now(), RefCell::new(Vec::new()));
        let mut answers = answers.into_iter();
        let read = store.open(|| {
            tries.borrow_mut().push(start.elapsed().as_millis());
            let answer = answers.next().map(|err| ClientError::Rpc(Box::new(err)));
            async { answer.map_or(Ok(()), Err) }
        });
        let done = read.await.is_ok();
        (tries.into_inner(), done)
    }

    #[tokio::test(start_paused = true)]
    async fn a_lagging_replica_is_asked_again_soon() {
        let (at, done) = tries(true, vec![lagging(); 2]).await;
        assert_eq!((at, done), (vec![0, 5, 15], true));
        let (at, done) = tries(true, vec![lagging(); 100]).await;
        assert_eq!((at, done), (vec![0, 5, 15, 35, 75, 155, 235], false));
    }

    #[tokio::test(start_paused = true)]
    async fn a_store_in_trouble_is_not_hammered() {
        for failure in [
            SdkConnectError::unavailable("down"),
            SdkConnectError::resource_exhausted("busy"),
            SdkConnectError::internal("broken"),
            // Not the refusal of a lagging replica.
            SdkConnectError::aborted("conflict"),
        ] {
            let (at, done) = tries(true, vec![failure; 100]).await;
            assert_eq!((at, done), (vec![0, 100, 300], false));
        }
        let (at, done) = tries(true, vec![SdkConnectError::invalid_argument("no")]).await;
        assert_eq!((at, done), (vec![0], false));
    }

    #[tokio::test(start_paused = true)]
    async fn a_hint_of_the_store_is_respected() {
        let busy = |millis| hinted(SdkConnectError::resource_exhausted("busy"), millis);
        let (at, _) = tries(true, vec![busy(1_500); 100]).await;
        assert_eq!(at, [0, 1_500, 3_000]);
        // A short hint does not shorten the wait. One that is too long ends the read.
        let (at, _) = tries(true, vec![busy(1); 100]).await;
        assert_eq!(at, [0, 100, 300]);
        let (at, _) = tries(true, vec![busy(2_001); 100]).await;
        assert_eq!(at, [0]);
    }

    /// Each kind of failure has its own tries.
    #[tokio::test(start_paused = true)]
    async fn a_failure_after_a_lag_is_tried_again() {
        let failure = SdkConnectError::unavailable("down");
        let (at, done) = tries(true, vec![lagging(), failure, lagging()]).await;
        assert_eq!((at, done), (vec![0, 5, 105, 115], true));
    }

    /// The caller's client has tried already.
    #[tokio::test(start_paused = true)]
    async fn a_client_with_its_own_retries_is_not_retried() {
        let (at, done) = tries(false, vec![lagging()]).await;
        assert_eq!((at, done), (vec![0], false));
    }
}
