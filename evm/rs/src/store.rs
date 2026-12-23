//! Exoware Store connection wrapper for bounded EVM reads that name the oldest state they accept.

use crate::{blocks::Rows, reader::ReadError, schema::Key};
use bytes::Bytes;
use exoware_sdk::{
    ClientBuildError, ClientError, ConnectError as SdkConnectError, PrefixedStoreClient,
    RangeManyRange, ReadSession, RetryConfig, StoreClient, StoreKeyPrefix,
};
use std::{
    collections::HashMap,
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
const DEFAULT_READ_CONCURRENCY: usize = 32;
/// Most reads that one query has in flight.
const QUERY_READS: usize = 4;

/// Retries of a read that failed before its first frame.
///
/// A replica that has not seen the required write yet refuses the read, and asks for a wait of one
/// second. The client waits for that long or for the maximum backoff, whichever is shorter. Such a
/// replica usually catches up in milliseconds, so the maximum is short:
///
/// ```text
/// refused by a lagging replica    9 waits of 20 ms                180 ms in all
/// any other transient failure     5, 10, 20, 20, ... ms           155 ms in all
/// ```
///
/// The client does not tell the two apart, so a longer wait that an overloaded Store asks for is cut
/// to 20 ms too. What bounds the load on such a Store is the number of concurrent reads. A read holds
/// its permit while it waits, waits for the Store's last answer before it asks again, and asks at
/// most 10 times. So a Store that fails at once is asked about 60 times a second for each allowed
/// read, and never by more reads at once.
///
/// The settings are those of the whole client. A write through it is retried only if the Store asks
/// for a wait of 20 ms or less.
const READ_RETRIES: RetryConfig = RetryConfig::standard()
    .with_max_attempts(NonZeroUsize::MIN.saturating_add(9))
    .with_initial_backoff(Duration::from_millis(5))
    .with_max_backoff(Duration::from_millis(20));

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
}

fn deadline_exceeded(message: &'static str) -> ClientError {
    ClientError::Rpc(Box::new(SdkConnectError::deadline_exceeded(message)))
}

impl Store {
    pub(crate) fn connect(config: &StoreConfig) -> Result<Self, ConnectError> {
        let mut builder = StoreClient::builder()
            .url(&config.url)
            .request_timeout(REQUEST_TIMEOUT)
            .retry_config(READ_RETRIES);
        if let Some(write_url) = &config.write_url {
            builder = builder.ingest_url(write_url);
        }
        let client = builder.build()?;
        let prefix = match &config.prefix {
            Some(prefix) => StoreKeyPrefix::new(Bytes::copy_from_slice(prefix.as_bytes()))?,
            None => StoreKeyPrefix::identity(),
        };
        Ok(Self::from_prefixed(client.prefixed(prefix)))
    }

    /// Wraps a caller-supplied [`PrefixedStoreClient`].
    pub(crate) fn from_prefixed(space: PrefixedStoreClient) -> Self {
        let reads = Arc::new(Semaphore::new(DEFAULT_READ_CONCURRENCY));
        Self {
            space,
            floor: Arc::new(AtomicU64::new(0)),
            pin: None,
            reads,
            share: share_of(DEFAULT_READ_CONCURRENCY),
            read_timeout: DEFAULT_READ_TIMEOUT,
        }
    }

    /// A handle whose every read requires a replica at `sequence` or later.
    pub(crate) fn pinned(&self, sequence: u64) -> Self {
        Self {
            pin: Some(sequence),
            ..self.clone()
        }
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

    async fn reader(
        &self,
        deadline: Instant,
    ) -> Result<(SemaphorePermit<'_>, ReadSession), ClientError> {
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
        Ok((turn, session))
    }

    pub(crate) async fn get(&self, key: &Key) -> Result<Option<Bytes>, ClientError> {
        self.get_until(key, self.read_deadline()).await
    }

    pub(crate) async fn get_until(
        &self,
        key: &Key,
        deadline: Instant,
    ) -> Result<Option<Bytes>, ClientError> {
        let (_turn, session) = self.reader(deadline).await?;
        tokio::time::timeout_at(deadline, session.get(key))
            .await
            .map_err(|_| deadline_exceeded("store get timed out"))?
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
        let (_turn, session) = self.reader(deadline).await?;
        let refs: Vec<&Key> = keys.iter().collect();
        let frame = non_zero(keys.len().min(FRAME_ROWS));
        tokio::time::timeout_at(deadline, async {
            let stream = session.get_many(&refs, frame).await?;
            stream.collect().await
        })
        .await
        .map_err(|_| deadline_exceeded("store get_many timed out"))?
    }

    /// Reads `keys` in one request. Passes the value of each to `take` as it arrives, in any order.
    /// Stops when `take` fails.
    pub(crate) async fn stream_keys(
        &self,
        keys: &[Key],
        deadline: Instant,
        mut take: impl FnMut(Key, Option<Bytes>) -> Result<(), ReadError>,
    ) -> Result<(), ReadError> {
        let (_turn, session) = self.reader(deadline).await?;
        let refs: Vec<&Key> = keys.iter().collect();
        tokio::time::timeout_at(deadline, async {
            let mut stream = session.get_many(&refs, STREAM_ROWS).await?;
            while let Some(chunk) = stream.next_chunk().await? {
                for (key, value) in chunk.entries {
                    take(key, value)?;
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| deadline_exceeded("store get_many timed out"))?
    }

    /// Reads `ranges` in one request. Also returns the sequence they were read at.
    pub(crate) async fn range_many_until(
        &self,
        ranges: &[RangeManyRange],
        deadline: Instant,
    ) -> Result<(u64, Vec<Vec<(Key, Bytes)>>), ClientError> {
        let (_turn, session) = self.reader(deadline).await?;
        let rows = ranges
            .iter()
            .map(|range| range.limit.max(1))
            .fold(0usize, usize::saturating_add);
        let frame = non_zero(rows.min(FRAME_ROWS));
        let rows = tokio::time::timeout_at(deadline, async {
            let stream = session.range_many(ranges, frame).await?;
            stream.collect().await
        })
        .await
        .map_err(|_| deadline_exceeded("store range_many timed out"))??;
        // Every frame carries a sequence, and this session made no other read.
        let sequence = session.evaluated_sequence().unwrap_or_default();
        Ok((sequence, rows))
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
        let (_turn, session) = self.reader(deadline).await?;
        tokio::time::timeout_at(deadline, async {
            let mut stream = session.range_many(ranges, STREAM_ROWS).await?;
            while let Some(chunk) = stream.next_chunk().await? {
                for (range, rows) in chunk.results {
                    take(range, rows)?;
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| deadline_exceeded("store range_many timed out"))?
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
