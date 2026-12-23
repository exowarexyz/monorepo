//! Exoware Store connection wrapper for bounded EVM reads that name the oldest state they accept.

use crate::{
    logs::{BytePermit, BytePool, LiveBytesGuard},
    schema::Key,
};
use bytes::{BufMut as _, Bytes, BytesMut};
use exoware_sdk::{
    transport::{BoxFuture, ClientBody, ClientTransport, Request, Response},
    ClientBuildError, ClientError, ConnectError as SdkConnectError, GetManyChunk, GetManyStream,
    PreferZstdHttpClient, PrefixedStoreClient, RangeManyChunk, RangeManyRange, RangeManyStream,
    ReadSession, RetryConfig, StoreClient, StoreKeyPrefix,
};
use http::{
    header::{HeaderName, HeaderValue, ACCEPT_ENCODING, CONNECTION, CONTENT_TYPE},
    HeaderMap, StatusCode,
};
use http_body::{Body, Frame, SizeHint};
use parking_lot::Mutex;
use rustls_platform_verifier::ConfigVerifierExt as _;
use std::{
    collections::HashMap,
    fmt,
    num::NonZeroUsize,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    task::{Context, Poll},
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
/// Default rows per frame for streamed reads.
const FRAME_ROWS: usize = 4_096;
/// Default Store reads allowed in flight concurrently per reader family.
const DEFAULT_READ_CONCURRENCY: usize = 32;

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

/// Connect streaming envelope header size: `[flags: u8][payload_len: u32 BE]`.
const CONNECT_ENVELOPE_HEADER_LEN: usize = 5;
const CONNECT_FLAG_COMPRESSED: u8 = 0x01;
const CONNECT_FLAG_END_STREAM: u8 = 0x02;
const FRAME_OVERREAD_SLACK: usize = 8 * 1024;
const CONNECT_ACCEPT_ENCODING: HeaderName = HeaderName::from_static("connect-accept-encoding");
const IDENTITY_ENCODING: HeaderValue = HeaderValue::from_static("identity");
const CONNECTION_CLOSE: HeaderValue = HeaderValue::from_static("close");
const OVERFLOW_END_STREAM_JSON: &[u8] =
    br#"{"error":{"code":"canceled","message":"log frame exceeds byte pool"}}"#;
const COMPRESSED_END_STREAM_JSON: &[u8] =
    br#"{"error":{"code":"canceled","message":"compressed log frame rejected"}}"#;

tokio::task_local! {
    /// Active log-stream byte budget scoped around `GetMany` / `RangeMany` log value stream opens.
    pub(crate) static ACTIVE_LOG_FRAME_BUDGET: Arc<LogFrameBudget>;
}

/// Why [`BoundedBody`] aborted a Connect log stream before buffering the frame payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransportOverflow {
    PoolExhausted { frame_bytes: usize },
    CompressedFrame,
}

#[derive(Debug)]
struct RetainedFrame {
    bytes: usize,
    _permit: BytePermit,
    _live: LiveBytesGuard,
}

fn retained_bytes_of(retained: &[Option<Arc<RetainedFrame>>]) -> usize {
    let mut total = 0usize;
    for (idx, slot) in retained.iter().enumerate() {
        let Some(frame) = slot.as_ref() else { continue };
        let earlier = retained.get(..idx).unwrap_or(&[]);
        let duplicate = earlier
            .iter()
            .flatten()
            .any(|prev| Arc::ptr_eq(prev, frame));
        if !duplicate {
            total = total.saturating_add(frame.bytes);
        }
    }
    total
}

fn replace_retained_slots(
    retained: &mut Vec<Option<Arc<RetainedFrame>>>,
    updated_ranges: &[usize],
    token: &Arc<RetainedFrame>,
    displaced: &mut Vec<Arc<RetainedFrame>>,
) {
    for &range_idx in updated_ranges {
        if retained.len() <= range_idx {
            retained.resize_with(range_idx.saturating_add(1), || None);
        }
        if let Some(slot) = retained.get_mut(range_idx) {
            if let Some(prev) = slot.replace(Arc::clone(token)) {
                displaced.push(prev);
            }
        }
    }
}

#[derive(Debug)]
struct FrameBudgetState {
    permit: BytePermit,
    frame_live: LiveBytesGuard,
    retained: Vec<Option<Arc<RetainedFrame>>>,
    buffered_bytes: usize,
    overflow: Option<TransportOverflow>,
}

/// Per-stream byte budget shared between `logs.rs` and [`BoundedBody`] so Connect frame payloads
/// are reserved against [`BytePool`] before `connectrpc` buffers them.
#[derive(Debug)]
pub(crate) struct LogFrameBudget {
    pool: Arc<BytePool>,
    state: Mutex<FrameBudgetState>,
}

impl LogFrameBudget {
    pub(crate) fn new(pool: &Arc<BytePool>, initial_permit: BytePermit) -> Arc<Self> {
        Arc::new(Self {
            pool: Arc::clone(pool),
            state: Mutex::new(FrameBudgetState {
                permit: initial_permit,
                frame_live: LiveBytesGuard::empty(pool),
                retained: Vec::new(),
                buffered_bytes: 0,
                overflow: None,
            }),
        })
    }

    pub(crate) fn overflow(&self) -> Option<TransportOverflow> {
        self.state.lock().overflow
    }

    pub(crate) fn retained_bytes(&self) -> usize {
        retained_bytes_of(&self.state.lock().retained)
    }

    fn reserve_frame(
        &self,
        frame_wire_bytes: usize,
        leftover_buffered: usize,
        is_end_stream: bool,
    ) -> bool {
        let mut guard = self.state.lock();
        guard.buffered_bytes = leftover_buffered;
        let required = frame_wire_bytes.saturating_add(leftover_buffered);
        if !guard.permit.resize(required) {
            self.pool.observe_row_bytes(frame_wire_bytes);
            return false;
        }
        if !is_end_stream && leftover_buffered == 0 {
            let retained = retained_bytes_of(&guard.retained);
            let slack = FRAME_OVERREAD_SLACK.min(
                self.pool
                    .cap()
                    .saturating_sub(required.saturating_add(retained)),
            );
            let _ = guard.permit.try_grow(slack);
        }
        true
    }

    fn transfer_to_frame_live(&self, from: &mut LiveBytesGuard, amount: usize) {
        let mut guard = self.state.lock();
        from.transfer_to(&mut guard.frame_live, amount);
    }

    fn note_buffered(&self, buffered_bytes: usize) {
        self.state.lock().buffered_bytes = buffered_bytes;
    }

    fn record_abort(&self, overflow: TransportOverflow) {
        let mut guard = self.state.lock();
        guard.overflow.get_or_insert(overflow);
        guard.frame_live.clear();
        guard.buffered_bytes = 0;
        guard.permit.shrink(0);
    }

    fn clear_on_body_drop(&self) {
        let mut guard = self.state.lock();
        guard.frame_live.clear();
        guard.buffered_bytes = 0;
    }

    pub(crate) fn commit_range_many_frame(&self, updated_ranges: &[usize]) {
        let mut displaced: Vec<Arc<RetainedFrame>> = Vec::new();
        let unretained: Option<(BytePermit, LiveBytesGuard)>;
        {
            let mut guard = self.state.lock();
            let frame_live = guard.frame_live.take();
            let frame_bytes = frame_live.bytes();
            let frame_permit = guard.permit.split(frame_bytes);
            if !updated_ranges.is_empty() && frame_bytes > 0 {
                let token = Arc::new(RetainedFrame {
                    bytes: frame_bytes,
                    _permit: frame_permit,
                    _live: frame_live,
                });
                replace_retained_slots(&mut guard.retained, updated_ranges, &token, &mut displaced);
                unretained = None;
            } else {
                unretained = Some((frame_permit, frame_live));
            }
            let keep = guard.buffered_bytes;
            guard.permit.shrink(keep);
        }
        drop(unretained);
        drop(displaced);
    }

    pub(crate) fn prepare_next_frame(&self, next_allowance: usize) {
        let mut guard = self.state.lock();
        let keep = next_allowance.max(guard.buffered_bytes);
        if keep < guard.permit.bytes() {
            guard.permit.shrink(keep);
        } else {
            let _ = guard.permit.resize(keep);
        }
    }

    pub(crate) fn release_frame(&self, next_allowance: usize) {
        let mut guard = self.state.lock();
        guard.frame_live.clear();
        let keep = next_allowance.max(guard.buffered_bytes);
        if keep < guard.permit.bytes() {
            guard.permit.shrink(keep);
        } else {
            let _ = guard.permit.resize(keep);
        }
    }
}

#[derive(Clone, Debug)]
struct BoundedTransport {
    inner: PreferZstdHttpClient,
}

type InnerResponseBody = <PreferZstdHttpClient as ClientTransport>::ResponseBody;

impl BoundedTransport {
    fn new(config: &StoreConfig) -> Result<Self, ConnectError> {
        let inner = if uses_https(config) {
            let tls_config = exoware_sdk::transport::ClientConfig::with_platform_verifier()
                .map_err(ClientBuildError::TlsConfig)?;
            PreferZstdHttpClient::with_tls(Arc::new(tls_config))
        } else {
            PreferZstdHttpClient::plaintext()
        };
        Ok(Self { inner })
    }
}

fn uses_https(config: &StoreConfig) -> bool {
    std::iter::once(config.url.as_str())
        .chain(config.write_url.as_deref())
        .any(|url| {
            url.get(..8)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
        })
}

fn is_connect_stream_response(status: StatusCode, headers: &HeaderMap) -> bool {
    if status != StatusCode::OK {
        return false;
    }
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .and_then(|ct| ct.get(..20))
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("application/connect+"))
}

impl ClientTransport for BoundedTransport {
    type ResponseBody = BoundedBody<InnerResponseBody>;
    type Error = SdkConnectError;

    fn send(
        &self,
        mut request: Request<ClientBody>,
    ) -> BoxFuture<'static, Result<Response<Self::ResponseBody>, Self::Error>> {
        let budget = ACTIVE_LOG_FRAME_BUDGET.try_with(Arc::clone).ok();
        if budget.is_some() {
            request
                .headers_mut()
                .insert(CONNECT_ACCEPT_ENCODING, IDENTITY_ENCODING);
            request
                .headers_mut()
                .insert(ACCEPT_ENCODING, IDENTITY_ENCODING);
            if request.uri().scheme_str() == Some("http") {
                request.headers_mut().insert(CONNECTION, CONNECTION_CLOSE);
            }
        }
        let fut = self.inner.send(request);
        Box::pin(async move {
            let response = fut.await?;
            let bound = budget
                .filter(|_| is_connect_stream_response(response.status(), response.headers()));
            Ok(response.map(|body| match bound {
                Some(budget) => BoundedBody::bounded(body, budget),
                None => BoundedBody::passthrough(body),
            }))
        })
    }
}

enum BoundedBody<B> {
    Passthrough(Pin<Box<B>>),
    Bounded(Box<FramedBody<B>>),
}

impl<B> fmt::Debug for BoundedBody<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Passthrough(_) => f.write_str("BoundedBody::Passthrough"),
            Self::Bounded(_) => f.write_str("BoundedBody::Bounded"),
        }
    }
}

impl<B> BoundedBody<B> {
    fn passthrough(body: B) -> Self {
        Self::Passthrough(Box::pin(body))
    }

    fn bounded(body: B, budget: Arc<LogFrameBudget>) -> Self {
        let buffered_live = LiveBytesGuard::empty(&budget.pool);
        Self::Bounded(Box::new(FramedBody {
            inner: Some(Box::pin(body)),
            budget,
            buffered: Bytes::new(),
            buffered_live,
            phase: FramePhase::ReadingHeader {
                buf: [0u8; CONNECT_ENVELOPE_HEADER_LEN],
                filled: 0,
            },
        }))
    }
}

enum FramePhase {
    ReadingHeader {
        buf: [u8; CONNECT_ENVELOPE_HEADER_LEN],
        filled: usize,
    },
    Forwarding {
        remaining: usize,
    },
    SyntheticEnd(Option<Bytes>),
    Done,
}

struct FramedBody<B> {
    inner: Option<Pin<Box<B>>>,
    budget: Arc<LogFrameBudget>,
    buffered: Bytes,
    buffered_live: LiveBytesGuard,
    phase: FramePhase,
}

impl<B> Drop for FramedBody<B> {
    fn drop(&mut self) {
        self.inner = None;
        self.buffered = Bytes::new();
        self.buffered_live.clear();
        self.budget.clear_on_body_drop();
    }
}

enum ChunkFill<E> {
    Filled,
    Trailers(Frame<Bytes>),
    Eof,
    Error(E),
    Pending,
}

impl<B> FramedBody<B>
where
    B: Body<Data = Bytes>,
{
    fn abort_stream(&mut self, overflow: TransportOverflow, json: &[u8]) {
        self.inner = None;
        self.buffered = Bytes::new();
        self.buffered_live.clear();
        self.budget.record_abort(overflow);
        self.phase = FramePhase::SyntheticEnd(Some(connect_end_stream_envelope(json)));
    }

    fn poll_fill_buffered(&mut self, cx: &mut Context<'_>) -> ChunkFill<B::Error> {
        let Some(inner) = self.inner.as_mut() else {
            self.phase = FramePhase::Done;
            return ChunkFill::Eof;
        };
        match inner.as_mut().poll_frame(cx) {
            Poll::Pending => ChunkFill::Pending,
            Poll::Ready(None) => {
                self.inner = None;
                self.phase = FramePhase::Done;
                ChunkFill::Eof
            }
            Poll::Ready(Some(Err(err))) => {
                self.inner = None;
                self.phase = FramePhase::Done;
                ChunkFill::Error(err)
            }
            Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                Ok(data) => {
                    if !data.is_empty() {
                        self.buffered_live.add(data.len());
                        self.buffered = data;
                        self.budget.note_buffered(self.buffered.len());
                    }
                    ChunkFill::Filled
                }
                Err(trailers) => ChunkFill::Trailers(trailers),
            },
        }
    }

    fn step_forwarding(&mut self, remaining: usize) -> Option<Frame<Bytes>> {
        if self.buffered.is_empty() {
            return None;
        }
        let take = self.buffered.len().min(remaining);
        let out = self.buffered.split_to(take);
        self.budget
            .transfer_to_frame_live(&mut self.buffered_live, take);
        self.budget.note_buffered(self.buffered.len());
        let left = remaining.saturating_sub(take);
        self.phase = if left == 0 {
            FramePhase::ReadingHeader {
                buf: [0u8; CONNECT_ENVELOPE_HEADER_LEN],
                filled: 0,
            }
        } else {
            FramePhase::Forwarding { remaining: left }
        };
        Some(Frame::data(out))
    }

    fn step_reading_header(&mut self) -> Option<Frame<Bytes>> {
        let FramePhase::ReadingHeader {
            mut buf,
            mut filled,
        } = self.phase
        else {
            return None;
        };
        let need = CONNECT_ENVELOPE_HEADER_LEN.saturating_sub(filled);
        let take = self.buffered.len().min(need);
        if take == 0 {
            return None;
        }
        let head = self.buffered.split_to(take);
        if let Some(dst) = buf.get_mut(filled..filled.saturating_add(take)) {
            dst.copy_from_slice(&head);
        }
        self.budget
            .transfer_to_frame_live(&mut self.buffered_live, take);
        self.budget.note_buffered(self.buffered.len());
        filled = filled.saturating_add(take);
        if filled < CONNECT_ENVELOPE_HEADER_LEN {
            self.phase = FramePhase::ReadingHeader { buf, filled };
            return None;
        }
        self.accept_header(buf)
    }

    fn accept_header(&mut self, buf: [u8; CONNECT_ENVELOPE_HEADER_LEN]) -> Option<Frame<Bytes>> {
        let [flags, b0, b1, b2, b3] = buf;
        if flags & CONNECT_FLAG_COMPRESSED != 0 {
            self.abort_stream(
                TransportOverflow::CompressedFrame,
                COMPRESSED_END_STREAM_JSON,
            );
            return None;
        }
        let payload_len =
            usize::try_from(u32::from_be_bytes([b0, b1, b2, b3])).unwrap_or(usize::MAX);
        let is_end_stream = flags & CONNECT_FLAG_END_STREAM != 0;
        let frame_wire_bytes = CONNECT_ENVELOPE_HEADER_LEN.saturating_add(payload_len);
        let leftover = self.buffered.len().saturating_sub(payload_len);
        if !self
            .budget
            .reserve_frame(frame_wire_bytes, leftover, is_end_stream)
        {
            self.abort_stream(
                TransportOverflow::PoolExhausted {
                    frame_bytes: frame_wire_bytes,
                },
                OVERFLOW_END_STREAM_JSON,
            );
            return None;
        }
        let avail = self.buffered.len().min(payload_len);
        let out = if avail == 0 {
            Bytes::copy_from_slice(&buf)
        } else {
            let mut combined =
                BytesMut::with_capacity(CONNECT_ENVELOPE_HEADER_LEN.saturating_add(avail));
            combined.put_slice(&buf);
            combined.put_slice(&self.buffered.split_to(avail));
            self.budget
                .transfer_to_frame_live(&mut self.buffered_live, avail);
            self.budget.note_buffered(self.buffered.len());
            combined.freeze()
        };
        let remaining = payload_len.saturating_sub(avail);
        self.phase = if remaining == 0 {
            FramePhase::ReadingHeader {
                buf: [0u8; CONNECT_ENVELOPE_HEADER_LEN],
                filled: 0,
            }
        } else {
            FramePhase::Forwarding { remaining }
        };
        Some(Frame::data(out))
    }

    fn step_phase(&mut self) -> PhaseStep {
        match &mut self.phase {
            FramePhase::Done => PhaseStep::Done,
            FramePhase::SyntheticEnd(pending) => {
                if let Some(bytes) = pending.take() {
                    PhaseStep::Emit(Frame::data(bytes))
                } else {
                    self.phase = FramePhase::Done;
                    PhaseStep::Done
                }
            }
            FramePhase::Forwarding { remaining } => {
                let rem = *remaining;
                self.step_forwarding(rem)
                    .map_or(PhaseStep::NeedBytes, PhaseStep::Emit)
            }
            FramePhase::ReadingHeader { .. } if self.buffered.is_empty() => PhaseStep::NeedBytes,
            FramePhase::ReadingHeader { .. } => self
                .step_reading_header()
                .map_or(PhaseStep::Continue, PhaseStep::Emit),
        }
    }

    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        loop {
            match self.step_phase() {
                PhaseStep::Done => return Poll::Ready(None),
                PhaseStep::Emit(frame) => return Poll::Ready(Some(Ok(frame))),
                PhaseStep::Continue => continue,
                PhaseStep::NeedBytes => {}
            }
            match self.poll_fill_buffered(cx) {
                ChunkFill::Filled => {}
                ChunkFill::Trailers(frame) => return Poll::Ready(Some(Ok(frame))),
                ChunkFill::Eof => return Poll::Ready(None),
                ChunkFill::Error(err) => return Poll::Ready(Some(Err(err))),
                ChunkFill::Pending => return Poll::Pending,
            }
        }
    }
}

enum PhaseStep {
    Done,
    Emit(Frame<Bytes>),
    Continue,
    NeedBytes,
}

fn connect_end_stream_envelope(json: &[u8]) -> Bytes {
    let len = u32::try_from(json.len()).unwrap_or(u32::MAX);
    let mut out = BytesMut::with_capacity(CONNECT_ENVELOPE_HEADER_LEN.saturating_add(json.len()));
    out.put_u8(CONNECT_FLAG_END_STREAM);
    out.put_u32(len);
    out.put_slice(json);
    out.freeze()
}

impl<B> Body for BoundedBody<B>
where
    B: Body<Data = Bytes>,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Passthrough(inner) => inner.as_mut().poll_frame(cx),
            Self::Bounded(framed) => framed.poll_next(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Passthrough(inner) => inner.is_end_stream(),
            Self::Bounded(framed) => matches!(framed.phase, FramePhase::Done),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Passthrough(inner) => inner.size_hint(),
            Self::Bounded(_) => SizeHint::default(),
        }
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
    read_timeout: Duration,
}

fn deadline_exceeded(message: &'static str) -> ClientError {
    ClientError::Rpc(Box::new(SdkConnectError::deadline_exceeded(message)))
}

impl Store {
    /// Connects to a Store from [`StoreConfig`] using the bounded log-stream transport.
    pub(crate) fn connect(config: &StoreConfig) -> Result<Self, ConnectError> {
        let transport = BoundedTransport::new(config)?;
        let mut builder = StoreClient::builder()
            .url(&config.url)
            .request_timeout(REQUEST_TIMEOUT)
            .retry_config(READ_RETRIES)
            .client_transport(transport);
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

    pub(crate) async fn get_many_stream_until(
        &self,
        keys: &[Key],
        frame_rows: usize,
        deadline: Instant,
    ) -> Result<ManyRows<'_>, ClientError> {
        let (turn, session) = self.reader(deadline).await?;
        let refs: Vec<&Key> = keys.iter().collect();
        let frame = non_zero(keys.len().min(frame_rows.clamp(1, FRAME_ROWS)).max(1));
        let stream = tokio::time::timeout_at(deadline, session.get_many(&refs, frame))
            .await
            .map_err(|_| deadline_exceeded("store get_many stream open timed out"))??;
        Ok(ManyRows {
            state: ManyStreamState::Open {
                stream: Box::new(stream),
                _turn: turn,
            },
            deadline,
        })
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

    pub(crate) async fn range_many_stream_framed_until(
        &self,
        ranges: &[RangeManyRange],
        frame_rows: usize,
        deadline: Instant,
    ) -> Result<ManyRangeRows<'_>, ClientError> {
        let (turn, session) = self.reader(deadline).await?;
        let frame = non_zero(frame_rows.clamp(1, FRAME_ROWS));
        let stream = tokio::time::timeout_at(deadline, session.range_many(ranges, frame))
            .await
            .map_err(|_| deadline_exceeded("store range_many stream open timed out"))??;
        Ok(ManyRangeRows {
            state: ManyRangeStreamState::Open {
                stream: Box::new(stream),
                _turn: turn,
            },
            deadline,
        })
    }
}

const fn non_zero(value: usize) -> NonZeroUsize {
    match NonZeroUsize::new(value) {
        Some(value) => value,
        None => NonZeroUsize::MIN,
    }
}

enum ManyStreamState<'a> {
    Open {
        stream: Box<GetManyStream>,
        _turn: SemaphorePermit<'a>,
    },
    Done,
    Closed,
}

pub(crate) struct ManyRows<'a> {
    state: ManyStreamState<'a>,
    deadline: Instant,
}

impl ManyRows<'_> {
    pub(crate) async fn next_chunk(&mut self) -> Result<Option<GetManyChunk>, ClientError> {
        let stream = match &mut self.state {
            ManyStreamState::Open { stream, .. } => stream,
            ManyStreamState::Done => return Ok(None),
            ManyStreamState::Closed => {
                return Err(ClientError::Rpc(Box::new(SdkConnectError::canceled(
                    "store get_many stream already closed",
                ))));
            }
        };
        match tokio::time::timeout_at(self.deadline, stream.next_chunk()).await {
            Ok(Ok(Some(chunk))) => Ok(Some(chunk)),
            Ok(Ok(None)) => {
                self.state = ManyStreamState::Done;
                Ok(None)
            }
            Ok(Err(err)) => {
                self.state = ManyStreamState::Closed;
                Err(err)
            }
            Err(_) => {
                self.state = ManyStreamState::Closed;
                Err(deadline_exceeded("store get_many read timed out"))
            }
        }
    }
}

enum ManyRangeStreamState<'a> {
    Open {
        stream: Box<RangeManyStream>,
        _turn: SemaphorePermit<'a>,
    },
    Done,
    Closed,
}

pub(crate) struct ManyRangeRows<'a> {
    state: ManyRangeStreamState<'a>,
    deadline: Instant,
}

impl ManyRangeRows<'_> {
    pub(crate) async fn next_chunk(&mut self) -> Result<Option<RangeManyChunk>, ClientError> {
        let stream = match &mut self.state {
            ManyRangeStreamState::Open { stream, .. } => stream,
            ManyRangeStreamState::Done => return Ok(None),
            ManyRangeStreamState::Closed => {
                return Err(ClientError::Rpc(Box::new(SdkConnectError::canceled(
                    "store range_many stream already closed",
                ))));
            }
        };
        match tokio::time::timeout_at(self.deadline, stream.next_chunk()).await {
            Ok(Ok(Some(chunk))) => Ok(Some(chunk)),
            Ok(Ok(None)) => {
                self.state = ManyRangeStreamState::Done;
                Ok(None)
            }
            Ok(Err(err)) => {
                self.state = ManyRangeStreamState::Closed;
                Err(err)
            }
            Err(_) => {
                self.state = ManyRangeStreamState::Closed;
                Err(deadline_exceeded("store range_many read timed out"))
            }
        }
    }
}
