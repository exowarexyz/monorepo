//! A client on a runtime other than tokio. Only the last test starts a tokio runtime. In the
//! others, time is a clock that moves only when a sleep, a reply, or the test moves it.

use super::*;
use crate::{
    proto::transport::Task,
    put_retry_tests::{admission_error_ms, batch},
};
use buffa::Message as _;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt as _};
use hyper::rt::{Executor, Sleep, Timer};
use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll, Waker},
};

/// How long [`block_on`] waits for a future that nothing wakes.
const WATCHDOG: Duration = Duration::from_secs(5);

struct Unpark {
    thread: std::thread::Thread,
    woken: AtomicBool,
}

impl std::task::Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.woken.store(true, Ordering::SeqCst);
        self.thread.unpark();
    }
}

/// Drives `future` on this thread. A call whose deadline is not enforced never completes, so
/// this fails once nothing has woken the future for [`WATCHDOG`] instead of hanging.
fn block_on<F: Future>(future: F) -> F::Output {
    let unpark = Arc::new(Unpark {
        thread: std::thread::current(),
        woken: AtomicBool::new(false),
    });
    let waker = Waker::from(unpark.clone());
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
        let waiting = std::time::Instant::now();
        while !unpark.woken.swap(false, Ordering::SeqCst) {
            let left = WATCHDOG
                .checked_sub(waiting.elapsed())
                .expect("nothing woke the call: a deadline was not enforced");
            std::thread::park_timeout(left);
        }
    }
}

#[derive(Default)]
struct Clock {
    elapsed: Duration,
    sleeps: Vec<Duration>,
    waiting: Vec<Waker>,
}

#[derive(Clone)]
struct ManualTimer {
    origin: Instant,
    clock: Arc<Mutex<Clock>>,
}

impl ManualTimer {
    fn new() -> Self {
        Self {
            origin: Instant::now(),
            clock: Arc::default(),
        }
    }

    fn advance(&self, duration: Duration) {
        let mut clock = self.clock.lock().unwrap();
        clock.elapsed += duration;
        for waker in clock.waiting.drain(..) {
            waker.wake();
        }
    }

    fn elapsed(&self) -> Duration {
        self.clock.lock().unwrap().elapsed
    }

    /// The duration of every relative sleep so far, which are the retry backoffs.
    fn sleeps(&self) -> Vec<Duration> {
        self.clock.lock().unwrap().sleeps.clone()
    }
}

enum Wake {
    /// Moves the clock on by this much when polled, so a backoff costs time without waiting.
    After(Duration),
    At(Instant),
}

struct ManualSleep {
    timer: ManualTimer,
    wake: Wake,
}

impl Future for ManualSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        match self.wake {
            Wake::After(duration) => {
                self.timer.advance(duration);
                Poll::Ready(())
            }
            Wake::At(deadline) => {
                let mut clock = self.timer.clock.lock().unwrap();
                if self.timer.origin + clock.elapsed >= deadline {
                    return Poll::Ready(());
                }
                clock.waiting.push(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl Sleep for ManualSleep {}

impl Timer for ManualTimer {
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Sleep>> {
        self.clock.lock().unwrap().sleeps.push(duration);
        Box::pin(ManualSleep {
            timer: self.clone(),
            wake: Wake::After(duration),
        })
    }

    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn Sleep>> {
        Box::pin(ManualSleep {
            timer: self.clone(),
            wake: Wake::At(deadline),
        })
    }

    fn now(&self) -> Instant {
        self.origin + self.elapsed()
    }
}

/// A custom transport opens no connections, so it starts no connection task.
struct NoTasks;

impl Executor<Task> for NoTasks {
    fn execute(&self, _: Task) {
        panic!("unexpected connection task");
    }
}

#[derive(Clone)]
struct NoConnections;

impl tower::Service<http::Uri> for NoConnections {
    type Response = hyper_util::rt::TokioIo<tokio::net::TcpStream>;
    type Error = std::io::Error;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: http::Uri) -> Self::Future {
        std::future::ready(Err(std::io::Error::other("unexpected connection")))
    }
}

fn runtime(timer: &ManualTimer) -> ProtoRuntime<NoConnections> {
    ProtoRuntime::new(NoTasks, timer.clone(), NoConnections)
}

/// A connector whose connections never open, while the clock moves on by this much.
#[derive(Clone)]
struct StalledConnections {
    timer: ManualTimer,
    stall: Duration,
}

impl tower::Service<http::Uri> for StalledConnections {
    type Response = hyper_util::rt::TokioIo<tokio::net::TcpStream>;
    type Error = std::io::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: http::Uri) -> Self::Future {
        let connections = self.clone();
        Box::pin(async move {
            assert!(tokio::runtime::Handle::try_current().is_err());
            connections.timer.advance(connections.stall);
            std::future::pending().await
        })
    }
}

enum Reply {
    /// A unary response carrying this message.
    Message(Bytes),
    Error(ConnectError),
    /// A response whose body fails once the clock has moved on by this much.
    BrokenBody(Duration),
    /// No response, while the clock moves on by this much.
    Stalled(Duration),
}

struct BrokenBody {
    timer: ManualTimer,
    after: Duration,
}

impl http_body::Body for BrokenBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        self.timer.advance(self.after);
        Poll::Ready(Some(Err(std::io::Error::other("connection reset"))))
    }
}

struct Recorded {
    at: Duration,
    path: String,
    timeout_ms: Option<String>,
}

/// Answers each request with the next reply, after the clock moves on by that reply's latency.
#[derive(Clone)]
struct ScriptedTransport {
    timer: ManualTimer,
    replies: Arc<Mutex<VecDeque<(Duration, Reply)>>>,
    requests: Arc<Mutex<Vec<Recorded>>>,
}

impl ScriptedTransport {
    fn new(timer: &ManualTimer, replies: impl IntoIterator<Item = (Duration, Reply)>) -> Self {
        Self {
            timer: timer.clone(),
            replies: Arc::new(Mutex::new(replies.into_iter().collect())),
            requests: Arc::default(),
        }
    }

    fn attempts(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

impl connectrpc::client::ClientTransport for ScriptedTransport {
    type ResponseBody = UnsyncBoxBody<Bytes, std::io::Error>;
    type Error = ConnectError;

    fn send(
        &self,
        request: http::Request<connectrpc::client::ClientBody>,
    ) -> connectrpc::client::BoxFuture<
        'static,
        Result<http::Response<Self::ResponseBody>, Self::Error>,
    > {
        let transport = self.clone();
        Box::pin(async move {
            assert!(tokio::runtime::Handle::try_current().is_err());
            transport.requests.lock().unwrap().push(Recorded {
                at: transport.timer.elapsed(),
                path: request.uri().path().to_string(),
                timeout_ms: request
                    .headers()
                    .get("connect-timeout-ms")
                    .map(|value| value.to_str().unwrap().to_string()),
            });
            let (latency, reply) = transport
                .replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected request");
            transport.timer.advance(latency);
            let response = http::Response::builder().header("content-type", "application/proto");
            Ok(match reply {
                Reply::Message(message) => response
                    .body(
                        http_body_util::Full::new(message)
                            .map_err(|never| match never {})
                            .boxed_unsync(),
                    )
                    .unwrap(),
                Reply::Error(error) => http::Response::builder()
                    .status(error.http_status())
                    .header("content-type", "application/json")
                    .body(
                        http_body_util::Full::new(error.to_json())
                            .map_err(|never| match never {})
                            .boxed_unsync(),
                    )
                    .unwrap(),
                Reply::BrokenBody(after) => response
                    .body(
                        BrokenBody {
                            timer: transport.timer.clone(),
                            after,
                        }
                        .boxed_unsync(),
                    )
                    .unwrap(),
                Reply::Stalled(duration) => {
                    transport.timer.advance(duration);
                    std::future::pending().await
                }
            })
        })
    }
}

fn connect(
    timer: &ManualTimer,
    transport: &ScriptedTransport,
    timeout: Duration,
    retry: RetryConfig,
) -> StoreClient {
    StoreClient::builder()
        .url("http://store.internal")
        .runtime(runtime(timer))
        .client_transport(transport.clone())
        .request_timeout(timeout)
        .retry_config(retry)
        .build()
        .unwrap()
}

fn put_retry(attempts: usize) -> RetryConfig {
    RetryConfig::standard()
        .with_max_attempts(NonZeroUsize::new(attempts).unwrap())
        .with_initial_backoff(Duration::ZERO)
        .with_max_backoff(Duration::from_millis(100))
}

fn key() -> Key {
    Key::from(b"key".to_vec())
}

fn put_response(sequence_number: u64) -> Bytes {
    proto::ingest::PutResponse {
        sequence_number,
        ..Default::default()
    }
    .encode_to_bytes()
}

const NOW: Duration = Duration::ZERO;

fn ms(milliseconds: u64) -> Duration {
    Duration::from_millis(milliseconds)
}

#[test]
fn a_runtime_other_than_tokio_needs_an_explicit_transport() {
    let timer = ManualTimer::new();
    let builder = || {
        StoreClient::builder()
            .url("https://store.internal")
            .runtime(runtime(&timer))
    };
    assert!(matches!(
        builder().build(),
        Err(ClientBuildError::MissingTransport)
    ));
    builder()
        .balanced_http2_transport(ProtoBalancedHttp2Config::default())
        .build()
        .unwrap();
    builder()
        .client_transport(ScriptedTransport::new(&timer, []))
        .build()
        .unwrap();

    // The tokio runtime keeps the default transport, whether it is implied or named.
    for builder in [
        StoreClient::builder(),
        StoreClient::builder().runtime(ProtoRuntime::tokio()),
    ] {
        let client = builder.url("https://store.internal").build().unwrap();
        assert!(client.health_http.is_some());
        assert!(!client.enforces_deadlines);
    }
}

#[test]
fn health_probes_fail_without_touching_tokio() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    let timer = ManualTimer::new();
    let transport = ScriptedTransport::new(&timer, []);
    let client = connect(&timer, &transport, ms(100), RetryConfig::disabled());
    assert!(client.health_http.is_none());

    for probe in [block_on(client.health()), block_on(client.ready())] {
        assert_eq!(
            probe.unwrap_err().rpc_code(),
            Some(ErrorCode::Unimplemented)
        );
    }
    assert_eq!(transport.attempts(), 0);
}

#[test]
fn unary_calls_advertise_and_enforce_the_request_timeout() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    let timer = ManualTimer::new();
    let transport = ScriptedTransport::new(
        &timer,
        [
            (ms(40), Reply::Message(Bytes::new())),
            (NOW, Reply::Stalled(ms(2_000))),
        ],
    );
    let client = connect(&timer, &transport, ms(1_234), RetryConfig::standard());

    assert_eq!(block_on(client.get(&key())).unwrap(), None);
    assert_eq!(
        block_on(client.get(&key())).unwrap_err().rpc_code(),
        Some(ErrorCode::DeadlineExceeded)
    );

    // Each call gets the whole timeout, and a deadline error is not retried.
    let requests = transport.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    for request in requests.iter() {
        assert_eq!(request.path, "/store.query.v1.Service/Get");
        assert_eq!(request.timeout_ms.as_deref(), Some("1234"));
    }
    assert!(timer.sleeps().is_empty());
}

#[test]
fn the_advertised_timeout_is_whole_milliseconds_capped_at_ten_digits() {
    let timer = ManualTimer::new();
    for (timeout, advertised) in [
        (Duration::from_micros(1_999), "1"),
        (Duration::from_secs(u64::MAX), "9999999999"),
    ] {
        let transport = ScriptedTransport::new(&timer, [(NOW, Reply::Message(Bytes::new()))]);
        let client = connect(&timer, &transport, timeout, RetryConfig::disabled());
        assert_eq!(block_on(client.get(&key())).unwrap(), None);
        assert_eq!(
            transport.requests.lock().unwrap()[0].timeout_ms.as_deref(),
            Some(advertised)
        );
    }
}

#[test]
fn a_response_that_fails_after_the_deadline_is_a_deadline_error() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    let retry = RetryConfig::standard().with_initial_backoff(ms(10));

    // Within the deadline the failure is an internal error, which a read retries.
    let timer = ManualTimer::new();
    let transport = ScriptedTransport::new(
        &timer,
        [
            (NOW, Reply::BrokenBody(ms(999))),
            (NOW, Reply::BrokenBody(NOW)),
            (NOW, Reply::BrokenBody(NOW)),
        ],
    );
    let client = connect(&timer, &transport, ms(1_000), retry);
    assert_eq!(
        block_on(client.get(&key())).unwrap_err().rpc_code(),
        Some(ErrorCode::Internal)
    );
    assert_eq!(transport.attempts(), 3);
    assert_eq!(timer.sleeps().len(), 2);

    // At the deadline the same failure is the deadline's, and the read stops.
    let timer = ManualTimer::new();
    let transport = ScriptedTransport::new(
        &timer,
        [
            (NOW, Reply::BrokenBody(ms(1_000))),
            (NOW, Reply::Message(Bytes::new())),
        ],
    );
    let client = connect(&timer, &transport, ms(1_000), retry);
    let error = block_on(client.get(&key())).unwrap_err();
    assert_eq!(error.rpc_code(), Some(ErrorCode::DeadlineExceeded));
    assert!(error.to_string().contains("connection reset"), "{error}");
    assert_eq!(transport.attempts(), 1);
    assert!(timer.sleeps().is_empty());

    // A Put reports it the same way.
    for (after, code) in [
        (ms(999), ErrorCode::Internal),
        (ms(1_000), ErrorCode::DeadlineExceeded),
    ] {
        let timer = ManualTimer::new();
        let transport = ScriptedTransport::new(&timer, [(NOW, Reply::BrokenBody(after))]);
        let client = connect(&timer, &transport, ms(1_000), put_retry(3));
        assert_eq!(
            block_on(client.send_put(batch())).unwrap_err().rpc_code(),
            Some(code)
        );
        assert_eq!(transport.attempts(), 1);
    }
}

#[test]
fn put_spends_one_budget_across_attempts_and_backoff() {
    assert!(tokio::runtime::Handle::try_current().is_err());

    // The second attempt is told what the first attempt and the backoff left over.
    let timer = ManualTimer::new();
    let transport = ScriptedTransport::new(
        &timer,
        [
            (ms(10), Reply::Error(admission_error_ms(10))),
            (ms(30), Reply::Message(put_response(47))),
        ],
    );
    let client = connect(&timer, &transport, ms(100), put_retry(3));
    assert_eq!(block_on(client.send_put(batch())).unwrap(), 47);
    assert_eq!(timer.sleeps(), [ms(10)]);
    {
        let requests = transport.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].timeout_ms.as_deref(), Some("100"));
        assert_eq!(requests[1].at, ms(20));
        assert_eq!(requests[1].timeout_ms.as_deref(), Some("80"));
    }

    // An attempt that outlives the budget ends at the deadline.
    let timer = ManualTimer::new();
    let transport = ScriptedTransport::new(
        &timer,
        [
            (ms(10), Reply::Error(admission_error_ms(10))),
            (NOW, Reply::Stalled(ms(80))),
        ],
    );
    let client = connect(&timer, &transport, ms(100), put_retry(3));
    assert_eq!(
        block_on(client.send_put(batch())).unwrap_err().rpc_code(),
        Some(ErrorCode::DeadlineExceeded)
    );
    assert_eq!(timer.elapsed(), ms(100));
    assert_eq!(transport.attempts(), 2);

    // A backoff that outlives the budget leaves no attempt.
    let timer = ManualTimer::new();
    let transport = ScriptedTransport::new(
        &timer,
        [
            (NOW, Reply::Error(admission_error_ms(50))),
            (NOW, Reply::Message(put_response(47))),
        ],
    );
    let client = connect(&timer, &transport, ms(25), put_retry(3));
    assert_eq!(
        block_on(client.send_put(batch())).unwrap_err().rpc_code(),
        Some(ErrorCode::DeadlineExceeded)
    );
    assert_eq!(transport.attempts(), 1);
}

#[test]
fn stream_opens_are_bounded_without_advertising_a_deadline() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    let timer = ManualTimer::new();
    let transport = ScriptedTransport::new(&timer, [(NOW, Reply::Stalled(ms(100)))]);
    let client = connect(&timer, &transport, ms(100), RetryConfig::standard());

    let error = block_on(client.unprefixed().query().range(&key(), &key(), 1)).unwrap_err();
    assert_eq!(error.rpc_code(), Some(ErrorCode::DeadlineExceeded));
    let requests = transport.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].path, "/store.query.v1.Service/Range");
    assert_eq!(requests[0].timeout_ms, None);
}

type Call = for<'a> fn(&'a StoreClient) -> BoxFuture<'a, Result<(), ClientError>>;

/// Sends one request through `call` to a server that never answers, and returns the deadline
/// error and the request.
fn stalled_call(call: Call) -> (ClientError, Recorded) {
    assert!(tokio::runtime::Handle::try_current().is_err());
    let timer = ManualTimer::new();
    let transport = ScriptedTransport::new(&timer, [(NOW, Reply::Stalled(ms(1_234)))]);
    let client = connect(&timer, &transport, ms(1_234), RetryConfig::standard());
    let error = block_on(call(&client)).expect_err("the server never answers");
    assert_eq!(timer.elapsed(), ms(1_234));
    assert!(timer.sleeps().is_empty(), "a deadline error is not retried");
    let mut requests = std::mem::take(&mut *transport.requests.lock().unwrap());
    assert_eq!(requests.len(), 1);
    (error, requests.remove(0))
}

#[test]
fn every_unary_call_advertises_and_enforces_the_request_timeout() {
    let calls: [(&str, Call); 5] = [
        ("/log.ingest.v1.Service/Put", |client| {
            Box::pin(async move { client.send_put(batch()).await.map(drop) })
        }),
        ("/store.query.v1.Service/Get", |client| {
            Box::pin(async move { client.get(&key()).await.map(drop) })
        }),
        ("/store.prune.v1.Service/Prune", |client| {
            Box::pin(client.prune(&[]))
        }),
        ("/log.stream.v1.Service/Get", |client| {
            Box::pin(async move { client.stream_get_physical(7).await.map(drop) })
        }),
        ("/log.retention.v1.Service/SetRetention", |client| {
            Box::pin(async move { client.set_retention(None).await.map(drop) })
        }),
    ];
    for (path, call) in calls {
        let (error, request) = stalled_call(call);
        assert_eq!(
            error.rpc_code(),
            Some(ErrorCode::DeadlineExceeded),
            "{path}"
        );
        assert_eq!(request.path, path);
        assert_eq!(request.timeout_ms.as_deref(), Some("1234"), "{path}");
    }
}

#[test]
fn every_stream_open_is_bounded_without_advertising_a_deadline() {
    fn filter() -> crate::stream_filter::StreamFilter {
        crate::stream_filter::StreamFilter {
            selectors: vec![crate::selector::Selector {
                prefix: Bytes::new(),
                payload_regex: kv_codec::Utf8::from("(?s-u).*"),
            }],
            value_filters: vec![],
        }
    }
    fn count() -> DomainRangeReduceParams {
        DomainRangeReduceParams {
            reducers: vec![RangeReducerSpec {
                op: RangeReduceOp::CountAll,
                expr: None,
                filter: None,
            }],
            group_by: Vec::new(),
            filter: None,
        }
    }
    let calls: [(&str, Call); 5] = [
        ("/store.query.v1.Service/Range", |client| {
            Box::pin(async move {
                let store = client.unprefixed();
                store.query().range(&key(), &key(), 1).await.map(drop)
            })
        }),
        ("/store.query.v1.Service/RangeMany", |client| {
            Box::pin(async move {
                let ranges = [RangeManyRange {
                    start: key(),
                    end: key(),
                    limit: 1,
                    mode: RangeMode::Forward,
                }];
                let store = client.unprefixed();
                let opened = store.query().range_many(&ranges, NonZeroUsize::MIN).await;
                opened.map(drop)
            })
        }),
        ("/store.query.v1.Service/GetMany", |client| {
            Box::pin(async move {
                let store = client.unprefixed();
                let opened = store.query().get_many(&[&key()], NonZeroUsize::MIN).await;
                opened.map(drop)
            })
        }),
        ("/store.query.v1.Service/Reduce", |client| {
            Box::pin(async move {
                let store = client.unprefixed();
                let opened = store
                    .query()
                    .range_reduce_stream(&key(), &key(), &count())
                    .await;
                opened.map(drop)
            })
        }),
        ("/log.stream.v1.Service/Subscribe", |client| {
            Box::pin(async move { client.subscribe_physical(filter(), None).await.map(drop) })
        }),
    ];
    for (path, call) in calls {
        let (error, request) = stalled_call(call);
        assert_eq!(
            error.rpc_code(),
            Some(ErrorCode::DeadlineExceeded),
            "{path}"
        );
        assert_eq!(request.path, path);
        assert_eq!(request.timeout_ms, None, "{path}");
    }
}

#[test]
fn put_does_not_send_a_budget_under_a_millisecond() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    let timer = ManualTimer::new();
    let transport = ScriptedTransport::new(
        &timer,
        [
            (
                Duration::from_micros(98_500),
                Reply::Error(admission_error_ms(1)),
            ),
            (NOW, Reply::Message(put_response(47))),
        ],
    );
    let client = connect(&timer, &transport, ms(100), put_retry(3));

    // The first attempt and its backoff leave half a millisecond, which the server would be
    // told is zero.
    assert_eq!(
        block_on(client.send_put(batch())).unwrap_err().rpc_code(),
        Some(ErrorCode::DeadlineExceeded)
    );
    assert_eq!(transport.attempts(), 1);
}

#[test]
fn a_connection_that_does_not_open_fails_before_the_request_deadline() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    let timer = ManualTimer::new();
    let connections = StalledConnections {
        timer: timer.clone(),
        stall: Duration::from_secs(10),
    };
    let client = StoreClient::builder()
        .url("http://store.internal")
        .runtime(ProtoRuntime::new(NoTasks, timer.clone(), connections))
        .balanced_http2_transport(
            ProtoBalancedHttp2Config::default().with_request_timeout(Duration::from_secs(60)),
        )
        .retry_config(RetryConfig::disabled())
        .build()
        .unwrap();

    // The connection gives up at ten seconds, well inside the request's minute.
    let error = block_on(client.send_put(batch())).unwrap_err();
    assert_eq!(error.rpc_code(), Some(ErrorCode::Unavailable), "{error}");
    assert!(error.to_string().contains("not established"), "{error}");
    assert_eq!(timer.elapsed(), Duration::from_secs(10));
}

#[tokio::test]
async fn the_tokio_runtime_keeps_its_health_probes() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    // Answers /health with success and every other path with an error.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
            }
            let status = if request.starts_with(b"GET /health ") {
                "200 OK"
            } else {
                "503 Service Unavailable"
            };
            let response =
                format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            socket.write_all(response.as_bytes()).await.unwrap();
        }
    });

    let client = StoreClient::builder().url(&url).build().unwrap();
    assert!(client.health().await.unwrap());
    assert!(!client.ready().await.unwrap());
    server.abort();
}
