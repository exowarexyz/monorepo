//! Runs the balanced HTTP/2 transport on a runtime that is not tokio: tasks run on plain
//! threads, timers are sleeping threads, and connections are in-memory pipes to an in-process
//! HTTP/2 server. No tokio runtime exists anywhere in the process.

use buffa::Message as _;
use bytes::Bytes;
use connectrpc::envelope::Envelope;
use exoware_sdk::{
    common::kv::v1::Entry,
    ingest::PutResponse,
    query::RangeFrame,
    transport::{BalancedHttp2Config, Runtime},
    ClientError, ConnectRequestCompression, ErrorCode, Key, RetryConfig, StoreClient,
    StoreWriteBatch,
};
use http_body_util::{combinators::BoxBody, BodyExt as _, Full, StreamBody};
use hyper::{
    body::Frame,
    rt::{Executor, Sleep, Timer},
};
use hyper_util::{
    client::legacy::connect::{Connected, Connection},
    rt::TokioIo,
};
use std::{
    convert::Infallible,
    future::Future,
    num::NonZeroUsize,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

/// How long [`block_on`] waits for a future that nothing wakes.
const WATCHDOG: Duration = Duration::from_secs(20);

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

/// Counts the places that ran, and how many of them found a tokio runtime.
#[derive(Default)]
struct Sites {
    tasks: AtomicUsize,
    sleeps: AtomicUsize,
    connects: AtomicUsize,
    requests: AtomicUsize,
    inside_tokio: AtomicUsize,
}

impl Sites {
    fn visit(&self, site: &AtomicUsize) {
        site.fetch_add(1, Ordering::SeqCst);
        if tokio::runtime::Handle::try_current().is_ok() {
            self.inside_tokio.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// Runs every task on its own thread.
#[derive(Clone)]
struct ThreadExecutor(Arc<Sites>);

impl<F> Executor<F> for ThreadExecutor
where
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, task: F) {
        let sites = self.0.clone();
        std::thread::spawn(move || {
            sites.visit(&sites.tasks);
            futures::executor::block_on(task);
        });
    }
}

#[derive(Default)]
struct Sleeping {
    done: bool,
    waker: Option<Waker>,
}

struct ThreadSleep(Arc<Mutex<Sleeping>>);

impl Future for ThreadSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut sleeping = self.0.lock().unwrap();
        if sleeping.done {
            return Poll::Ready(());
        }
        sleeping.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl Sleep for ThreadSleep {}

/// Sleeps on a thread per timer.
#[derive(Clone)]
struct ThreadTimer(Arc<Sites>);

impl Timer for ThreadTimer {
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Sleep>> {
        let sites = self.0.clone();
        let sleeping = Arc::new(Mutex::new(Sleeping::default()));
        let shared = sleeping.clone();
        std::thread::spawn(move || {
            sites.visit(&sites.sleeps);
            std::thread::sleep(duration);
            let mut sleeping = shared.lock().unwrap();
            sleeping.done = true;
            if let Some(waker) = sleeping.waker.take() {
                waker.wake();
            }
        });
        Box::pin(ThreadSleep(sleeping))
    }

    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn Sleep>> {
        self.sleep(deadline.saturating_duration_since(Instant::now()))
    }
}

/// One end of an in-memory connection.
struct Pipe(TokioIo<tokio::io::DuplexStream>);

impl hyper::rt::Read for Pipe {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for Pipe {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

impl Connection for Pipe {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

#[derive(Default)]
struct Server {
    sites: Arc<Sites>,
    gets: AtomicUsize,
    /// The path and `connect-timeout-ms` of every request.
    requests: Mutex<Vec<(String, Option<String>)>>,
}

type Reply = http::Response<BoxBody<Bytes, Infallible>>;

fn entry(key: &'static [u8], value: &'static [u8]) -> Entry {
    Entry {
        key: Bytes::from_static(key),
        value: Bytes::from_static(value),
        ..Default::default()
    }
}

async fn handle(server: Arc<Server>, request: http::Request<hyper::body::Incoming>) -> Reply {
    server.sites.visit(&server.sites.requests);
    let path = request.uri().path().to_string();
    let timeout = request
        .headers()
        .get("connect-timeout-ms")
        .map(|value| value.to_str().unwrap().to_string());
    server
        .requests
        .lock()
        .unwrap()
        .push((path.clone(), timeout));
    request.into_body().collect().await.unwrap();
    let unary = |message: Bytes| {
        http::Response::builder()
            .header("content-type", "application/proto")
            .body(Full::new(message).boxed())
            .unwrap()
    };
    match path.as_str() {
        "/log.ingest.v1.Service/Put" => unary(
            PutResponse {
                sequence_number: 7,
                ..Default::default()
            }
            .encode_to_bytes(),
        ),
        // Two batches and the end of the stream, each in its own body frame.
        "/store.query.v1.Service/Range" => {
            let batch = |results| {
                let frame = RangeFrame {
                    results,
                    ..Default::default()
                };
                Envelope::data(frame.encode_to_bytes()).encode()
            };
            let frames = [
                batch(vec![entry(b"a", b"1"), entry(b"b", b"2")]),
                batch(vec![entry(b"c", b"3")]),
                Envelope::end_stream(Bytes::from_static(b"{}")).encode(),
            ];
            let body = futures::stream::iter(frames.map(|frame| Ok(Frame::data(frame))));
            http::Response::builder()
                .header("content-type", "application/connect+proto")
                .body(StreamBody::new(body).boxed())
                .unwrap()
        }
        // The first Get fails with an error the client retries.
        "/store.query.v1.Service/Get" => {
            if server.gets.fetch_add(1, Ordering::SeqCst) > 0 {
                return unary(Bytes::new());
            }
            let error = connectrpc::ConnectError::unavailable("try again");
            http::Response::builder()
                .status(error.http_status())
                .header("content-type", "application/json")
                .body(Full::new(error.to_json()).boxed())
                .unwrap()
        }
        // Any other call never answers.
        _ => std::future::pending().await,
    }
}

fn client(server: &Arc<Server>, timeout: Duration) -> StoreClient {
    let sites = server.sites.clone();
    let executor = ThreadExecutor(sites.clone());
    let accept = executor.clone();
    let server = server.clone();
    let connector = tower::service_fn(move |_: http::Uri| {
        let server = server.clone();
        let accept = accept.clone();
        async move {
            server.sites.visit(&server.sites.connects);
            let (near, far) = tokio::io::duplex(64 * 1024);
            let service = hyper::service::service_fn(move |request| {
                let server = server.clone();
                async move { Ok::<_, Infallible>(handle(server, request).await) }
            });
            let connection = hyper::server::conn::http2::Builder::new(accept.clone());
            accept.execute(async move {
                let _ = connection
                    .serve_connection(TokioIo::new(far), service)
                    .await;
            });
            Ok::<_, std::io::Error>(Pipe(TokioIo::new(near)))
        }
    });
    StoreClient::builder()
        .url("http://store.test")
        .runtime(Runtime::new(executor, ThreadTimer(sites), connector))
        .balanced_http2_transport(BalancedHttp2Config::default().with_request_timeout(timeout))
        .connect_request_compression(ConnectRequestCompression::Zstd { level: -1 })
        .retry_config(
            RetryConfig::standard()
                .with_initial_backoff(Duration::from_millis(20))
                .with_max_backoff(Duration::from_millis(20)),
        )
        .build()
        .unwrap()
}

#[test]
fn balanced_http2_runs_put_and_range_without_a_tokio_runtime() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    let server = Arc::new(Server::default());
    let client = client(&server, Duration::from_secs(30));
    let store = client.unprefixed();
    let key = |key: &'static [u8]| Key::from(key.to_vec());

    // A staged batch in one atomic Put.
    let mut batch = StoreWriteBatch::new();
    batch
        .push(&store, &key(b"a"), Bytes::from_static(b"1"))
        .unwrap();
    assert_eq!(block_on(batch.commit(&client)).unwrap(), 7);

    // A server-streaming Range, collected across its body frames.
    let rows = block_on(store.query().range(&key(b"a"), &key(b"z"), 10)).unwrap();
    let expected: [(&[u8], &[u8]); 3] = [(b"a", b"1"), (b"b", b"2"), (b"c", b"3")];
    assert_eq!(rows.len(), expected.len());
    for ((key, value), (expected_key, expected_value)) in rows.iter().zip(expected) {
        assert_eq!(key.as_ref(), expected_key);
        assert_eq!(value.as_ref(), expected_value);
    }

    // A read that backs off on the injected timer after an unavailable response.
    assert_eq!(block_on(store.query().get(&key(b"a"))).unwrap(), None);
    assert_eq!(server.gets.load(Ordering::SeqCst), 2);

    // Later requests reuse the pool's connections, whose tasks outlive the requests that
    // opened them.
    for _ in 0..8 {
        assert_eq!(block_on(store.query().get(&key(b"a"))).unwrap(), None);
    }
    assert!(server.sites.connects.load(Ordering::SeqCst) <= 4);

    // A stream open that the server never answers ends at the request timeout.
    let timeout = Duration::from_millis(200);
    let impatient = self::client(&server, timeout).unprefixed();
    let started = Instant::now();
    let error = block_on(impatient.query().get_many(&[&key(b"a")], NonZeroUsize::MIN))
        .err()
        .expect("the server never answers GetMany");
    match error {
        ClientError::Rpc(error) => assert_eq!(error.code, ErrorCode::DeadlineExceeded),
        error => panic!("expected an RPC error, got {error}"),
    }
    assert!(started.elapsed() >= timeout);

    // Unary calls tell the server their deadline and stream opens do not.
    let requests = server.requests.lock().unwrap().clone();
    let paths: Vec<_> = requests.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/log.ingest.v1.Service/Put",
            "/store.query.v1.Service/Range",
            "/store.query.v1.Service/Get",
            "/store.query.v1.Service/Get",
            "/store.query.v1.Service/Get",
            "/store.query.v1.Service/Get",
            "/store.query.v1.Service/Get",
            "/store.query.v1.Service/Get",
            "/store.query.v1.Service/Get",
            "/store.query.v1.Service/Get",
            "/store.query.v1.Service/Get",
            "/store.query.v1.Service/Get",
            "/store.query.v1.Service/GetMany",
        ]
    );
    let put_timeout: u64 = requests[0].1.as_deref().unwrap().parse().unwrap();
    assert!((1..=30_000).contains(&put_timeout), "{put_timeout}");
    assert_eq!(requests[1].1, None);
    assert_eq!(requests[2].1.as_deref(), Some("30000"));
    assert_eq!(requests[3].1.as_deref(), Some("30000"));
    assert_eq!(requests[12].1, None);

    // Connection tasks, timers, connections and requests all ran, none of them inside tokio.
    let sites = &server.sites;
    for site in [
        &sites.tasks,
        &sites.sleeps,
        &sites.connects,
        &sites.requests,
    ] {
        assert!(site.load(Ordering::SeqCst) > 0);
    }
    assert_eq!(sites.inside_tokio.load(Ordering::SeqCst), 0);
    assert!(tokio::runtime::Handle::try_current().is_err());
}
