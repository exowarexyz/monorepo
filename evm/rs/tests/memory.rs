//! What requests take in memory, next to what the server counts for them.

use alloy_primitives::{Address, B256};
use axum::serve;
use exoware_evm::{
    rpc::methods, ChainIdentity, ForkSchedule, ReadOnlyExtensions, Reader, RpcConfig, RpcServer,
    StandardEvmRules, NAMESPACES,
};
use exoware_sdk::StoreClient;
use futures::StreamExt as _;
use serde_json::{json, Value};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    future::{Future, IntoFuture as _},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
    sync::Mutex,
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{
        protocol::frame::{
            coding::{Data, OpCode},
            FrameHeader,
        },
        Message,
    },
};

const MIB: usize = 1024 * 1024;

/// Counts the bytes that are allocated now, and the most at once. A buffer that grows counts twice
/// while it is copied.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Every call goes to the allocator of the system unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        PEAK.fetch_max(live, Ordering::Relaxed);
        // SAFETY: The caller keeps the contract of `alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: `ptr` is from `alloc`, which is that of the system.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The tests share the counts, so they run one after the other.
static ALONE: Mutex<()> = Mutex::const_new(());

/// The most that was allocated while `run` ran, besides what was before.
async fn peak<T>(run: impl Future<Output = T>) -> (T, usize) {
    let before = LIVE.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let result = run.await;
    (result, PEAK.load(Ordering::Relaxed) - before)
}

/// A server that only parses the parameters of these methods. It counts at most `IN_FLIGHT` bytes.
fn server() -> RpcServer<StandardEvmRules> {
    let store = StoreClient::new("http://127.0.0.1:1").unprefixed();
    let reader = Reader::from_store(store, ChainIdentity::new(1, B256::ZERO));
    let rules = StandardEvmRules::new(1, ForkSchedule::osaka());
    let config = RpcConfig {
        max_request_bytes: MIB,
        max_response_bytes: 4 * MIB,
        max_inflight_bytes: IN_FLIGHT,
        rate_limit_per_sec: 0,
        namespaces: NAMESPACES.iter().map(|name| (*name).to_owned()).collect(),
        ..RpcConfig::default()
    };
    RpcServer::builder(reader, rules, ReadOnlyExtensions, config)
        .method("test_value", async |_, _: Value| Ok(true))
        .method("test_large", async |_, ()| Ok("a".repeat(LARGE)))
        .method(methods::EthCall, async |_, _| Ok(Default::default()))
        .method(methods::EthGetLogs, async |_, _| Ok(Vec::new()))
        .method(methods::EthSimulateV1, async |_, _| Ok(Vec::new()))
        .method(methods::EthFeeHistory, async |_, _| Ok(Default::default()))
        .method(methods::TraceFilter, async |_, _| Ok(Vec::new()))
        .method(methods::DebugTraceTransaction, async |_, _| {
            Ok(alloy_rpc_types_trace::geth::GethTrace::JS(Value::Null))
        })
        .build()
}

const IN_FLIGHT: usize = 8 * MIB;
const LARGE: usize = 3 * MIB;

fn address(at: usize) -> String {
    format!("{:?}", Address::left_padding_from(&at.to_be_bytes()))
}

fn word(at: usize) -> String {
    format!("{:?}", B256::left_padding_from(&at.to_be_bytes()))
}

/// Parameters that repeat something: the method, what comes before and after, what is between two,
/// and the one at an index.
type Shape = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    fn(usize) -> String,
);

const SHAPES: &[Shape] = &[
    ("test_value", "[", "]", ",", |_| r#"{"":0}"#.into()),
    ("test_value", "[", "]", ",", |_| "{}".into()),
    ("test_value", "[", "]", ",", |_| "[0]".into()),
    ("test_value", "[", "]", ",", |_| "0".into()),
    ("test_value", "[", "]", ",", |_| r#""a""#.into()),
    ("test_value", "[", "]", ",", |_| {
        r#"{"a":"b","c":"d"}"#.into()
    }),
    ("test_value", "{", "}", ",", |at| format!(r#""{at:x}":0"#)),
    ("test_value", "{", "}", ",", |at| {
        format!(r#""{at:x}":{{"a":[""]}}"#)
    }),
    ("test_value", "[", "]", ",", |_| {
        format!("{}0{}", r#"{"":["#.repeat(50), "]}".repeat(50))
    }),
    ("test_value", "[\"", "\"]", "", |_| "a".into()),
    ("test_value", "[\"", "\"]", "", |_| "\\n".into()),
    ("test_value", "[\"", "\"]", "", |_| "\\u0041".into()),
    ("eth_call", r#"[{},"latest",{"#, "}]", ",", |at| {
        format!(r#""{}":{{}}"#, address(at))
    }),
    ("eth_call", r#"[{},"latest",{"#, "}]", ",", |at| {
        let (address, word) = (address(at), word(at));
        format!(r#""{address}":{{"stateDiff":{{"{word}":"{word}"}}}}"#)
    }),
    (
        "eth_call",
        r#"[{},"latest",{"0x0000000000000000000000000000000000000001":{"state":{"#,
        "}}}]",
        ",",
        |at| format!(r#""{0}":"{0}""#, word(at)),
    ),
    (
        "eth_call",
        r#"[{},"latest",{},{"blockHash":{"#,
        "}}]",
        ",",
        |at| format!(r#""{at}":"{}""#, word(at)),
    ),
    ("eth_call", r#"[{"accessList":["#, "]}]", ",", |at| {
        format!(r#"{{"address":"{}","storageKeys":[]}}"#, address(at))
    }),
    (
        "eth_call",
        r#"[{"accessList":[{"address":"0x0000000000000000000000000000000000000001","storageKeys":["#,
        "]}]}]",
        ",",
        |at| format!(r#""{}""#, word(at)),
    ),
    (
        "eth_call",
        r#"[{"blobVersionedHashes":["#,
        "]}]",
        ",",
        |at| format!(r#""{}""#, word(at)),
    ),
    ("eth_call", r#"[{"authorizationList":["#, "]}]", ",", |at| {
        let address = address(at);
        format!(
            r#"{{"chainId":"0x1","address":"{address}","nonce":"0x0","yParity":"0x0","r":"0x1","s":"0x1"}}"#
        )
    }),
    ("eth_call", r#"[{"data":"0x"#, r#""}]"#, "", |_| "00".into()),
    ("eth_getLogs", r#"[{"address":["#, "]}]", ",", |at| {
        format!(r#""{}""#, address(at))
    }),
    ("eth_getLogs", r#"[{"topics":[["#, "]]}]", ",", |at| {
        format!(r#""{}""#, word(at))
    }),
    ("eth_feeHistory", r#"["0x1","latest",["#, "]]", ",", |_| {
        "0".into()
    }),
    (
        "eth_simulateV1",
        r#"[{"blockStateCalls":["#,
        "]}]",
        ",",
        |_| "{}".into(),
    ),
    (
        "eth_simulateV1",
        r#"[{"blockStateCalls":[{"calls":["#,
        "]}]}]",
        ",",
        |_| "{}".into(),
    ),
    ("trace_filter", r#"[{"fromAddress":["#, "]}]", ",", |at| {
        format!(r#""{}""#, address(at))
    }),
    (
        "debug_traceTransaction",
        r#"["0x0000000000000000000000000000000000000000000000000000000000000001",{"tracerConfig":["#,
        "]}]",
        ",",
        |_| r#"{"":0}"#.into(),
    ),
];

/// A request of at most `len` bytes.
fn body(&(method, open, close, between, one): &Shape, len: usize) -> Vec<u8> {
    let mut body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{open}"#);
    for at in 0.. {
        let one = one(at);
        if body.len() + between.len() + one.len() + close.len() + 1 > len {
            break;
        }
        if at > 0 {
            body.push_str(between);
        }
        body.push_str(&one);
    }
    body.push_str(close);
    body.push('}');
    body.into_bytes()
}

fn is_refused(reply: &str) -> bool {
    let refused = reply.contains(r#""code":-32005"#);
    assert!(refused || reply.contains(r#""result":"#), "{reply}");
    refused
}

/// Short blobs must fail before the decoder reserves a full blob for each entry.
#[tokio::test]
async fn short_blobs_do_not_reserve_full_blobs() {
    let _alone = ALONE.lock().await;
    let server = server();
    let call = json!({"blobs": vec!["0x00"; 256]});
    for (method, params) in [
        ("eth_call", json!([call])),
        (
            "eth_simulateV1",
            json!([{"blockStateCalls":[{"calls":[call]}]}]),
        ),
    ] {
        let request = json!({"jsonrpc":"2.0", "id":1, "method":method, "params":params});
        let body = request.to_string();
        let (reply, bytes) = peak(server.handle(body.as_bytes())).await;
        let reply: Value = serde_json::from_str(&reply.unwrap()).unwrap();
        assert_eq!(reply["error"]["code"], -32602, "{reply}");
        assert!(bytes <= 2 * IN_FLIGHT, "{method} allocated {bytes} bytes");
    }

    // A complete blob without proofs is valid input for a call.
    let blob = format!("0x{}", "00".repeat(alloy_eips::eip4844::BYTES_PER_BLOB));
    let request =
        json!({"jsonrpc":"2.0", "id":1, "method":"eth_call", "params":[{"blobs":[blob]}]});
    let reply = server.handle(request.to_string().as_bytes()).await.unwrap();
    assert!(reply.contains(r#""result":"#), "{reply}");
}

/// Whatever a request looks like, the server never allocates more than twice the limit for it. This
/// holds for the largest request that is served, which takes nearly all of the limit, and for larger
/// ones.
#[tokio::test]
async fn a_request_takes_at_most_twice_what_is_counted() {
    let _alone = ALONE.lock().await;
    let server = server();
    let mut most = 0;
    for shape in SHAPES {
        let mut len = MIB;
        loop {
            let body = body(shape, len);
            let (reply, peak) = peak(server.handle(&body)).await;
            let refused = is_refused(&reply.unwrap());
            println!("{peak:>9} bytes for {len:>7}, refused: {refused}: {shape:?}");
            assert!(peak <= 2 * IN_FLIGHT, "{peak} bytes for {len}: {shape:?}");
            most = most.max(peak);
            if !refused {
                break;
            }
            len -= len / 8;
        }
    }
    assert!(
        most > IN_FLIGHT / 2,
        "no request comes near the limit: {most}"
    );
}

/// All ways into the server have the limit, and so has each call of a batch.
#[tokio::test]
async fn every_way_in_is_counted() {
    let _alone = ALONE.lock().await;
    let server = server();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = server.router();
    let router = router.into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(serve(listener, router).into_future());

    let call = String::from_utf8(body(&SHAPES[0], MIB / 60)).unwrap();
    let batch = format!("[{}]", vec![call; 59].join(",")).into_bytes();
    let http = reqwest::Client::new();
    for body in [body(&SHAPES[0], MIB), batch] {
        let len = body.len();
        let (reply, by_hand) = peak(server.handle(&body)).await;
        assert!(is_refused(&reply.unwrap()));
        let client = IpAddr::from(Ipv4Addr::LOCALHOST);
        let (reply, from) = peak(server.handle_from(&body, client)).await;
        assert!(is_refused(&reply.unwrap()));

        let post = http.post(format!("http://{address}")).body(body.clone());
        let post = async { post.send().await.unwrap().text().await.unwrap() };
        let (reply, over_http) = peak(post).await;
        assert!(is_refused(&reply));

        let (mut ws, _) = connect_async(format!("ws://{address}")).await.unwrap();
        let frame = frame(&body);
        let send = async {
            ws.get_mut().write_all(&frame).await.unwrap();
            ws.next().await.unwrap().unwrap().into_text().unwrap()
        };
        let (reply, over_ws) = peak(send).await;
        assert!(is_refused(&reply));
        // The request itself, and buffers of it.
        for peak in [by_hand, from, over_http, over_ws] {
            assert!(peak < 6 * MIB, "{peak} bytes for {len}");
        }
    }
}

/// One frame of a client with a whole message. Its mask changes nothing.
fn frame(message: &[u8]) -> Vec<u8> {
    let head = FrameHeader {
        opcode: OpCode::Data(Data::Text),
        mask: Some([0; 4]),
        ..FrameHeader::default()
    };
    let mut frame = Vec::new();
    head.format(message.len() as u64, &mut frame).unwrap();
    frame.extend_from_slice(message);
    frame
}

/// A socket keeps nothing of a message that was answered.
#[tokio::test]
async fn an_idle_socket_is_small() {
    const SOCKETS: usize = 8;
    let _alone = ALONE.lock().await;
    let server = server();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, server.router()).into_future());

    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "eth_chainId"}).to_string();
    let small = frame(request.as_bytes());
    let padding = " ".repeat(MIB - request.len());
    let large = frame(format!("{request}{padding}").as_bytes());
    let mut sockets = Vec::new();
    for _ in 0..SOCKETS {
        let (mut ws, _) = connect_async(format!("ws://{address}")).await.unwrap();
        ws.get_mut().write_all(&small).await.unwrap();
        assert!(!is_refused(
            ws.next().await.unwrap().unwrap().to_text().unwrap()
        ));
        sockets.push(ws);
    }
    let before = LIVE.load(Ordering::Relaxed);
    for ws in &mut sockets {
        ws.get_mut().write_all(&large).await.unwrap();
        assert!(!is_refused(
            ws.next().await.unwrap().unwrap().to_text().unwrap()
        ));
    }
    let kept = LIVE.load(Ordering::Relaxed).saturating_sub(before);
    assert!(kept < SOCKETS * 128 * 1024, "{kept} bytes");
}

/// A socket keeps nothing of a large reply that was sent.
#[tokio::test]
async fn a_socket_forgets_its_replies() {
    const SOCKETS: usize = 8;
    let _alone = ALONE.lock().await;
    let server = server();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, server.router()).into_future());

    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "test_large"}).to_string();
    let request = frame(request.as_bytes());
    let mut sockets = Vec::new();
    for _ in 0..SOCKETS {
        let (ws, _) = connect_async(format!("ws://{address}")).await.unwrap();
        sockets.push(ws);
    }
    let mut bytes = vec![0; 64 * 1024];
    let before = LIVE.load(Ordering::Relaxed);
    for ws in &mut sockets {
        let socket = ws.get_mut();
        socket.write_all(&request).await.unwrap();
        // Read without the client, which has a buffer of its own.
        let (mut read, mut ended) = (0, false);
        while !ended {
            let len = socket.read(&mut bytes).await.unwrap();
            assert!(len > 0, "the server closed the connection");
            read += len;
            ended = bytes[..len].ends_with(b"\"}");
        }
        assert!(read > LARGE);
    }
    let kept = LIVE.load(Ordering::Relaxed).saturating_sub(before);
    println!("{SOCKETS} sockets keep {kept} bytes");
    assert!(kept < SOCKETS * 128 * 1024, "{kept} bytes");
}

/// The parser takes an object with this key for the text behind it, and parses that too. No scan sees
/// what is in there.
#[tokio::test]
async fn structure_in_a_string_is_refused() {
    let _alone = ALONE.lock().await;
    let server = server();
    let hidden = format!("[{}]", vec!["[0]"; 200_000].join(","));
    let call = |params: String| {
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"test_value","params":{params}}}"#)
    };
    let hide = |key: &str| format!(r#"{{"{key}":"{hidden}"}}"#);
    let literal = "$serde_json::private::RawValue";
    let start = "\\u0024serde_json::private::RawValue";
    let all: String = literal
        .bytes()
        .map(|byte| format!("\\u{byte:04x}"))
        .collect();
    for body in [
        call(hide(literal)),
        call(hide(start)),
        call(hide(&all)),
        call(format!(r#"[1,{{"a":[{}]}}]"#, hide(start))),
        format!(
            "[{},{}]",
            call("[]".into()),
            call(format!("[{}]", hide(literal)))
        ),
        hide(literal),
        call(hide("$serde_json::private::Number")),
    ] {
        let (reply, peak) = peak(server.handle(body.as_bytes())).await;
        let reply = reply.unwrap();
        println!("{peak} bytes for {}", body.len());
        assert!(reply.contains(r#""code":-32600"#), "{reply:.200}");
        assert!(peak < MIB, "{peak} bytes: {body:.200}");
    }
    // Other strings may look like it.
    let harmless = call(r#"["$serde_json","\u0024serde_json::private"]"#.into());
    assert!(!is_refused(
        &server.handle(harmless.as_bytes()).await.unwrap()
    ));
}

/// A client that sends pings and does not read gets a pong for the last ones only. It keeps its
/// connection.
#[tokio::test]
async fn pongs_do_not_pile_up() {
    const PINGS: usize = 200_000;
    let _alone = ALONE.lock().await;
    let server = server();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, server.router()).into_future());
    let (mut ws, _) = connect_async(format!("ws://{address}")).await.unwrap();

    // 26 MB, of which the kernel holds a part.
    let mut ping = vec![0x89, 0x80 | 125, 0, 0, 0, 0];
    ping.extend([b'?'; 125]);
    let pings = ping.repeat(1_000);
    let before = LIVE.load(Ordering::Relaxed);
    for _ in 0..PINGS / 1_000 {
        ws.get_mut().write_all(&pings).await.unwrap();
    }
    let kept = LIVE.load(Ordering::Relaxed).saturating_sub(before);
    println!("{PINGS} pings leave {kept} bytes");
    assert!(kept < MIB, "{kept} bytes");

    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "test_large"}).to_string();
    let request = frame(request.as_bytes());
    ws.get_mut().write_all(&request).await.unwrap();
    let mut pongs = 0;
    let reply = loop {
        match ws.next().await.unwrap().unwrap() {
            Message::Pong(_) => pongs += 1,
            reply => break reply,
        }
    };
    assert!(reply.len() > LARGE);
    assert!((1..PINGS).contains(&pongs), "{pongs} pongs");
}

/// The text of an error does not repeat a long parameter.
#[tokio::test]
async fn errors_are_short() {
    let _alone = ALONE.lock().await;
    let server = server();
    // Each of these bytes takes six in the text.
    let long = "\u{7f}".repeat(MIB - 200);
    for params in [format!(r#"[{{"to":"{long}"}}]"#), format!(r#"["{long}"]"#)] {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_call","params":{params}}}"#);
        let (reply, peak) = peak(server.handle(body.as_bytes())).await;
        let reply = reply.unwrap();
        println!("{peak} bytes for {}", body.len());
        assert!(reply.contains(r#""code":-32602"#), "{reply:.200}");
        assert!(reply.len() < 2_000, "{} bytes", reply.len());
    }
}
